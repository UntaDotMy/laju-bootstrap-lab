"""Independent file/physical verification for exact literal-slice lab fixtures."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import types

MATRIX="51406033ce1c07659f2618563a49e1362458d56e7a8c7dc80ed58b188a5158fb"
SHARED_VERIFY="3ee3337c256de7da9602fbcebbec6f3252d1839bca2d659cc4f5b38fffbd170f"
SCOPE="one offline Linux sandbox worker; literal-owned [u8] plus i32 checked read only, no actual peek, Stage 1, Seed A, release or benchmark"
GROUPS=("runtime-index","decoded-payload","empty-payload","mixed-with-owned-record")
INPUTS={
    "runtime-index":(("i0",b"\x00",65),("i1",b"\x01",90),("i2",b"\x02",195),("i3",b"\x03",191),
                     ("extent",b"\x04",101),("high",b"\xff",101),("eof",b"",101)),
    "decoded-payload":(("i0",b"\x00",65),("i1",b"\x01",9),("i2",b"\x02",90),
                        ("extent",b"\x03",101),("eof",b"",101)),
    "empty-payload":(("i0",b"\x00",101),("i1",b"\x01",101),("eof",b"",101)),
    "mixed-with-owned-record":(("i0",b"0",76),("i1",b"1",77),("i2",b"2",78),
                               ("negative",b"/",101),("extent",b"3",101),("eof",b"",101)),
}
BASELINE={
    "shared-direct":(477,"1b5e2966475d1a257b3605cc432cc25f0addcd4cf1e6420ce66a13eeb6e0c2f7"),
    "shared-reordered":(477,"bb61a46389289bb0da37890a5f1d46cf6a8b4aadf80c1ae997d4c9394981796a"),
    "shared-build":(544,"b537fae2fcb73bb6b841ff60442793becaddacc22eee5ae1f96c383a210f563c"),
    "shared-preserve-exit42":(132,"de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179"),
    "shared-preserve-build-owned":(514,"e5b4ec92611c0a2af30810d20776040cdb13b7c80a05a1ddc33549111bd7faa3"),
    "shared-preserve-scalar-control":(461,"044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844"),
}
DOWN=b"\x48\x83\xec\x08"
UP=b"\x48\x83\xc4\x08"
MAX=8192


def need(x,why):
    if not x:
        raise ValueError(why)


def sha(x):
    return hashlib.sha256(x).hexdigest()


def helpers(repo):
    p=repo/"ci/verify_shared_record_lab.py"
    f=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(f,"rb") as h:
        st=os.fstat(h.fileno())
        need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=65536,"bounded prior verifier file required")
        raw=h.read(65537)
    need(len(raw)==st.st_size and sha(raw)==SHARED_VERIFY,"exact prior verification code changed")
    mod=types.ModuleType("pinned_shared_verifier")
    exec(compile(raw,str(p),"exec"),mod.__dict__)
    return mod,mod.previous_verifier(repo)


def file_input(shared,v,repo,name):
    if re.fullmatch(r"upstream/checked-slice/[a-z][a-z0-9-]{1,58}\.(laju|json)",name):
        with v.directory(repo) as root, v.directory("upstream",root) as upstream, v.directory("checked-slice",upstream) as scoped:
            return v.read(scoped,name.split("/")[-1])
    return shared.trusted_file(v,repo,name)


def signed(x):
    return int.from_bytes(x,"little",signed=True)


def literal(source):
    hits=re.findall(rb'\bprobe\("((?:[^"\\\r\n]|\\["\\nrt])*)",',source)
    need(len(hits)==1,"one pinned literal owner required")
    esc={ord('"'):ord('"'),ord('\\'):ord('\\'),ord('n'):10,ord('r'):13,ord('t'):9}
    raw=hits[0]
    out=bytearray()
    i=0
    while i<len(raw):
        x=raw[i]
        i+=1
        if x==92:
            need(i<len(raw) and raw[i] in esc,"unexpected literal escape")
            x=esc[raw[i]]
            i+=1
        need(x!=0,"raw zero not in the scope")
        out.append(x)
    need(len(out)<=MAX,"sized literal outside the scoped verifier")
    return bytes(out)


def inline(blob,entry,data):
    """Find the unique linked skip and full RIP pointer for these exact source bytes."""
    n=len(data)
    move=b"\xbe"+n.to_bytes(4,"little")
    jump=b"\xe9"+n.to_bytes(4,"little",signed=True)
    options=[]
    for ip in range(entry,len(blob)-4):
        start=ip+5
        end=start+n
        if blob[ip:start]!=jump or end>=len(blob) or blob[start:end]!=data:
            continue
        for lea in range(end,len(blob)-11):
            if (blob[lea:lea+3]==b"\x48\x8d\x3d" and blob[lea+7:lea+12]==move
                and lea+7+signed(blob[lea+3:lea+7])==start):
                options.append((ip,start,end,lea))
    need(len(options)==1,"cannot bind a unique skipped decoded RX span to the full RIP-relative pointer")
    return options[0]


def text_only(v,tool,item,raw,scope):
    """Disassemble only code ranges; the pinned raw literal is independently matched as data."""
    skip,start,end,lea=scope
    need(120<=skip<start<=end<=lea<len(raw),"unapproved decode range")
    fd=os.open("output.elf",v.F,dir_fd=item)
    try:
        need(v.bytes_fd(fd,MAX)==raw,"wrong static path bytes")
        out=[]
        for first,last in ((120,start),(end,len(raw))):
            r=subprocess.run([tool,"-D","-w","-z","-b","binary","-m","i386:x86-64",
                              "--start-address="+str(first),"--stop-address="+str(last),"--",f"/proc/self/fd/{fd}"],
                             env=v.TCENV,cwd="/",pass_fds=(fd,),stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=9)
            need(r.stderr==b"" and len(r.stdout)<=1048576,"unexpected disassembler output")
            next_=first
            for row in r.stdout.decode("ascii").splitlines():
                if not re.match(r"^\s+[a-f0-9]+:",row):
                    continue
                m=re.fullmatch(r"\s*([a-f0-9]+):[ \t]+((?:[0-9a-f]{2} *)+)\t+(.+?)\s*",row)
                need(m is not None,"unexpected instruction record")
                addr=int(m[1],16)
                code=bytes.fromhex(m[2])
                label=m[3]
                need(addr==next_ and 1<=len(code)<=15 and addr+len(code)<=last
                     and raw[addr:addr+len(code)]==code and "(bad)" not in label and ".byte" not in label,
                     "instruction coverage crosses data or cannot decode")
                next_=addr+len(code)
                out.append((addr,code))
            need(next_==last,"unchecked actual instruction bytes")
        need(v.bytes_fd(fd,MAX)==raw,"static file changed")
        return out
    finally:
        os.close(fd)


def shape(prog,entry,group,scope,decoded):
    skip,start,end,lea=scope
    ix={pos:i for i,(pos,_) in enumerate(prog)}
    need(len(ix)==len(prog) and all(pos in ix for pos in (entry,skip,end,lea))
         and all(not start<=p<end for p in ix),"text and decoded data overlap")
    def at(i):
        need(0<=i<len(prog),"missing adjacent machine instruction")
        return prog[i][1]
    def p(i):
        need(0<=i<len(prog),"missing adjacent machine instruction")
        return prog[i][0]
    s=ix[skip]
    i=ix[lea]
    n=len(decoded)
    need(at(s)==b"\xe9"+n.to_bytes(4,"little",signed=True) and p(s+1)==end,
         "actual skip does not land at first instruction outside owned literal")
    need(at(i-1)==b"\x89\xc2" and len(at(i))==7 and at(i)[:3]==b"\x48\x8d\x3d"
         and p(i)+7+signed(at(i)[3:])==start and at(i+1)==b"\xbe"+n.to_bytes(4,"little"),
         "live index/RDI/zero-extended RSI not available at exact call")
    mixed=group=="mixed-with-owned-record"
    j=i+2+mixed
    if mixed:
        need(at(s-1)==b"\x50" and at(i+2)==DOWN and at(j+1)==UP,"native slice call lost live operand and its pad")
    else:
        need(at(i+2)!=DOWN,"unexpected stack pad on direct input")
    need(len(at(j))==5 and at(j)[:1]==b"\xe8","wrong consumer of the slice arguments")
    leaf=p(j)+5+signed(at(j)[1:])
    need(120<=leaf<entry and leaf in ix,"signed call into wrong function or inline data")
    k=ix[leaf]
    want=(b"\x85\xd2",None,b"\x48\x63\xd2",b"\x48\x39\xf2",None,b"\x48\x01\xd7",
          None,b"\x0f\xb6\x07",b"\xc3",b"\xb8\x3c\0\0\0",b"\xbf\x65\0\0\0",b"\x0f\x05")
    for step,raw in enumerate(want):
        if raw is not None:
            need(at(k+step)==raw,"scope's ordered signed/u64/carry/i32 return path changed")
    trap=p(k+9)
    for step,op in ((1,0x78),(4,0x73),(6,0x72)):
        x=at(k+step)
        need(len(x)==2 and x[0]==op and p(k+step)+2+signed(x[1:])==trap,
             "negative, extent and carry guards must all hit the same trap before load")
    need(p(k+11)+len(at(k+11))==entry,"unexpected extra code between leaf and main")
    calls=[q for q,(_,b) in enumerate(prog) if b[:1]==b"\xe8" and len(b)==5]
    if mixed:
        need(len(calls)==2 and calls[1]==j and s<calls[0]<i-1,"live shared helper did not produce the signed index")
        other=calls[0]
        need(at(other-1)==DOWN and at(other+1)==UP and p(other)+5+signed(at(other)[1:])==120
             and at(other-2)==b"\x48\x8d\xbd"+(-96).to_bytes(4,"little",signed=True)
             and at(ix[120])==b"\x55","existing shared owner-to-callee pointer or padding changed")
        need(at(other+2)==b"\x89\xc2","EDX was not reached by the actual nested returned value")
    else:
        need(calls==[j],"unexpected extra calls in the bounds witness")
        need(any(p0>=end and p0<p(i-1) and b==b"\x0f\x05" for p0,b in prog),"live stdin read missing")
    return {"entry":entry,"leaf":leaf,"init_index":p(i-1),"skip_at":skip,"literal_start":start,
            "literal_end":end,"data_hex":decoded.hex(),"lea_at":lea,"call_at":p(j),"guards":[p(k+a) for a in (1,4,6)],
            "movzx_at":p(k+7),"trap_at":trap,"padded_live_operand":mixed,"direct_calls":[p(q) for q in calls],
            "instruction_count":len(prog)}


def verify(phase,repo,capture,prior_capture):
    shared,v=helpers(repo)
    raw=file_input(shared,v,repo,"upstream/checked-slice/cases.json")
    need(sha(raw)==MATRIX,"exact fixture manifest changed")
    cases=json.loads(raw)
    need(len(cases)==53,"case inventory changed")
    tool, evidence=v.trusted_objdump()
    cases_out={}; comparable={}; approved={}; runtime={}
    with v.directory(capture) as root,v.directory(prior_capture) as prior:
        roles=json.loads(v.read(root,"workers.json",512))
        ref=json.loads(v.read(prior,"workers.json",512))
        need(set(roles)=={"shared","packed","slice"} and roles["shared"]==ref["shared"]
             and roles["slice"] not in (roles["packed"],roles["shared"])
             and all(re.fullmatch(r"[0-9a-f]{64}",x) for x in roles.values()),"wrong pinned worker roles")
        need(set(os.listdir(root))==set(cases)|{"workers.json"}|({"native"} if phase=="after" else set()),"capture site inventory changed")
        for key,case in cases.items():
            src=file_input(shared,v,repo,case["file"])
            need((len(src),sha(src))==(case["bytes"],case["sha256"]),"wrong exact input bytes: "+key)
            status,had=case["status"],case["prior"]
            with v.directory(key,root) as item:
                keys={"input.laju","compiler.rc","compiler.stdout","compiler.stderr","compiler.sha256",
                      "before-names.json","after-names.json"}
                if had: keys|={"before.bin","before-id.json","after-id.json"}
                if had or status==0: keys.add("output.elf")
                need(set(os.listdir(item))==keys and v.read(item,"input.laju")==src and v.rc(item,"compiler.rc")==status,
                     "wrong capture shape or status: "+key)
                digest=(roles[case["worker"]]+"\n").encode("ascii")
                need(v.read(item,"compiler.sha256",65)==digest
                     and v.read(item,"compiler.stdout",8192)==v.read(item,"compiler.stderr",8192)==b"",
                     "unexpected compiler identity or streams: "+key)
                need(json.loads(v.read(item,"before-names.json",256))==(["program.elf"] if had else [])
                     and json.loads(v.read(item,"after-names.json",256))==(["program.elf"] if had or status==0 else []),
                     "actual compiler output inventory differs: "+key)
                if had:
                    need(v.read(item,"before.bin",256)==v.read(item,"output.elf",256)==v.SENTINEL
                         and v.ident(item,"before-id.json")==v.ident(item,"after-id.json"),"preset file modified: "+key)
                if status==0 and key!="shared-buffered-reference":
                    blob=v.read(item,"output.elf",MAX)
                    oldcase=case.get("previous_capture")
                    if oldcase:
                        with v.directory(oldcase,root if oldcase=="shared-buffered-reference" else prior) as old:
                            need(v.read(old,"input.laju")==src and v.rc(old,"compiler.rc")==0
                                 and v.read(old,"compiler.sha256",65)==(roles["shared"]+"\n").encode("ascii")
                                 and v.read(old,"output.elf",MAX)==blob,"actual previous output differs: "+key)
                        if oldcase in BASELINE:
                            need((len(blob),sha(blob))==BASELINE[oldcase],"historical fixed output drift: "+key)
                        comparable[key]={"relative_case":oldcase,"bytes":len(blob),"sha256":sha(blob)}
                    else:
                        group=key.removeprefix("slice-")
                        need(key=="slice-"+group and group in GROUPS,"no other product may run")
                        data=literal(src)
                        entry=v.text_entry(blob)
                        scope=inline(blob,entry,data)
                        geometry=shape(text_only(v,tool,item,blob,scope),entry,group,scope,data)
                        approved[group]={"elf_bytes":len(blob),"elf_sha256":sha(blob),"physical":geometry}
            cases_out[key]={"source_sha256":sha(src),"source_bytes":len(src),"status":status,
                            "worker":case["worker"],"unchanged_sentinel":had}
        need(set(approved)==set(GROUPS) and len({x["elf_sha256"] for x in approved.values()})==4
             and len(comparable)==14,"four verified native candidates and all old pairs required")
        if phase=="after":
            with v.directory("native",root) as applications:
                expected_names={group+"-"+n for group,items in INPUTS.items() for n,_,_ in items}
                need(set(os.listdir(applications))==expected_names and len(expected_names)==21,"wrong actual input inventory")
                for group,items in INPUTS.items():
                    for tag,data,status in items:
                        name=group+"-"+tag
                        with v.directory(name,applications) as item:
                            need(set(os.listdir(item))=={"input","app.sha256","runtime.rc","stdout","stderr"},
                                 "runtime receipt fields changed")
                            need(v.read(item,"input",2)==data and v.rc(item,"runtime.rc")==status
                                 and v.read(item,"app.sha256",65)==(approved[group]["elf_sha256"]+"\n").encode("ascii")
                                 and v.read(item,"stdout",8192)==v.read(item,"stderr",8192)==b"",
                                 "actual byte/EOF result or stream mismatch: "+name)
                        runtime[name]={"input_hex":data.hex(),"eof":not data,"status":status,"stdout_hex":"","stderr_hex":""}
    return {"phase":phase,"roles":roles,"cases":cases_out,"comparable":comparable,"approved":approved,
            "runtime":runtime,"disassembler":evidence,"actual_peek":False,"stage1":"not tested","scope":SCOPE}


def main():
    args=argparse.ArgumentParser()
    args.add_argument("phase",choices=("before","after"))
    for key in ("repo","capture","prior_capture"):
        args.add_argument(key,type=Path)
    a=args.parse_args()
    print(json.dumps(verify(a.phase,a.repo,a.capture,a.prior_capture),separators=(",",":"),sort_keys=True))


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,KeyError,struct.error,subprocess.SubprocessError) as ex:
        print("checked slice verifier refused: "+str(ex),file=sys.stderr)
        sys.exit(1)
