"""Read-only independent receipt and instruction verifier for owned Stage 0."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys

PIN="966c197e44e33cc6157b97bec72aabee1d5532e2d889a1f4977a8f8fda31d895"
SENTINEL=b"Laju sandbox: preserve this existing output.\n"
D=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_DIRECTORY
F=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
CAP=65536
GRAPHS={"nested":(("a",b"A",178),("b",b"B",181),("z",b"Z",253)),
        "build":(("a",b"A",66),("b",b"B",67),("z",b"Z",91))}
TCENV={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"}
ABSENT_SCOPE="Owned immutable local, full typed initializer and i32 projection only; no Stage 1, references, or release"

def need(x,msg):
    if not x: raise ValueError(msg)
def sha(x):
    return hashlib.sha256(x).hexdigest()
def identity(s):
    return [s.st_dev,s.st_ino,s.st_mode,s.st_size,s.st_mtime_ns,s.st_ctime_ns]

@contextlib.contextmanager
def directory(name,parent=None):
    fd=os.open(name,D,dir_fd=parent)
    try: yield fd
    finally: os.close(fd)

def bytes_fd(fd,width=CAP):
    st=os.fstat(fd)
    need(stat.S_ISREG(st.st_mode) and 0<=st.st_size<=width,"invalid ordinary capture material")
    data=b""
    while len(data)<st.st_size:
        nxt=os.pread(fd,st.st_size-len(data),len(data))
        need(bool(nxt),"capture shortened during read")
        data+=nxt
    need(len(data)==st.st_size and identity(st)==identity(os.fstat(fd)),"unstable ordinary capture")
    return data

def read(fd,path,width=CAP):
    f=os.open(path,F,dir_fd=fd)
    try: return bytes_fd(f,width)
    finally: os.close(f)

def ident(fd,name):
    h=json.loads(read(fd,name,512))
    need(type(h) is list and len(h)==6 and all(type(x) is int and x>=0 for x in h)
         and stat.S_ISREG(h[2]) and stat.S_IMODE(h[2])==0o600 and h[3]==len(SENTINEL),"invalid sentinel metadata")
    return h

def rc(fd,name):
    b=read(fd,name,5)
    need(re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})\n",b) and int(b)<256,"invalid captured status")
    return int(b)

def trusted(repo,name):
    need(re.fullmatch(r"upstream/(?:(?:leading-records|owned-records)/)?[a-z][a-z0-9-]{1,58}\.(?:laju|json)",name),
         "unapproved verifier source path")
    parts=name.split("/")
    with directory(repo) as home,directory(parts[0],home) as root:
        if len(parts)==2:return read(root,parts[1])
        with directory(parts[1],root) as group:return read(group,parts[2])

def trusted_objdump():
    # Distro-owned tool on the trusted verifier, never inside producer or app.
    path=Path("/usr/bin/objdump").resolve(strict=True)
    need(path==Path("/usr/bin/x86_64-linux-gnu-objdump"),"unrecognised installed disassembler")
    st=path.stat()
    need(stat.S_ISREG(st.st_mode) and st.st_uid==0 and not st.st_mode&0o6022,
         "invalid hash-bound installed disassembler")
    records=[]
    for name in ("binutils-x86-64-linux-gnu.md5sums","binutils-x86-64-linux-gnu:amd64.md5sums"):
        p=Path("/var/lib/dpkg/info")/name
        if p.is_file():
            for line in p.read_text().splitlines():
                x=line.split(maxsplit=1)
                if len(x)==2 and x[1]=="usr/bin/x86_64-linux-gnu-objdump": records.append(x[0])
    need(len(records)==1,"missing or ambiguous installed binutils package checksum")
    raw=path.read_bytes()
    need(hashlib.md5(raw,usedforsecurity=False).hexdigest()==records[0],"installed disassembler checksum changed")
    r=subprocess.run([str(path),"--version"],env=TCENV,cwd="/",stdin=subprocess.DEVNULL,
                     stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True,timeout=5)
    version=r.stdout.decode("ascii").splitlines()[0]
    need(version.startswith("GNU objdump"),"not the approved GNU disassembler")
    return str(path),{"version":version,"sha256":sha(raw)}

def text_entry(blob):
    need(120<len(blob)<=8192 and blob[:7]==b"\x7fELF\x02\x01\x01","bad scoped ELF size/class")
    kind,machine,version=struct.unpack_from("<HHI",blob,16)
    entry,phoff=struct.unpack_from("<QQ",blob,24)
    ehsize,ents,num=struct.unpack_from("<HHH",blob,52)
    tag,flags,pos,vaddr,_,fs,ms,al=struct.unpack_from("<IIQQQQQQ",blob,64)
    need((kind,machine,version,phoff,ehsize,ents,num)==(2,62,1,64,64,56,1)
         and (tag,flags,pos,vaddr,fs,ms,al)==(1,5,0,0x400000,len(blob),len(blob),4096)
         and 120<=entry-vaddr<len(blob),"not the expected single-RX-segment output")
    return entry-vaddr

def disassemble(tool,case_fd,blob):
    # Raw x86-64 input mode: do not let this tool interpret ELF tables.
    # A retained NOFOLLOW fd and known ELF hash prevent path substitution.
    fd=os.open("output.elf",F,dir_fd=case_fd)
    try:
        need(bytes_fd(fd,8192)==blob,"static analysis did not receive approved file bytes")
        r=subprocess.run([tool,"-D","-w","-z","-b","binary","-m","i386:x86-64","--start-address=120",
                          "--stop-address="+str(len(blob)),"--",f"/proc/self/fd/{fd}"],
                         stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                         env=TCENV,cwd="/",pass_fds=(fd,),timeout=9,check=True)
        need(r.stderr==b"" and len(r.stdout)<=1048576,"unexpected disassembler output")
        need(bytes_fd(fd,8192)==blob,"static-analysis bytes changed")
    finally: os.close(fd)
    out=[]
    next_=120
    for row in r.stdout.decode("ascii").splitlines():
        if not re.match(r"^\s+[a-f0-9]+:",row): continue
        m=re.fullmatch(r"\s*([a-f0-9]+):[ \t]+((?:[0-9a-f]{2} *)+)\t+(.+?)\s*",row)
        need(m is not None,"unexpected instruction coverage row")
        addr=int(m[1],16); raw=bytes.fromhex(m[2]); mnemonic=m[3]
        need(addr==next_ and 1<=len(raw)<=15 and blob[addr:addr+len(raw)]==raw
             and "(bad)" not in mnemonic and ".byte" not in mnemonic,"non-contiguous or undecodable instruction")
        next_=addr+len(raw);out.append((addr,raw,mnemonic))
    need(next_==len(blob),"instruction coverage did not reach original file end")
    return out

def layout(data,name):
    m=re.search(rb"(?m)^struct "+name+rb" \{\n(.*?)^\}",data,flags=re.DOTALL)
    need(m is not None,"original declaration missing")
    pairs=re.findall(rb"(?m)^    ([a-z_][a-z_0-9]*): (u8|bool|i32|u32|usize),$",m[1])
    need(len(pairs)==len(m[1].splitlines()),"original shape is not the pinned primitive fixture")
    width={b"u8":1,b"bool":1,b"i32":4,b"u32":4,b"usize":8}
    end=0;align=1;fields={}
    for key,typ in pairs:
        w=width[typ];off=(end+w-1)//w*w
        fields[key.decode()]=(off,w);end=off+w;align=max(align,w)
    return (end+align-1)//align*align,fields

def stores_asm(segment,fields,extent):
    by_displacement={i-extent:(key,w) for key,(i,w) in fields.items()}
    memory=[]
    for _,raw,_ in segment:
        for prefix,width,sem in ((b"\x48\x89\x85",8,"store"),(b"\x89\x85",4,"store"),
                                 (b"\x88\x85",1,"store"),(b"\x8b\x85",4,"load")):
            if raw.startswith(prefix):
                need(len(raw)==len(prefix)+4,"wrong encoded field instruction length")
                dis=int.from_bytes(raw[-4:],"little",signed=True)
                need(dis in by_displacement and by_displacement[dis][1]==width,"field displacement or width changed")
                memory.append((sem,by_displacement[dis][0],width,dis))
    return memory

def shape(prog,entry,kind,source):
    actual_start={addr for addr,raw,text in prog}
    H=[addr for addr,raw,_ in prog if raw==b"\x55"]
    need(entry in actual_start and all(x<entry for x in H) and H and H[0]==120,
         "wrong function entry geometry")
    calls=[]
    for ix,(at,raw,_) in enumerate(prog):
        if len(raw)==5 and raw[0]==0xe8:
            dest=at+5+int.from_bytes(raw[1:],"little",signed=True)
            start=max(p for p in H+[entry] if p<=at)
            pad=ix>0 and ix+1<len(prog) and prog[ix-1][1]==b"\x48\x83\xec\x08" and prog[ix+1][1]==b"\x48\x83\xc4\x08"
            calls.append((start,dest,pad))
    if kind=="nested":
        size,fields=layout(source,b"Probe")
        need(size==24 and fields["result"]==(16,4) and len(H)==3,"nested source/frame geometry changed")
        wanted_calls=[(H[1],H[0],False),(H[2],H[1],True),(entry,H[2],False)]
        specs=[("inner",H[1],H[2],("result","tail","wide","truth","before","narrow"),1,"result"),
               ("outer",H[2],entry,("result","truth","wide","tail","narrow","before"),3,"result")]
    else:
        size,fields=layout(source,b"Build")
        need(size==128 and len(fields)==19 and fields["known_value"]==(68,4) and len(H)==1,
             "authentic Build source/frame geometry changed")
        wanted_calls=[(entry,H[0],False)]
        order=["known_value"]+[f for f in fields if f!="known_value"]
        specs=[("receive",H[0],entry,tuple(order),1,"known_value")]
    need(calls==wanted_calls,"nested/outer direct call or SysV padding changed")
    reserve=(size+15)//16*16
    extent=80+reserve
    found=[]
    nstores=0;nloads=0
    for name,start,end,wants,reads,project in specs:
        segment=[p for p in prog if start<=p[0]<end]
        allocations=[(pc,raw) for pc,raw,_ in segment if raw.startswith(b"\x48\x81\xec")]
        need(len(allocations)==1 and allocations[0][1]==b"\x48\x81\xec"+reserve.to_bytes(4,"little"),
             "physical private stack allocation missing/wrong")
        mem=stores_asm(segment,fields,extent)
        store_rows=[row for row in mem if row[0]=="store"]
        load_rows=[row for row in mem if row[0]=="load"]
        need([row[1] for row in store_rows]==list(wants) and len(load_rows)==reads and
             all(row[1]==project for row in load_rows),"actual stored fields or i32 projection differ")
        nstores+=len(store_rows);nloads+=len(load_rows)
        found.append({"name":name,"entry_offset":start,"reserve_bytes":reserve,"rbp_extent_bytes":extent,
                      "stores":[{"field":row[1],"width_bytes":row[2],"rbp_displacement":row[3]} for row in store_rows],
                      "loads":[{"field":row[1],"width_bytes":row[2],"rbp_displacement":row[3]} for row in load_rows]})
    all_reserves=[raw for _,raw,_ in prog if raw.startswith(b"\x48\x81\xec")]
    need(len(all_reserves)==len(specs),"unexpected physical owned frame")
    return {"record_bytes":size,"field_count":len(fields),"instruction_count":len(prog),
            "physical_field_stores":nstores,"physical_i32_loads":nloads,"frames":found,
            "direct_call_sites":len(calls),"padded_direct_calls":sum(pad for _,_,pad in calls)}

def verify(phase,repo,capture,c9_capture):
    matrix=trusted(repo,"upstream/owned-records/cases.json")
    need(sha(matrix)==PIN,"owned case table disagrees with reviewed input")
    specs=json.loads(matrix)
    need(len(specs)==27,"case count drift")
    tool,tool_record=trusted_objdump()
    with directory(capture) as base,directory(c9_capture) as prior:
        c9_ids=json.loads(read(prior,"workers.json",512))
        ids=json.loads(read(base,"workers.json",512))
        need(ids.get("c9")==c9_ids.get("new") and set(ids)=={"c9","owned"} and ids["c9"]!=ids["owned"]
             and all(re.fullmatch("[0-9a-f]{64}",val) for val in ids.values()),"case compiler identity changed")
        need(set(os.listdir(base))==set(specs)|{"workers.json"}|({"native"} if phase=="after" else set()),
             "wrong capture root members")
        summary={};oldbytes={};approved={};runtimes={}
        for name,s in specs.items():
            actual=trusted(repo,s["file"])
            need(len(actual)==s["bytes"] and sha(actual)==s["sha256"],"public fixture content changed")
            status=s["status"]; had=s["prior"]; positive=status==0
            with directory(name,base) as case:
                want={"input.laju","compiler.rc","compiler.stdout","compiler.stderr","compiler.sha256",
                      "before-names.json","after-names.json"}
                if had:want|={"before.bin","before-id.json","after-id.json"}
                if had or positive:want.add("output.elf")
                need(set(os.listdir(case))==want,name+": unexpected file artifacts")
                need(read(case,"input.laju")==actual and rc(case,"compiler.rc")==status,name+": wrong source or status")
                need(read(case,"compiler.sha256",65)==(ids[s["worker"]]+"\n").encode("ascii"),name+": compiler not the reviewed case flavour")
                need(read(case,"compiler.stdout",8192)==read(case,"compiler.stderr",8192)==b"",name+": compiler streams not empty")
                need(json.loads(read(case,"before-names.json",256))==(["program.elf"] if had else []) and
                     json.loads(read(case,"after-names.json",256))==(["program.elf"] if had or positive else []),
                     name+": wrong actual write inventory")
                if had:
                    need(read(case,"before.bin",256)==read(case,"output.elf",256)==SENTINEL
                         and ident(case,"before-id.json")==ident(case,"after-id.json"),name+": sentinel replaced")
                if positive:
                    bin=read(case,"output.elf",8192)
                    if "compare_c9_capture" in s:
                        with directory(s["compare_c9_capture"],prior) as previous:
                            need(read(previous,"input.laju")==actual and rc(previous,"compiler.rc")==0
                                 and read(previous,"compiler.sha256",65)==(ids["c9"]+"\n").encode("ascii"),
                                 name+": baseline case not same source and compiler")
                            need(read(previous,"output.elf",8192)==bin,name+": existing compiled bytes changed")
                        oldbytes[name]={"sha256":sha(bin),"bytes":len(bin)}
                    else:
                        need(name in ("owned-nested","owned-build"),"unapproved executable cannot run")
                        key=name.removeprefix("owned-")
                        if key=="build":
                            original=trusted(repo,"upstream/stage0.laju")
                            tail=trusted(repo,"upstream/owned-records/build-known-value-tail.laju")
                            need(actual==original[:606]+tail,"authentic historical Build source changed")
                        entry=text_entry(bin)
                        evidence=shape(disassemble(tool,case,bin),entry,key,actual)
                        approved[key]={"elf_sha256":sha(bin),"elf_bytes":len(bin),"geometry":evidence}
            summary[name]={"status":status,"source_sha256":sha(actual),"source_bytes":len(actual),"prior_file_unchanged":had}
        need(set(approved)==set(GRAPHS) and len(oldbytes)==5,"runtime allowlist or c9 coverage incomplete")
        if phase=="after":
            with directory("native",base) as runs:
                names={g+"-"+n for g in GRAPHS for n,_,_ in GRAPHS[g]}
                need(set(os.listdir(runs))==names,"wrong runtime files")
                for g,graph in GRAPHS.items():
                    for label,inp,expected in graph:
                        name=g+"-"+label
                        with directory(name,runs) as case:
                            need(set(os.listdir(case))=={"input","app.sha256","runtime.rc","stdout","stderr"},"unapproved runtime capture fields")
                            need(read(case,"input",2)==inp and read(case,"app.sha256",65)==(approved[g]["elf_sha256"]+"\n").encode("ascii")
                                 and rc(case,"runtime.rc")==expected and read(case,"stdout",8192)==read(case,"stderr",8192)==b"",
                                 name+": wrong actual runtime bytes or status")
                            runtimes[name]={"input_hex":inp.hex(),"status":expected,"stdout_hex":"","stderr_hex":""}
    return {"phase":phase,"workers":ids,"case_receipts":summary,"c9_exact_output":oldbytes,
            "approved":approved,"runtime":runtimes,"trusted_disassembler":tool_record,
            "stage1_gate":"not-tested","scope":ABSENT_SCOPE}

def main():
    a=argparse.ArgumentParser()
    a.add_argument("phase",choices=("before","after"))
    a.add_argument("repo",type=Path)
    a.add_argument("capture",type=Path)
    a.add_argument("c9_capture",type=Path)
    x=a.parse_args()
    print(json.dumps(verify(x.phase,x.repo,x.capture,x.c9_capture),sort_keys=True,separators=(",",":")))

if __name__=="__main__":
    try: main()
    except (OSError,ValueError,KeyError,struct.error,subprocess.SubprocessError) as ex:
        print("owned-record verifier refused: "+str(ex),file=sys.stderr)
        sys.exit(1)
