"""Separate read-only verifier. Never runs a compiler/captured ELF."""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

CAP=65536
REGISTRY="5104f2b6b3da22387aa8d2bfdb85e08bf6fd0dbfb212baffa57d77906a802da9"
OLD_SOURCE="302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd"
NEW_SOURCE="06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532"
SCOPE="native declaration-boundary comparison only; scratch layout is source/model only; no Seed A or Stage 1"
SENTINEL=b"Laju sandbox: preserve this existing output.\n"
D=os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_DIRECTORY
GROUPS={
    "exit42":("old-exit42","new-exit42"),
    "return41":("old-return41","new-return41"),
    "history":("old-scalar-control","new-scalar-control","new-build-scalar","new-build-comparison-scalar"),
    "custom":("old-helper-control","new-helper-control","new-header-pair-helper"),
}
NATIVE={"a":("history",b"A",b"C",74),"b":("history",b"B",b"D",75),"z":("history",b"Z",b"Z",97),
        "custom":("custom",b"",b"",42)}

def need(ok,why):
    if not ok: raise ValueError(why)

def sha(b):
    return hashlib.sha256(b).hexdigest()

@contextlib.contextmanager
def directory(path,parent=None):
    fd=os.open(path,D,dir_fd=parent)
    try: yield fd
    finally: os.close(fd)

def identity(st):
    return [st.st_dev,st.st_ino,st.st_mode,st.st_size,st.st_mtime_ns,st.st_ctime_ns]

def read(parent,name,max_size=CAP):
    fd=os.open(name,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0<=st.st_size<=max_size,"invalid ordinary verifier input")
        b=f.read(max_size+1)
        need(len(b)==st.st_size and identity(st)==identity(os.fstat(f.fileno())),"unstable verifier input")
        return b

def rc(fd,name):
    b=read(fd,name,5)
    need(re.fullmatch(rb"(?:0|[1-9][0-9]{0,2})\n",b) is not None,"invalid process receipt")
    x=int(b)
    need(x<=255,"process receipt exceeds byte exit range")
    return x

def sentinel(fd,name):
    h=json.loads(read(fd,name,512))
    need(type(h) is list and len(h)==6 and all(type(n) is int and n>=0 for n in h)
         and stat.S_ISREG(h[2]) and stat.S_IMODE(h[2])==0o600 and h[3]==len(SENTINEL),
         "invalid original sentinel identity")
    return h

def elf(b):
    need(64<=len(b)<=CAP and b[:7]==b"\x7fELF\x02\x01\x01","bad target ELF magic")
    kind,machine,version=struct.unpack_from("<HHI",b,16)
    entry,off=struct.unpack_from("<QQ",b,24)
    ent,num=struct.unpack_from("<HH",b,54)
    need((kind,machine,version,ent)==(2,62,1,56) and 1<=num<=4 and 64<=off<=len(b)-ent*num,
         "invalid static x86-64 executable table")
    backed=False
    for i in range(num):
        tag,flags,pos,vaddr,_,size,mem,_=struct.unpack_from("<IIQQQQQQ",b,off+ent*i)
        need(pos<=len(b) and size<=len(b)-pos and (tag!=1 or size<=mem)
             and tag not in (2,3) and not(tag in (1,0x6474e551) and (flags&3)==3),
             "unrecognised or unsafe target executable segment")
        if tag==1 and flags&1 and vaddr<=entry<vaddr+size: backed=True
    need(backed,"target entry lacks file-backed executable segment")

def repo_file(repo,name):
    m=re.fullmatch(r"upstream/(leading-records/)?([a-z][a-z0-9-]{1,58}\.(?:laju|md|json))",name)
    need(m is not None,"unrecognised approved source/reference path")
    with directory(repo) as home,directory("upstream",home) as source:
        if m[1] is None: return read(source,m[2])
        with directory("leading-records",source) as group: return read(group,m[2])

def cases(repo, root, phase):
    packed=repo_file(repo,"upstream/leading-records/cases.json")
    need(sha(packed)==REGISTRY,"case matrix changed after review")
    wanted=json.loads(packed)
    need(len(wanted)==31,"expected bounded 31-case A/B matrix")
    need(set(os.listdir(root))==set(wanted)|{"workers.json"}|({"native"} if phase=="after" else set()),
         "unrecognised case capture set")
    ids=json.loads(read(root,"workers.json",512))
    need(set(ids)=={"old","new"} and ids["old"]!=ids["new"]
         and all(re.fullmatch("[0-9a-f]{64}",v) for v in ids.values()),"conflicting worker receipts")
    sources={}
    outputs={}
    modes={}
    for name,item in wanted.items():
        worker,prior,status=item["worker"],item["prior"],item["status"]
        need(worker in ids and type(prior) is bool and status in (0,65,73)
             and (not prior if status==0 else True) and (prior if status==73 else True),"bad case contract")
        ref=repo_file(repo,item["file"])
        need(len(ref)==item["bytes"] and sha(ref)==item["sha256"],name+": approved source bytes changed")
        with directory(name,root) as c:
            fields={"input.laju","compiler.rc","compiler.stdout","compiler.stderr","compiler.sha256",
                    "before-names.json","after-names.json"}
            if prior: fields|={"before.bin","before-id.json","after-id.json"}
            if prior or status==0: fields.add("output.elf")
            need(set(os.listdir(c))==fields,name+": unexpected capture files after compile")
            need(read(c,"input.laju")==ref,name+": captured source did not match")
            need(read(c,"compiler.sha256",65)==(ids[worker]+"\n").encode("ascii"),name+": wrong case compiler")
            need(rc(c,"compiler.rc")==status,name+": not exact expected process result")
            need(read(c,"compiler.stdout",8192)==read(c,"compiler.stderr",8192)==b"",name+": unexpected compile streams")
            expected_before=["program.elf"] if prior else []
            expected_after=["program.elf"] if prior or status==0 else []
            need(json.loads(read(c,"before-names.json",256))==expected_before
                 and json.loads(read(c,"after-names.json",256))==expected_after,name+": unexpected write inventory")
            if prior:
                need(read(c,"before.bin",256)==read(c,"output.elf",256)==SENTINEL
                     and sentinel(c,"before-id.json")==sentinel(c,"after-id.json"),name+": original sentinel changed")
            if status==0:
                out=read(c,"output.elf")
                elf(out)
                outputs[name]=out
        sources[name]=ref
        modes[name]={"status":status,"unchanged_sentinel":prior,"input_bytes":len(ref),"input_sha256":sha(ref)}
    old=sources["old-canonical-original"]
    newer=sources["new-candidate-full"]
    need(len(old)==50622 and sha(old)==OLD_SOURCE and len(newer)==57335 and sha(newer)==NEW_SOURCE,
         "full-source origin mismatch")
    need(sources["new-canonical-original"]==old==sources["new-canonical-original-existing"]
         and sources["old-candidate-full"]==newer==sources["new-candidate-full-existing"],"wrong full-source cases")
    need(old[144:].startswith(b"struct Build {") and old[606:].startswith(b"struct Comparison {") and
         old[680:].startswith(b"fn peek("),"historical record boundaries changed")
    scalar=sources["old-scalar-control"]
    need(sources["new-scalar-control"]==scalar and scalar[:144]==old[:144]
         and sources["old-build-scalar"]==sources["new-build-scalar"]==old[:606]+scalar[144:]
         and sources["old-build-comparison-scalar"]==sources["new-build-comparison-scalar"]==old[:680]+scalar[144:],
         "source pairs do not isolate exact prior compiler records")
    bare=sources["old-helper-control"]
    typed=sources["new-header-pair-helper"]
    cut=b"fn read(seed: i32)"
    need(bare.count(cut)==typed.count(cut)==1 and bare[bare.index(cut):]==typed[typed.index(cut):]
         and typed==sources["old-header-pair-helper"] and bare==sources["new-helper-control"],
         "custom typed-record controls have a different helper body")
    need(set(outputs)=={n for ns in GROUPS.values() for n in ns},"unexpected executable became eligible")
    eq={}
    for group, ns in GROUPS.items():
        q=outputs[ns[0]]
        need(all(outputs[n]==q for n in ns),group+": byte equivalence failed")
        eq[group]={"sha256":sha(q),"bytes":len(q),"cases":list(ns)}
    spec=repo_file(repo,"upstream/vertical-slice.md")
    need(sha(spec)=="faa7968df9c2857728b7fbe55f79ed567db2b644f71c5f83f87e83d8e8acc771","golden source pin changed")
    blocks=[bytes.fromhex(x.decode("ascii")) for x in
            re.findall(rb"(?m)^"+b"\x60"*3+rb"text\n([a-f0-9\n]+?)^"+b"\x60"*3+rb"$",spec)]
    exact=[x for x in blocks if len(x)==132]
    need(len(exact)==1 and sha(exact[0])=="de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179",
         "golden source bytes changed")
    need(outputs["new-exit42"]==exact[0] and outputs["new-return41"]==exact[0][:126]+b"\x29"+exact[0][127:],
         "no-record literal fixture lost original byte output")
    need(eq["history"]["sha256"]=="044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844"
         and eq["history"]["bytes"]==461,"known dynamic scalar output changed")
    # No output from a full compiler-source case can be in either allowlisted run group.
    run={}
    if phase=="after":
        with directory("native",root) as all_runs:
            need(set(os.listdir(all_runs))==set(NATIVE),"wrong isolated runtime receipt inventory")
            for n,(g,inp,out,want) in NATIVE.items():
                with directory(n,all_runs) as d:
                    need(set(os.listdir(d))=={"input","app.sha256","runtime.rc","stdout","stderr"},"unexpected native receipt files")
                    a=read(d,"input",2); got=read(d,"stdout",8192); error=read(d,"stderr",8192)
                    code=rc(d,"runtime.rc")
                    need(a==inp and read(d,"app.sha256",65)==(eq[g]["sha256"]+"\n").encode("ascii")
                         and got==out and error==b"" and code==want,"native controlled output or exact executable changed")
                    run[n]={"group":g,"input_hex":a.hex(),"stdout_hex":got.hex(),"stderr_hex":error.hex(),"status":code}
    return {"phase":phase,"approved_app_sha256":{key:eq[key]["sha256"] for key in ("history","custom")},
            "per_case":modes,"workers":ids,"byte_equivalence":eq,"native":run,
            "full_compiler_source_accepted":False,"stage1_gate":"not-tested","scope":SCOPE}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("phase",choices=("before","after"))
    ap.add_argument("repo",type=Path)
    ap.add_argument("captures",type=Path)
    a=ap.parse_args()
    with directory(a.captures) as root:
        result=cases(a.repo,root,a.phase)
    print(json.dumps(result,separators=(",",":"),sort_keys=True))

if __name__=="__main__":
    try: main()
    except (OSError,ValueError,KeyError,struct.error) as e:
        print("leading-records verification refused: "+str(e),file=sys.stderr)
        sys.exit(1)
