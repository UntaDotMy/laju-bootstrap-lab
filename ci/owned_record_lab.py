"""Trusted outer supervisor for the exact owned-record lab comparison."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

LAB="UntaDotMy/laju-bootstrap-lab"
BRANCH="refs/heads/experiment/stage0-owned-immutable-record-v1"
PREVIOUS_LAUNCHER="b3a1b2be1f2c8d9e1b5590440b12d27673cb07fe892556af01d90bd57a399c24"
ORIGINAL_TRANSLATOR="a6ec2f1ecba752fe669e95da478b5a6ed5de60dfcbd136ae1f4b8b5a42409dce"
ORIGINAL_SOURCE="302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd"
DECLARATION_SOURCE="06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532"
OWNED_SOURCE="2872face2b9ca5694304418f5bc99675bb9d97b7d2694988d749c283ca664d62"
RELAY="52d86e37792bafa1dea99add204bce2ef7e3f19eafd5a53ed5da6bf1c7d658b4"
MATRIX="966c197e44e33cc6157b97bec72aabee1d5532e2d889a1f4977a8f8fda31d895"
PY="/usr/bin/python3"
SCOPE="one sandbox worker, bounded owned immutable fields only; no formal Seed A, Stage 1, product release, or benchmark"
INPUTS={"nested":(("a",b"A",178),("b",b"B",181),("z",b"Z",253)),
        "build":(("a",b"A",66),("b",b"B",67),("z",b"Z",91))}

def need(x,why):
    if not x: raise RuntimeError(why)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def raw_regular(path,max_size=65536):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        a=os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0<=a.st_size<=max_size,"unapproved launch file")
        raw=f.read(max_size+1)
        need(len(raw)==a.st_size and f.tell()==a.st_size,"invalid launch file size")
        return raw

def load_lab(repo):
    p=repo/"ci/leading_records.py"
    need(sha(raw_regular(p))==PREVIOUS_LAUNCHER,"previous reviewed launcher changed")
    spec=importlib.util.spec_from_file_location("reviewed_record_gate",p)
    need(spec is not None and spec.loader is not None,"missing previous launcher")
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def derive_exact_relay(raw):
    need(sha(raw)==ORIGINAL_TRANSLATOR,"original translator is not the reviewed version")
    old=(f'SOURCE_SHA = "{ORIGINAL_SOURCE}"\nSOURCE_SIZE = 50622\n').encode("ascii")
    new=(f'SOURCE_PINS = {{50622: "{ORIGINAL_SOURCE}", 57335: "{DECLARATION_SOURCE}", 64149: "{OWNED_SOURCE}"}}\n'
         f'SOURCE_SIZE = 64149\n').encode("ascii")
    a=b"require(len(src) == SOURCE_SIZE and hashlib.sha256(src).hexdigest() == SOURCE_SHA,"
    b=b"require(SOURCE_PINS.get(len(src)) == hashlib.sha256(src).hexdigest(),"
    need(raw.count(old)==raw.count(a)==1,"old exact-pinning seam absent")
    derived=raw.replace(old,new,1).replace(a,b,1)
    need(sha(derived)==RELAY,"exact-only relay digest changed")
    return derived

def source_path(repo,name):
    special={"upstream/stage0.laju","upstream/stage0-records.laju","upstream/stage0-owned-records.laju",
             "upstream/exit42.laju","upstream/return41.laju"}
    need(name in special or re.fullmatch(r"upstream/(?:leading-records|owned-records)/[a-z][a-z0-9-]{1,58}\.laju",name),
         "unreviewed fixture path")
    return repo/name

def verify(base,repo,captures,c9,phase,d):
    b=base.demand([PY,"-I","-S","-B",str(repo/"ci/verify_owned_record_lab.py"),phase,
                   str(repo),str(captures),str(c9)],d)
    return json.loads(b)

def run_owned(base,prior,repo,d,quota,docker):
    # Run the independently checked originals before trying any owned operation.
    c9_gate=prior.experiment(base,repo,d,quota,docker)
    need(c9_gate["original"]["verifier"]["cases_checked"]==5 and
         c9_gate["verification"]["phase"]=="after" and len(c9_gate["verification"]["per_case"])==31
         and c9_gate["verification"]["full_compiler_source_accepted"] is False,
         "original/declaration gates did not finish")
    need(set(docker.exact_images)=={"build","compiler","application"},"reviewed shared runner images unavailable")
    c9=d/"record-variant-host"
    c9_bin,_=base.small_read(c9,base.MAX_COMPILER)
    c9_digest=sha(c9_bin)
    need(c9_digest==c9_gate["candidate"]["sha256"],"declaration compiler copy changed")
    base.stage("owned-records/old-gates-complete",{"original_cases":5,"declaration_cases":31,"declaration_host_sha256":c9_digest})

    source=base.known(repo/"upstream/stage0-owned-records.laju",OWNED_SOURCE)
    need(len(source)==64149,"owned candidate source byte count changed")
    six=d/"owned-six-only"
    six.mkdir(mode=0o700)
    for name,pin in base.PINS.items():
        p=repo/name
        b=base.known(p,pin)
        if name=="upstream/stage0.laju": b=source
        if name=="bridge/translate.py": b=derive_exact_relay(b)
        base.fresh(six/p.name,b,0o444)
    out=quota/"owned-host"
    out.mkdir(mode=0o700)
    b=docker.run(docker.exact_images["build"],"/bin/sh",[(six,"/src",True),(out,"/out",False)],
                 ("/src/build-only.sh","gcc"),build=True)
    base.allow_status(b,0,"owned-records/build-candidate")
    need(set(x.name for x in out.iterdir())=={"stage0-host","stage0.c"},"owned host build output inventory changed")
    binary,_=base.small_read(out/"stage0-host",base.MAX_COMPILER)
    translated,_=base.small_read(out/"stage0.c",base.MAX_COMPILER)
    base.check_static_x64(binary,base.MAX_COMPILER)
    need(bool(translated) and sha(binary)!=c9_digest,"empty or identical owned build")
    new=d/"owned-compiler"
    base.fresh(new,binary,0o500)
    candidate={"source_sha256":OWNED_SOURCE,"source_bytes":len(source),"compiler_sha256":sha(binary),
               "compiler_bytes":len(binary),"translation_sha256":sha(translated),"translation_bytes":len(translated),
               "relay_sha256":RELAY,"supervisor_wall_seconds":b[3]}
    base.stage("owned-records/candidate",candidate)

    case_bytes=base.known(repo/"upstream/owned-records/cases.json",MATRIX)
    cases=json.loads(case_bytes)
    need(len(cases)==27,"wrong reviewed owned case count")
    c9_cap=d/"leading-records-captures"
    capture=d/"owned-captures"
    capture.mkdir(mode=0o700)
    ids={"c9":c9_digest,"owned":sha(binary)}
    paths={"c9":c9,"owned":new}
    base.fresh(capture/"workers.json",base.canonical(ids).encode("ascii"))
    for name,item in cases.items():
        need(re.fullmatch("[a-z][a-z0-9-]{1,59}",name),"bad owned case label")
        src=base.known(source_path(repo,item["file"]),item["sha256"])
        need(len(src)==item["bytes"],"approved owned fixture size changed")
        engine=paths[item["worker"]]
        id_=ids[item["worker"]]
        need(sha(base.small_read(engine,base.MAX_COMPILER)[0])==id_,"owned case compiler changed")
        i=d/("owned-"+name+".laju")
        base.fresh(i,src,0o444)
        o=quota/("owned-"+name)
        o.mkdir(mode=0o700)
        c=capture/name
        c.mkdir(mode=0o700)
        output=o/"program.elf"
        if item["prior"]:
            base.fresh(output,base.SENTINEL)
            sent,st=base.small_read(output,base.MAX_SOURCE)
            base.fresh(c/"before.bin",sent)
            base.fresh(c/"before-id.json",base.canonical(base.identity(st)).encode("ascii"))
        initial=sorted(p.name for p in o.iterdir())
        r=docker.run(docker.exact_images["compiler"],"/bin/worker",
                     [(engine,"/bin/worker",True),(i,"/in/input.laju",True),(o,"/out",False)])
        # Unexpected full-source success or an internal/trapped failure cannot
        # publish a good case report or reach runtime admission.
        base.allow_status(r,item["status"],"owned-records/compile "+name,quiet=True)
        final=sorted(p.name for p in o.iterdir())
        need(set(final)<=base.NAMES,"unexpected owned output write")
        for path,raw in (("input.laju",base.small_read(i,base.MAX_SOURCE)[0]),("compiler.rc",f"{r[0]}\n".encode("ascii")),
                         ("compiler.stdout",r[1]),("compiler.stderr",r[2]),("compiler.sha256",(id_+"\n").encode("ascii")),
                         ("before-names.json",base.canonical(initial).encode("ascii")),("after-names.json",base.canonical(final).encode("ascii"))):
            base.fresh(c/path,raw)
        product=None
        if "program.elf" in final:
            product,st=base.small_read(output,base.MAX_SOURCE)
            need(stat.S_IMODE(st.st_mode)==0o600,"owned output mode changed")
            base.fresh(c/"output.elf",product)
            if item["prior"]:
                base.fresh(c/"after-id.json",base.canonical(base.identity(st)).encode("ascii"))
        base.stage("owned-records/actual-compile",{"case":name,"worker":item["worker"],"worker_sha256":id_,
                   "source_sha256":sha(src),"source_bytes":len(src),"status":r[0],"before_names":initial,"after_names":final,
                   "output_sha256":sha(product) if product is not None else None,
                   "output_bytes":len(product) if product is not None else None,"supervisor_wall_seconds":r[3]})
    pre=verify(base,repo,capture,c9_cap,"before",d)
    base.stage("owned-records/independent-physical-verify",pre)
    # Only these two hashes/ELFs, after strict static disassembly proof, may be
    # copied into an execution sandbox, never a full compiler-source result.
    runs=capture/"native"
    runs.mkdir(mode=0o700)
    for group,inputs in INPUTS.items():
        pin=pre["approved"][group]["elf_sha256"]
        raw=base.known(capture/("owned-"+group)/"output.elf",pin)
        base.check_static_x64(raw,base.MAX_SOURCE)
        exact=d/("owned-app-"+group+".elf")
        base.fresh(exact,raw,0o500)
        for symbol,data,expected in inputs:
            base.known(exact,pin)
            r=docker.run(docker.exact_images["application"],"/bin/app",[(exact,"/bin/app",True)],input_data=data)
            base.known(exact,pin)
            need(r[0]==expected and r[1]==r[2]==b"","actual owned application failed declared behavior")
            case=runs/(group+"-"+symbol)
            case.mkdir(mode=0o700)
            for name,b in (("input",data),("app.sha256",(pin+"\n").encode("ascii")),("runtime.rc",f"{r[0]}\n".encode("ascii")),
                           ("stdout",r[1]),("stderr",r[2])):
                base.fresh(case/name,b)
            base.stage("owned-records/actual-native",{"case":group+"-"+symbol,"input_hex":data.hex(),"status":r[0],
                       "stdout_hex":r[1].hex(),"stderr_hex":r[2].hex(),"app_sha256":pin,"supervisor_wall_seconds":r[3]})
    after=verify(base,repo,capture,c9_cap,"after",d)
    return {"old_declaration_gate":c9_gate["verification"],"original_gate":c9_gate["original"]["verifier"],
            "candidate":candidate,"review":after,"scope":SCOPE}

def main():
    a=argparse.ArgumentParser()
    a.parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")==LAB and os.environ.get("GITHUB_REF")==BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") in ("create","push","workflow_dispatch"),
         "only approved GitHub hosted owned-record lab branch")
    need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64","Linux x86-64 only")
    info=Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in info and 'VERSION_ID="24.04"' in info,"Ubuntu 24.04 only")
    rev=os.environ["GITHUB_SHA"]; run=os.environ["GITHUB_RUN_ID"]; version=os.environ.get("ImageVersion","not-reported")
    need(re.fullmatch("[a-f0-9]{40}",rev) and re.fullmatch("[0-9]+",run)
         and re.fullmatch("[0-9a-zA-Z_.-]+",version),"invalid CI event commit/run")
    repo=Path(__file__).resolve().parents[1]
    need(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)==repo,"unexpected checkout path")
    prior=load_lab(repo)
    base=prior.load_base(repo)
    check=base.demand(["/usr/bin/git","-C",str(repo),"rev-parse","--verify","HEAD^{commit}"],repo)
    need(check.decode("ascii").strip()==rev,"event checkout did not match")
    class Images(base.Docker):
        def __init__(self,x):
            super().__init__(x)
            self.exact_images={}
        def image(self,path,key):
            need(key not in self.exact_images,"shared image already exists")
            ref=super().image(path,key)
            self.exact_images[key]=ref
            return ref
    tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-owned-fields-",dir=tmp) as t:
        d=Path(t)
        need(base.safe_docker_path(d)==str(d) and d.stat().st_uid==os.getuid() and stat.S_IMODE(d.stat().st_mode)==0o700,
             "private scratch permissions invalid")
        cli=Images(d)
        base.stage("owned-records/runner",{"run_id":run,"lab_commit":rev,"image_version":version,
                   "kernel":os.uname().release,"docker":cli.engine,"host_compiler":"gcc","scope":SCOPE})
        with base.quota(d,cli.uid,cli.gid) as quota:
            try: result=run_owned(base,prior,repo,d,quota,cli)
            finally: cli.cleanup()
    result.update(run_id=run,lab_commit=rev)
    base.stage("OWNED-RECORDS-EVIDENCE",result)

if __name__=="__main__":
    try: main()
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as ex:
        print("OWNED RECORD LAB BLOCKED "+json.dumps({"scope":SCOPE,"why":str(ex)[:2100]},sort_keys=True),flush=True)
        sys.exit(1)
