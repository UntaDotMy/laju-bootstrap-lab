"""Trusted fixed-scope CI launcher for byte-equivalent compaction and checked slices."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import types

LAB="UntaDotMy/laju-bootstrap-lab"
BRANCH="refs/heads/experiment/stage0-checked-immutable-slice-v1"
SHARED_LAUNCH="ea9397e0bb0f26006a13940f9cc47ab92595e9d1934ed1039bf13aade24bbb4c"
SHARED_VERIFY="3ee3337c256de7da9602fbcebbec6f3252d1839bca2d659cc4f5b38fffbd170f"
ORIGINAL_TOOL="a6ec2f1ecba752fe669e95da478b5a6ed5de60dfcbd136ae1f4b8b5a42409dce"
PINS={
    50622:"302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd",
    57335:"06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532",
    64149:"2872face2b9ca5694304418f5bc99675bb9d97b7d2694988d749c283ca664d62",
    65019:"2078c91956fbb0cb74b38415bb6834847f8efb53c7f09d58ebd796575eeba06d",
    63260:"1d0728d027e0fa66c7c55c5c358d2cb1b6ca79c2031be9b95e27be12a34f69ce",
    65498:"081b93558b665936d514589bbc85ba70658ddf2a3f48df7719b27460179c8a7a",
}
RELAY="4193fec8031e42bfd1795791c5f3a3ad98cc263b0ae163677769c4d62d0f7fa1"
MATRIX="51406033ce1c07659f2618563a49e1362458d56e7a8c7dc80ed58b188a5158fb"
VERIFIER="1ffef6a5789a44e373e7a8e6549e2c96b992ccd09562766ee1b372322788ee6f"
GROUPS=("runtime-index","decoded-payload","empty-payload","mixed-with-owned-record")
SCOPE="one sandbox worker; fixed immutable literal slice read only, not actual peek, Stage 1, Seed A, production or benchmark"
PY="/usr/bin/python3"


def need(ok,msg):
    if not ok: raise RuntimeError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinload(path,pin,role):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and 0<before.st_size<=65536,"invalid locked verifier input")
        raw=stream.read(65537)
        end=os.fstat(stream.fileno())
        need(len(raw)==before.st_size and before.st_mtime_ns==end.st_mtime_ns and before.st_ctime_ns==end.st_ctime_ns
             and sha(raw)==pin,"exact reviewed code changed: "+role)
    module=types.ModuleType(role)
    exec(compile(raw,str(path),"exec"),module.__dict__)
    return module


def tower(repo):
    pinload(repo/"ci/verify_shared_record_lab.py",SHARED_VERIFY,"previous_public_receipts")
    shared=pinload(repo/"ci/shared_record_lab.py",SHARED_LAUNCH,"previous_shared_launcher")
    owned=shared.load_owned(repo)
    ab=owned.load_lab(repo)
    base=ab.load_base(repo)
    return shared,owned,ab,base


def relay(raw):
    need(sha(raw)==ORIGINAL_TOOL,"original locked translator changed")
    old=(f'SOURCE_SHA = "{PINS[50622]}"\nSOURCE_SIZE = 50622\n').encode("ascii")
    # Use explicit integer keys and quoted string values. No other lexer, parser,
    # statement or lowering line changes in the exact original translator.
    new=("SOURCE_PINS = {"+", ".join(f'{n}: "{pin}"' for n,pin in PINS.items())+"}\nSOURCE_SIZE = 65498\n").encode("ascii")
    match=b"require(len(src) == SOURCE_SIZE and hashlib.sha256(src).hexdigest() == SOURCE_SHA,"
    guard=b"require(SOURCE_PINS.get(len(src)) == hashlib.sha256(src).hexdigest(),"
    need(raw.count(old)==raw.count(match)==1,"fixed relay replacement seams missing")
    out=raw.replace(old,new,1).replace(match,guard,1)
    need(sha(out)==RELAY,"only the exact six reviewed length/hash pairs may be selected")
    return out


def case_src(repo,file):
    fixed={"upstream/stage0.laju","upstream/stage0-records.laju","upstream/stage0-owned-records.laju",
           "upstream/stage0-shared-records.laju","upstream/stage0-packed-emitters.laju",
           "upstream/stage0-checked-slice.laju","upstream/exit42.laju"}
    need(file in fixed or re.fullmatch(r"upstream/(?:leading-records|owned-records|shared-records|checked-slice)/[a-z][a-z0-9-]{1,58}\.laju",file),
         "unreviewed stage source path")
    return repo/file


def compile_host(base,repo,d,quota,docker,flavor,source_bytes,file):
    expected=PINS[source_bytes]
    core=base.known(repo/file,expected)
    need(len(core)==source_bytes,"new pinned compiler input size mismatch")
    src=d/("slice-six-only-"+flavor)
    src.mkdir(mode=0o700)
    for rel,pin in base.PINS.items():
        fn=repo/rel
        data=base.known(fn,pin)
        if rel=="upstream/stage0.laju": data=core
        if rel=="bridge/translate.py": data=relay(data)
        base.fresh(src/fn.name,data,0o444)
    out=quota/("slice-host-"+flavor)
    out.mkdir(mode=0o700)
    r=docker.run(docker.exact_images["build"],"/bin/sh",[(src,"/src",True),(out,"/out",False)],
                 ("/src/build-only.sh","gcc"),build=True)
    base.allow_status(r,0,"checked-slice/build "+flavor)
    need({x.name for x in out.iterdir()}=={"stage0-host","stage0.c"},"candidate build inventory changed")
    code,_=base.small_read(out/"stage0-host",base.MAX_COMPILER)
    text,_=base.small_read(out/"stage0.c",base.MAX_COMPILER)
    base.check_static_x64(code,base.MAX_COMPILER)
    need(bool(text),"candidate translator returned empty source")
    worker=d/("slice-compiler-"+flavor)
    base.fresh(worker,code,0o500)
    meta={"worker":flavor,"source_bytes":source_bytes,"source_sha256":expected,"elf_bytes":len(code),"elf_sha256":sha(code),
          "translation_bytes":len(text),"translation_sha256":sha(text),"relay_sha256":RELAY,"supervisor_wall_seconds":r[3]}
    base.stage("checked-slice/candidate",meta)
    return worker,meta


def evidence(base,repo,work,cap,prior,phase):
    raw=base.demand([PY,"-I","-S","-B",str(repo/"ci/verify_checked_slice_lab.py"),phase,str(repo),str(cap),str(prior)],
                    work)
    return json.loads(raw)


def run_slice(base,previous,owned,ab,expectations,repo,d,quota,docker):
    old=previous.run_shared(base,owned,ab,repo,d,quota,docker)
    need(old["review"]["phase"]=="after" and len(old["review"]["cases"])==39 and len(old["review"]["runtime"])==9
         and set(docker.exact_images)=={"build","compiler","application"},"shared baseline/preflights did not finish")
    shared=d/"shared-compiler"
    shared_digest=sha(base.small_read(shared,base.MAX_COMPILER)[0])
    need(shared_digest==old["candidate"]["compiler_sha256"]==old["review"]["workers"]["shared"],
         "exact prior shared baseline compiler identity drift")
    base.stage("checked-slice/prior-gates-complete",{"shared_sha256":shared_digest,"shared_cases":39,"shared_native":9})
    packed,a=compile_host(base,repo,d,quota,docker,"packed",63260,"upstream/stage0-packed-emitters.laju")
    slice_,b=compile_host(base,repo,d,quota,docker,"slice",65498,"upstream/stage0-checked-slice.laju")
    need(b["elf_sha256"] not in (a["elf_sha256"],shared_digest) and a["translation_sha256"]!=b["translation_sha256"],
         "feature compiler could not be distinguished from the already checked tools")
    paths={"shared":shared,"packed":packed,"slice":slice_}
    ids={"shared":shared_digest,"packed":a["elf_sha256"],"slice":b["elf_sha256"]}
    cases=json.loads(base.known(repo/"upstream/checked-slice/cases.json",MATRIX))
    need(len(cases)==53,"unreviewed exact fixture table length")
    capture=d/"slice-captures"
    capture.mkdir(mode=0o700)
    base.fresh(capture/"workers.json",base.canonical(ids).encode("ascii"))
    for key,s in cases.items():
        need(re.fullmatch(r"[a-z][a-z0-9-]{1,59}",key),"invalid confined fixture label")
        src=base.known(case_src(repo,s["file"]),s["sha256"])
        need(len(src)==s["bytes"],"unapproved fixture byte count")
        worker=paths[s["worker"]]
        need(sha(base.small_read(worker,base.MAX_COMPILER)[0])==ids[s["worker"]],"compiler witness digest changed")
        inp=d/("slice-"+key+".laju")
        base.fresh(inp,src,0o444)
        out=quota/("slice-"+key)
        out.mkdir(mode=0o700)
        case=capture/key
        case.mkdir(mode=0o700)
        product=out/"program.elf"
        if s["prior"]:
            base.fresh(product,base.SENTINEL)
            before,st=base.small_read(product,base.MAX_SOURCE)
            base.fresh(case/"before.bin",before)
            base.fresh(case/"before-id.json",base.canonical(base.identity(st)).encode("ascii"))
        names=sorted(x.name for x in out.iterdir())
        r=docker.run(docker.exact_images["compiler"],"/bin/worker",[(worker,"/bin/worker",True),
                     (inp,"/in/input.laju",True),(out,"/out",False)])
        base.allow_status(r,s["status"],"checked-slice/compile "+key,quiet=True)
        final=sorted(x.name for x in out.iterdir())
        need(final==(["program.elf"] if s["prior"] or s["status"]==0 else []),"unexpected product after compile")
        facts=(("input.laju",base.small_read(inp,base.MAX_SOURCE)[0]),("compiler.rc",f"{r[0]}\n".encode("ascii")),
               ("compiler.stdout",r[1]),("compiler.stderr",r[2]),("compiler.sha256",(ids[s["worker"]]+"\n").encode("ascii")),
               ("before-names.json",base.canonical(names).encode("ascii")),("after-names.json",base.canonical(final).encode("ascii")))
        for fname,raw in facts:
            base.fresh(case/fname,raw)
        app=None
        if "program.elf" in final:
            app,st=base.small_read(product,base.MAX_SOURCE)
            need(stat.S_IMODE(st.st_mode)==0o600,"incorrect candidate output mode")
            base.fresh(case/"output.elf",app)
            if s["prior"]: base.fresh(case/"after-id.json",base.canonical(base.identity(st)).encode("ascii"))
        base.stage("checked-slice/actual-compile",{"case":key,"worker":s["worker"],"worker_sha256":ids[s["worker"]],
                   "source_bytes":len(src),"source_sha256":sha(src),"status":r[0],"before_names":names,"after_names":final,
                   "output_bytes":len(app) if app is not None else None,
                   "output_sha256":sha(app) if app is not None else None,"supervisor_wall_seconds":r[3]})
    prior=d/"shared-captures"
    check=evidence(base,repo,d,capture,prior,"before")
    need(check["phase"]=="before" and check["roles"]==ids and set(check["approved"])==set(GROUPS),
         "exact physical verifier did not approve the four programs")
    base.stage("checked-slice/independent-physical",check)
    runs=capture/"native"
    runs.mkdir(mode=0o700)
    for group in GROUPS:
        pin=check["approved"][group]["elf_sha256"]
        program=base.known(capture/("slice-"+group)/"output.elf",pin)
        base.check_static_x64(program,base.MAX_SOURCE)
        app=d/("slice-app-"+group+".elf")
        base.fresh(app,program,0o500)
        for label,data,status in expectations.INPUTS[group]:
            base.known(app,pin)
            r=docker.run(docker.exact_images["application"],"/bin/app",[(app,"/bin/app",True)],input_data=data or None)
            base.known(app,pin)
            need(r[0]==status and r[1]==r[2]==b"","real literal bounds result changed")
            key=group+"-"+label
            item=runs/key
            item.mkdir(mode=0o700)
            for fname,raw in (("runtime.rc",f"{r[0]}\n".encode("ascii")),("input",data),
                              ("app.sha256",(pin+"\n").encode("ascii")),("stdout",r[1]),("stderr",r[2])):
                base.fresh(item/fname,raw)
            base.stage("checked-slice/actual-native",{"case":key,"input_hex":data.hex(),"eof":not data,"status":r[0],
                       "app_sha256":pin,"stdout_hex":"","stderr_hex":"","supervisor_wall_seconds":r[3]})
    after=evidence(base,repo,d,capture,prior,"after")
    need(after["phase"]=="after" and after["approved"]==check["approved"] and len(after["runtime"])==21,
         "post-native proof did not cover the exact earlier artifact allowlist")
    return {"packed":a,"slice":b,"verification":after,"scope":SCOPE}


def main():
    argparse.ArgumentParser().parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")==LAB and os.environ.get("GITHUB_REF")==BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") in ("create","push","workflow_dispatch"),
         "this source is only approved on the exact lab GitHub hosted branch")
    need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64", "Linux x86-64 required")
    lines=Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in lines and 'VERSION_ID="24.04"' in lines,"Ubuntu 24.04 required")
    rev=os.environ["GITHUB_SHA"]
    run=os.environ["GITHUB_RUN_ID"]
    version=os.environ.get("ImageVersion","not-reported")
    need(re.fullmatch("[a-f0-9]{40}",rev) and re.fullmatch("[0-9]+",run)
         and re.fullmatch("[0-9a-zA-Z_.-]+",version),"untrusted event run identity")
    repo=Path(__file__).resolve().parents[1]
    need(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)==repo,"wrong lab checkout")
    previous,owned,ab,base=tower(repo)
    expectations=pinload(repo/"ci/verify_checked_slice_lab.py",VERIFIER,"checked_literal_receipts")
    need(set(expectations.INPUTS)==set(GROUPS) and sum(len(v) for v in expectations.INPUTS.values())==21,
         "unreviewed exact runtime schedule")
    current=base.demand(["/usr/bin/git","-C",str(repo),"rev-parse","--verify","HEAD^{commit}"],repo)
    need(current.decode("ascii").strip()==rev,"event commit and exact checkout differ")
    class Images(base.Docker):
        def __init__(self,path):
            super().__init__(path)
            self.exact_images={}
        def image(self,path,key):
            need(key not in self.exact_images,"duplicate runner image")
            i=super().image(path,key)
            self.exact_images[key]=i
            return i
    directory=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-checked-slice-",dir=directory) as tmp:
        d=Path(tmp)
        need(base.safe_docker_path(d)==str(d) and d.stat().st_uid==os.getuid() and stat.S_IMODE(d.stat().st_mode)==0o700,
             "invalid private review directory")
        cli=Images(d)
        base.stage("checked-slice/runner",{"run_id":run,"lab_commit":rev,"image_version":version,"kernel":os.uname().release,
                   "docker":cli.engine,"host_compiler":"gcc","scope":SCOPE})
        with base.quota(d,cli.uid,cli.gid) as quota:
            try:
                final=run_slice(base,previous,owned,ab,expectations,repo,d,quota,cli)
            finally:
                cli.cleanup()
    final.update(run_id=run,lab_commit=rev)
    base.stage("CHECKED-SLICE-EVIDENCE",final)


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as ex:
        print("CHECKED SLICE LAB BLOCKED "+json.dumps({"why":str(ex)[:2100],"scope":SCOPE},sort_keys=True),flush=True)
        sys.exit(1)
