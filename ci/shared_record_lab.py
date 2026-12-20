"""Trusted lab launcher: replay owned stage, then test one exact shared-record change."""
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

LAB = "UntaDotMy/laju-bootstrap-lab"
BRANCH = "refs/heads/experiment/stage0-shared-immutable-record-v1"
PARENT_LAUNCHER = "9e38f20b0c67a9bf85751dc7394f3e67d9387eedae51f209e2b238d3fa8f77aa"
PARENT_VERIFIER = "3dbc9f6d79deee40f467476fb0d8d47b4a9aa3dd892f8ae8bc8438db13522077"
ORIGINAL_TRANSLATOR = "a6ec2f1ecba752fe669e95da478b5a6ed5de60dfcbd136ae1f4b8b5a42409dce"
ORIGINAL = "302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd"
DECLARATION = "06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532"
OWNED = "2872face2b9ca5694304418f5bc99675bb9d97b7d2694988d749c283ca664d62"
SHARED = "2078c91956fbb0cb74b38415bb6834847f8efb53c7f09d58ebd796575eeba06d"
RELAY = "e23da4d6d71f6d88c2be46ecd0602c4741d27b74d36f1ada395de9fe6f6a0ee9"
MATRIX = "018449e29748b730905add18d43f15ee8689b4e486acecac4468413eb9a960bd"
VERIFIER = "3ee3337c256de7da9602fbcebbec6f3252d1839bca2d659cc4f5b38fffbd170f"
PY = "/usr/bin/python3"
SCOPE = "one Linux sandbox worker, scoped immutable borrow and i32 read only; no formal Seed A, Stage 1, release, or benchmark"
GROUPS = ("direct", "reordered", "build")
INPUTS = (("a", b"A", 66), ("b", b"B", 67), ("z", b"Z", 91))


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def ordinary(path, limit=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        old = os.fstat(f.fileno())
        need(stat.S_ISREG(old.st_mode) and 0 < old.st_size <= limit, "reviewed launch material is not regular")
        raw = f.read(limit+1)
        new = os.fstat(f.fileno())
        need(len(raw)==old.st_size and (new.st_ino,new.st_size,new.st_mtime_ns,new.st_ctime_ns)==
             (old.st_ino,old.st_size,old.st_mtime_ns,old.st_ctime_ns),"reviewed launch material changed during read")
        return raw


def load_owned(repo):
    path = repo / "ci/owned_record_lab.py"
    raw = ordinary(path)
    need(sha(raw)==PARENT_LAUNCHER,"reviewed owned launcher changed")
    need(sha(ordinary(repo/"ci/verify_owned_record_lab.py"))==PARENT_VERIFIER,
         "reviewed owned verifier changed")
    mod = types.ModuleType("pinned_owned_lab_launcher")
    exec(compile(raw,str(path),"exec"),mod.__dict__)
    return mod


def exact_relay(raw):
    need(sha(raw)==ORIGINAL_TRANSLATOR,"original temporary translator changed")
    seam = (f'SOURCE_SHA = "{ORIGINAL}"\nSOURCE_SIZE = 50622\n').encode("ascii")
    pins = (f'SOURCE_PINS = {{50622: "{ORIGINAL}", 57335: "{DECLARATION}", 64149: "{OWNED}", 65019: "{SHARED}"}}\n'
            f'SOURCE_SIZE = 65019\n').encode("ascii")
    needle = b"require(len(src) == SOURCE_SIZE and hashlib.sha256(src).hexdigest() == SOURCE_SHA,"
    guard = b"require(SOURCE_PINS.get(len(src)) == hashlib.sha256(src).hexdigest(),"
    need(raw.count(seam)==raw.count(needle)==1,"exact temporary pin seams changed")
    out = raw.replace(seam,pins,1).replace(needle,guard,1)
    need(sha(out)==RELAY,"four-pin relay is not the reviewed byte sequence")
    return out


def source_path(repo,name):
    fixed={"upstream/stage0.laju","upstream/stage0-records.laju","upstream/stage0-owned-records.laju",
           "upstream/stage0-shared-records.laju","upstream/exit42.laju","upstream/return41.laju"}
    need(name in fixed or re.fullmatch(r"upstream/(?:leading-records|owned-records|shared-records)/[a-z][a-z0-9-]{1,58}\.laju",name),
         "unreviewed case path")
    return repo/name


def verify(base,repo,capture,owned_capture,phase,d):
    p = repo/"ci/verify_shared_record_lab.py"
    need(sha(ordinary(p))==VERIFIER,"shared verifier bytes changed")
    raw = base.demand([PY,"-I","-S","-B",str(p),phase,str(repo),str(capture),str(owned_capture)],d)
    return json.loads(raw)


def run_shared(base,previous,ab,repo,d,quota,docker):
    baseline = previous.run_owned(base,ab,repo,d,quota,docker)
    need(baseline["original_gate"]["cases_checked"]==5 and len(baseline["old_declaration_gate"]["per_case"])==31
         and baseline["review"]["phase"]=="after" and len(baseline["review"]["case_receipts"])==27
         and len(baseline["review"]["runtime"])==6,"reviewed owned/declaration/original gate did not finish")
    need(set(docker.exact_images)=={"build","compiler","application"},"reviewed offline host images unavailable")
    old = d/"owned-compiler"
    old_sha = sha(base.small_read(old,base.MAX_COMPILER)[0])
    need(old_sha==baseline["candidate"]["compiler_sha256"]==baseline["review"]["workers"]["owned"],"owned compiler copy drift")
    base.stage("shared-records/prior-gates-complete",{"original_compiles":5,"declaration_compiles":31,
               "owned_compiles":27,"owned_native":6,"owned_compiler_sha256":old_sha})

    candidate=base.known(repo/"upstream/stage0-shared-records.laju",SHARED)
    need(len(candidate)==65019,"shared candidate input length differs")
    six=d/"shared-six-only"
    six.mkdir(mode=0o700)
    for file,pin in base.PINS.items():
        path=repo/file
        raw=base.known(path,pin)
        if file=="upstream/stage0.laju":
            raw=candidate
        elif file=="bridge/translate.py":
            raw=exact_relay(raw)
        base.fresh(six/path.name,raw,0o444)
    output=quota/"shared-host"
    output.mkdir(mode=0o700)
    r=docker.run(docker.exact_images["build"],"/bin/sh",[(six,"/src",True),(output,"/out",False)],
                 ("/src/build-only.sh","gcc"),build=True)
    base.allow_status(r,0,"shared-records/build-candidate")
    need({p.name for p in output.iterdir()}=={"stage0-host","stage0.c"},"unexpected shared build outputs")
    binary,_=base.small_read(output/"stage0-host",base.MAX_COMPILER)
    translation,_=base.small_read(output/"stage0.c",base.MAX_COMPILER)
    base.check_static_x64(binary,base.MAX_COMPILER)
    digest=sha(binary)
    need(bool(translation) and digest!=old_sha,"empty translation or unchanged compiler")
    new=d/"shared-compiler"
    base.fresh(new,binary,0o500)
    metadata={"source_sha256":SHARED,"source_bytes":len(candidate),"compiler_sha256":digest,
              "compiler_bytes":len(binary),"translation_sha256":sha(translation),"translation_bytes":len(translation),
              "relay_sha256":RELAY,"supervisor_wall_seconds":r[3]}
    base.stage("shared-records/candidate",metadata)

    cases = json.loads(base.known(repo/"upstream/shared-records/cases.json",MATRIX))
    need(len(cases)==39,"case manifest count mismatch")
    evidence=d/"shared-captures"
    evidence.mkdir(mode=0o700)
    ids={"owned":old_sha,"shared":digest}
    engines={"owned":old,"shared":new}
    base.fresh(evidence/"workers.json",base.canonical(ids).encode("ascii"))
    for label,spec in cases.items():
        need(re.fullmatch(r"[a-z][a-z0-9-]{1,59}",label),"invalid case label")
        src=base.known(source_path(repo,spec["file"]),spec["sha256"])
        need(len(src)==spec["bytes"],"reviewed fixture length differs")
        engine=engines[spec["worker"]]
        compiler_sha=ids[spec["worker"]]
        need(sha(base.small_read(engine,base.MAX_COMPILER)[0])==compiler_sha,"capture compiler changed")
        input_path=d/("shared-"+label+".laju")
        base.fresh(input_path,src,0o444)
        out=quota/("shared-"+label)
        out.mkdir(mode=0o700)
        case=evidence/label
        case.mkdir(mode=0o700)
        program=out/"program.elf"
        if spec["prior"]:
            base.fresh(program,base.SENTINEL)
            was,st=base.small_read(program,base.MAX_SOURCE)
            base.fresh(case/"before.bin",was)
            base.fresh(case/"before-id.json",base.canonical(base.identity(st)).encode("ascii"))
        initial=sorted(p.name for p in out.iterdir())
        r=docker.run(docker.exact_images["compiler"],"/bin/worker",
                     [(engine,"/bin/worker",True),(input_path,"/in/input.laju",True),(out,"/out",False)])
        base.allow_status(r,spec["status"],"shared-records/compile "+label,quiet=True)
        final=sorted(p.name for p in out.iterdir())
        need(final==(["program.elf"] if spec["prior"] or spec["status"]==0 else []),"unreviewed compiler artifacts")
        for name,raw in (("input.laju",base.small_read(input_path,base.MAX_SOURCE)[0]),("compiler.rc",f"{r[0]}\n".encode("ascii")),
                         ("compiler.stdout",r[1]),("compiler.stderr",r[2]),("compiler.sha256",(compiler_sha+"\n").encode("ascii")),
                         ("before-names.json",base.canonical(initial).encode("ascii")),("after-names.json",base.canonical(final).encode("ascii"))):
            base.fresh(case/name,raw)
        product=None
        if "program.elf" in final:
            product,st=base.small_read(program,base.MAX_SOURCE)
            need(stat.S_IMODE(st.st_mode)==0o600,"unapproved product mode")
            base.fresh(case/"output.elf",product)
            if spec["prior"]:
                base.fresh(case/"after-id.json",base.canonical(base.identity(st)).encode("ascii"))
        base.stage("shared-records/actual-compile",{"case":label,"worker":spec["worker"],"worker_sha256":compiler_sha,
                   "source_sha256":sha(src),"source_bytes":len(src),"status":r[0],"before_names":initial,"after_names":final,
                   "output_sha256":sha(product) if product is not None else None,
                   "output_bytes":len(product) if product is not None else None,"supervisor_wall_seconds":r[3]})
    owned_capture=d/"owned-captures"
    verified=verify(base,repo,evidence,owned_capture,"before",d)
    need(verified["phase"]=="before" and verified["workers"]==ids and set(verified["approved"])==set(GROUPS),
         "native scope or exact verification result changed")
    base.stage("shared-records/independent-physical-verify",verified)
    runs=evidence/"native"
    runs.mkdir(mode=0o700)
    for group in GROUPS:
        pin=verified["approved"][group]["elf_sha256"]
        app=base.known(evidence/("shared-"+group)/"output.elf",pin)
        base.check_static_x64(app,base.MAX_SOURCE)
        executable=d/("shared-app-"+group+".elf")
        base.fresh(executable,app,0o500)
        for label,data,expected in INPUTS:
            base.known(executable,pin)
            r=docker.run(docker.exact_images["application"],"/bin/app",[(executable,"/bin/app",True)],input_data=data)
            base.known(executable,pin)
            need(r[0]==expected and r[1]==r[2]==b"","actual typed borrowed application failed expected status/streams")
            name=group+"-"+label
            case=runs/name
            case.mkdir(mode=0o700)
            for file,raw in (("input",data),("app.sha256",(pin+"\n").encode("ascii")),("runtime.rc",f"{r[0]}\n".encode("ascii")),
                             ("stdout",r[1]),("stderr",r[2])):
                base.fresh(case/file,raw)
            base.stage("shared-records/actual-native",{"case":name,"input_hex":data.hex(),"status":r[0],
                       "stdout_hex":r[1].hex(),"stderr_hex":r[2].hex(),"app_sha256":pin,"supervisor_wall_seconds":r[3]})
    after=verify(base,repo,evidence,owned_capture,"after",d)
    need(after["phase"]=="after" and len(after["runtime"])==9 and after["approved"]==verified["approved"],
         "runtime result or approved immutable artifact changed")
    return {"candidate":metadata,"review":after,"scope":SCOPE}


def main():
    argparse.ArgumentParser().parse_args()
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")==LAB and os.environ.get("GITHUB_REF")==BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") in ("create","push","workflow_dispatch"),
         "only the exact approved standard GitHub hosted lab branch")
    need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64","Linux x86-64 required")
    os_info=Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in os_info and 'VERSION_ID="24.04"' in os_info,"Ubuntu 24.04 required")
    commit=os.environ["GITHUB_SHA"]
    run=os.environ["GITHUB_RUN_ID"]
    version=os.environ.get("ImageVersion","not-reported")
    need(re.fullmatch("[a-f0-9]{40}",commit) and re.fullmatch("[0-9]+",run)
         and re.fullmatch("[0-9a-zA-Z_.-]+",version),"invalid CI run identity")
    repo=Path(__file__).resolve().parents[1]
    need(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)==repo,"lab checkout path drift")
    previous=load_owned(repo)
    ab=previous.load_lab(repo)
    base=ab.load_base(repo)
    current=base.demand(["/usr/bin/git","-C",str(repo),"rev-parse","--verify","HEAD^{commit}"],repo)
    need(current.decode("ascii").strip()==commit,"workflow commit and checkout differ")
    class Images(base.Docker):
        def __init__(self,work):
            super().__init__(work)
            self.exact_images={}
        def image(self,path,key):
            need(key not in self.exact_images,"one exact offline image per stage")
            result=super().image(path,key)
            self.exact_images[key]=result
            return result
    tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-shared-field-",dir=tmp) as w:
        d=Path(w)
        need(base.safe_docker_path(d)==str(d) and d.stat().st_uid==os.getuid() and stat.S_IMODE(d.stat().st_mode)==0o700,
             "invalid private scratch")
        cli=Images(d)
        base.stage("shared-records/runner",{"run_id":run,"lab_commit":commit,"image_version":version,
                   "kernel":os.uname().release,"docker":cli.engine,"host_compiler":"gcc","scope":SCOPE})
        with base.quota(d,cli.uid,cli.gid) as q:
            try:
                final=run_shared(base,previous,ab,repo,d,q,cli)
            finally:
                cli.cleanup()
    final.update(run_id=run,lab_commit=commit)
    base.stage("SHARED-RECORDS-EVIDENCE",final)


if __name__=="__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as ex:
        print("SHARED RECORD LAB BLOCKED "+json.dumps({"scope":SCOPE,"why":str(ex)[:2100]},sort_keys=True),flush=True)
        sys.exit(1)
