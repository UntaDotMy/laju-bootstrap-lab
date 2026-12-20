"""Trusted outer A/B workflow for the dedicated, already-approved public lab.
The original launcher and builder are not edited. No candidate runs on the host.
"""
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
BRANCH="refs/heads/experiment/stage0-leading-records-v1"
SCOPE="one hosted sandbox A/B, leading record declarations only; not general record support, Seed A, Stage 1, production or a benchmark"
BASE_SOURCE="302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd"
NEW_SOURCE="06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532"
BASE_TRANSLATOR="a6ec2f1ecba752fe669e95da478b5a6ed5de60dfcbd136ae1f4b8b5a42409dce"
SOURCE_OLD=(50622,BASE_SOURCE)
SOURCE_NEW=(57335,NEW_SOURCE)
BASE_LAUNCHER="d4e395ddfa94467d696bea4ae6a4d8fc88e3ab39be0907148a4c862e4090d006"
PINNED_RELAY="c10e99ba857a4adcec6ad916524ce89cf65586a0444c7bcace174db688edc20a"
CASE_MANIFEST="5104f2b6b3da22387aa8d2bfdb85e08bf6fd0dbfb212baffa57d77906a802da9"
PY="/usr/bin/python3"

def digest(b):
    return hashlib.sha256(b).hexdigest()

def need(x,why):
    if not x: raise RuntimeError(why)

def read_only(path, limit=65536):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and st.st_size<=limit,"not an approved ordinary input file")
        b=f.read(limit+1)
        need(len(b)==st.st_size and len(b)<=limit,"unstable approved input")
        return b

def ordered_json(blob):
    def as_obj(items):
        d=dict(items)
        need(len(items)==len(d),"duplicate key")
        return d
    return json.loads(blob,object_pairs_hook=as_obj)

def load_base(repo):
    p=repo/"ci/supervise.py"
    raw=read_only(p)
    need(digest(raw)==BASE_LAUNCHER,"original reviewed launcher changed")
    spec=importlib.util.spec_from_file_location("reviewed_base_supervisor",p)
    need(spec is not None and spec.loader is not None,"cannot resolve reviewed launcher")
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

def derive_exact_relay(raw):
    # Deterministic two-literal derivation of the known original translator.
    # No arbitrary --source, no overrides and no changes to the parser/lowerer.
    need(digest(raw)==BASE_TRANSLATOR,"original translator changed")
    old=(f'SOURCE_SHA = "{BASE_SOURCE}"\nSOURCE_SIZE = {SOURCE_OLD[0]}\n').encode("ascii")
    new=(f'SOURCE_PINS = {{{SOURCE_OLD[0]}: "{BASE_SOURCE}", {SOURCE_NEW[0]}: "{NEW_SOURCE}"}}\n'
         f'SOURCE_SIZE = {SOURCE_NEW[0]}\n').encode("ascii")
    prior=b"require(len(src) == SOURCE_SIZE and hashlib.sha256(src).hexdigest() == SOURCE_SHA,"
    after=b"require(SOURCE_PINS.get(len(src)) == hashlib.sha256(src).hexdigest(),"
    need(raw.count(old)==raw.count(prior)==1,"translator identity seam changed")
    derived=raw.replace(old,new,1).replace(prior,after,1)
    need(digest(derived)==PINNED_RELAY,"derived exact-pin relay hash changed")
    return derived

def load_matrix(repo):
    b=read_only(repo/"upstream/leading-records/cases.json")
    need(digest(b)==CASE_MANIFEST,"reviewed case registry changed")
    return ordered_json(b)

def source_path(repo, name):
    allowed={"upstream/stage0.laju","upstream/stage0-records.laju","upstream/exit42.laju",
             "upstream/return41.laju","upstream/missing-semicolon.laju"}
    need(name in allowed or re.fullmatch(r"upstream/leading-records/[a-z][a-z0-9-]{1,58}\.laju",name) is not None,
         "invalid source registry path")
    return repo/name

def trusted_verify(base, repo, captures, phase, d):
    result=base.demand([PY,"-I","-S","-B",str(repo/"ci/verify_leading_records.py"),
                         phase,str(repo),str(captures)],d)
    return ordered_json(result)

def experiment(base,repo,d,quota,docker):
    # Authentic baseline, preserving original build recipe, pins and workspace.
    original=base.experiment(repo,d,quota,docker,"gcc")
    need(original["verifier"]["cases_checked"]==5 and original["verifier"]["official_gate"]=="unpassed",
         "original five-case gate is not complete")
    need(set(docker.exact_images)=={"build","compiler","application"},"old sandbox image identities missing")
    stage0=base.small_read(d/"stage0-host",base.MAX_COMPILER)[0]
    need(digest(stage0)==original["host"]["sha256"],"original host binary changed")
    base.stage("leading-records/original-verified",
               {"compiler_bytes":len(stage0),"compiler_sha256":digest(stage0),
                "translation_sha256":original["translation"]["sha256"],"original_five_cases":5})

    before=base.known(repo/"upstream/stage0.laju",BASE_SOURCE)
    variant=base.known(repo/"upstream/stage0-records.laju",NEW_SOURCE)
    need(len(before)==SOURCE_OLD[0] and len(variant)==SOURCE_NEW[0],"full source byte count changed")
    # The same six-file read-only builder mount and exact previously tested server/paths.
    src=d/"record-variant-six-only"
    src.mkdir(mode=0o700)
    for name,pin in base.PINS.items():
        p=repo/name
        raw=base.known(p,pin)
        if name=="upstream/stage0.laju": raw=variant
        if name=="bridge/translate.py": raw=derive_exact_relay(raw)
        base.fresh(src/p.name,raw,0o444)
    dst=quota/"new-host-build"
    dst.mkdir(mode=0o700)
    r=docker.run(docker.exact_images["build"],"/bin/sh",
                 [(src,"/src",True),(dst,"/out",False)],("/src/build-only.sh","gcc"),build=True)
    base.allow_status(r,0,"leading-records/build-reviewed-candidate")
    need({x.name for x in dst.iterdir()}=={"stage0-host","stage0.c"},"unrecognised candidate build writes")
    image,_=base.small_read(dst/"stage0-host",base.MAX_COMPILER)
    translation,_=base.small_read(dst/"stage0.c",base.MAX_COMPILER)
    base.check_static_x64(image,base.MAX_COMPILER)
    need(bool(translation),"no candidate translation text produced")
    candidate={"bytes":len(image),"sha256":digest(image),"translation_bytes":len(translation),
               "translation_sha256":digest(translation),"source_bytes":len(variant),"source_sha256":digest(variant),
               "relay_sha256":PINNED_RELAY,"supervisor_wall_seconds":r[3]}
    base.stage("leading-records/candidate-verified",candidate)
    comp=d/"record-variant-host"
    base.fresh(comp,image,0o500)
    workers={"old":(d/"stage0-host",digest(stage0)),"new":(comp,digest(image))}

    cases=load_matrix(repo)
    all_captures=d/"leading-records-captures"
    all_captures.mkdir(mode=0o700)
    base.fresh(all_captures/"workers.json",base.canonical({"old":digest(stage0),"new":digest(image)}).encode("ascii"))
    times={}
    for case,spec in cases.items():
        need(re.fullmatch(r"[a-z][a-z0-9-]{1,58}",case) is not None and spec["worker"] in workers,
             "bad pinned case registry names")
        need(type(spec["prior"]) is bool,"bad pin prior flag")
        inp=base.known(source_path(repo,spec["file"]),spec["sha256"])
        need(len(inp)==spec["bytes"],"input size differs from reviewed case")
        path,worker_sha=workers[spec["worker"]]
        need(digest(base.small_read(path,base.MAX_COMPILER)[0])==worker_sha,"case compiler changed")
        i=d/("leading-"+case+".laju")
        base.fresh(i,inp,0o444)
        out=quota/("leading-"+case)
        out.mkdir(mode=0o700)
        c=all_captures/case
        c.mkdir(mode=0o700)
        output=out/"program.elf"
        if spec["prior"]:
            base.fresh(output,base.SENTINEL)
            b,meta=base.small_read(output,base.MAX_SOURCE)
            base.fresh(c/"before.bin",b)
            base.fresh(c/"before-id.json",base.canonical(base.identity(meta)).encode("ascii"))
        initial=sorted(p.name for p in out.iterdir())
        code=docker.run(docker.exact_images["compiler"],"/bin/worker",
                        [(path,"/bin/worker",True),(i,"/in/input.laju",True),(out,"/out",False)])
        base.allow_status(code,spec["status"],"leading-records/compile "+case,quiet=True)
        ended=sorted(p.name for p in out.iterdir())
        need(set(ended)<=base.NAMES,"unexpected case write")
        base.fresh(c/"input.laju",base.small_read(i,base.MAX_SOURCE)[0])
        base.fresh(c/"compiler.rc",f"{code[0]}\n".encode("ascii"))
        base.fresh(c/"compiler.stdout",code[1]); base.fresh(c/"compiler.stderr",code[2])
        base.fresh(c/"compiler.sha256",(worker_sha+"\n").encode("ascii"))
        base.fresh(c/"before-names.json",base.canonical(initial).encode("ascii"))
        base.fresh(c/"after-names.json",base.canonical(ended).encode("ascii"))
        elf=None
        if "program.elf" in ended:
            elf,meta=base.small_read(output,base.MAX_SOURCE)
            need(stat.S_IMODE(meta.st_mode)==0o600,"wrong mode for case output")
            base.fresh(c/"output.elf",elf)
            if spec["prior"]:
                base.fresh(c/"after-id.json",base.canonical(base.identity(meta)).encode("ascii"))
        times[case]=code[3]
        base.stage("leading-records/case-capture",{"case":case,"worker":spec["worker"],
                   "compiler_sha256":worker_sha,"actual_source_sha256":digest(inp),"actual_source_bytes":len(inp),
                   "status":code[0],"before_names":initial,"after_names":ended,"output_sha256":digest(elf) if elf is not None else None,
                   "output_bytes":len(elf) if elf is not None else None,"supervisor_wall_seconds":code[3]})

    pre=trusted_verify(base,repo,all_captures,"before",d)
    base.stage("leading-records/independently-bytes-verified",pre)
    # Only the two independently compared, known-application outputs may be
    # copied to an executable mount. An output from any full compiler-source case
    # cannot be run. Each expected input restriction uses a fresh container.
    run_dir=all_captures/"native"
    run_dir.mkdir(mode=0o700)
    runtime_times={}
    for group,case in (("history","new-build-comparison-scalar"),("custom","new-header-pair-helper")):
        pin=pre["approved_app_sha256"][group]
        raw=base.known(all_captures/case/"output.elf",pin)
        base.check_static_x64(raw,base.MAX_SOURCE)
        exact=d/("leading-native-"+group+".elf")
        base.fresh(exact,raw,0o500)
        if group=="history": specs=(("a",b"A",b"C",74),("b",b"B",b"D",75),("z",b"Z",b"Z",97))
        else: specs=(("custom",b"",b"",42),)
        for label,data,expected,want in specs:
            base.known(exact,pin)
            r=docker.run(docker.exact_images["application"],"/bin/app",[(exact,"/bin/app",True)],input_data=data or None)
            base.known(exact,pin)
            need(r[0]==want and r[1]==expected and r[2]==b"","native positive artifact did not obey its input contract")
            entry=run_dir/label
            entry.mkdir(mode=0o700)
            for name,content in (("input",data),("app.sha256",(pin+"\n").encode("ascii")),
                                ("runtime.rc",f"{r[0]}\n".encode("ascii")),("stdout",r[1]),("stderr",r[2])):
                base.fresh(entry/name,content)
            runtime_times[label]=r[3]
            base.stage("leading-records/native",{"case":label,"app_sha256":pin,"stdin_hex":data.hex(),
                       "status":r[0],"stdout_hex":r[1].hex(),"stderr_hex":r[2].hex(),"supervisor_wall_seconds":r[3]})
    final=trusted_verify(base,repo,all_captures,"after",d)
    return {"original":original,"candidate":candidate,"verification":final,"case_supervisor_wall_seconds":times,
            "runtime_supervisor_wall_seconds":runtime_times,"scope":SCOPE}

def main():
    ap=argparse.ArgumentParser()
    ap.parse_args()
    # Requires this dedicated GitHub hosted target, not a way around a local denial.
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and os.environ.get("GITHUB_REPOSITORY")==LAB and os.environ.get("GITHUB_REF")==BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") in ("create","push","workflow_dispatch"),
         "only the approved hosted leading-records branch")
    need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64","Linux x86-64 only")
    release=Path("/etc/os-release").read_text().splitlines()
    need('ID=ubuntu' in release and 'VERSION_ID="24.04"' in release,"Ubuntu 24.04 only")
    sha=os.environ.get("GITHUB_SHA","")
    run=os.environ.get("GITHUB_RUN_ID","")
    version=os.environ.get("ImageVersion","not-reported")
    need(re.fullmatch("[0-9a-f]{40}",sha) and re.fullmatch("[0-9]+",run) and
         re.fullmatch("[0-9A-Za-z_.-]+",version),"bad approved runner identity")
    repo=Path(__file__).resolve().parents[1]
    need(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)==repo,"wrong checkout directory")
    base=load_base(repo)
    got=base.demand(["/usr/bin/git","-C",str(repo),"rev-parse","--verify","HEAD^{commit}"],repo)
    need(got.decode("ascii").strip()==sha,"did not check out reviewed lab event commit")

    class RegisteredDocker(base.Docker):
        def __init__(self,path):
            super().__init__(path)
            self.exact_images={}
        def image(self,path,key):
            need(key not in self.exact_images,"duplicate runner image slot")
            its_id=super().image(path,key)
            self.exact_images[key]=its_id
            return its_id

    tmp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-leading-records-",dir=tmp) as directory:
        d=Path(directory)
        need(base.safe_docker_path(d)==str(d) and d.stat().st_uid==os.getuid()
             and stat.S_IMODE(d.stat().st_mode)==0o700,"unsafe runner private scratch")
        first=base.demand([PY,"-I","-S","-B",str(repo/"ci/verify_stage0.py"),"--self-test",str(repo)],d)
        base.stage("leading-records/baseline-verifier-self-test",ordered_json(first))
        docker=RegisteredDocker(d)
        base.stage("leading-records/runner",{"id":run,"lab_commit":sha,"image_version":version,
                   "kernel":os.uname().release,"docker":docker.engine,"host_compiler":"gcc","scope":SCOPE})
        with base.quota(d,docker.uid,docker.gid) as quota:
            try: result=experiment(base,repo,d,quota,docker)
            finally: docker.cleanup()
    result.update(run_id=run,lab_commit=sha)
    base.stage("LEADING-RECORDS-EVIDENCE",result)

if __name__=="__main__":
    try: main()
    except (OSError,RuntimeError,ValueError,KeyError,subprocess.SubprocessError) as e:
        print("LAJU LAB A/B BLOCKED " + json.dumps({"why":str(e)[:2200],"scope":SCOPE},sort_keys=True),flush=True)
        sys.exit(1)
