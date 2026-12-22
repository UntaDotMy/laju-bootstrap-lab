"""P28 ONLY: one candidate compile and two isolated, quiet Linux native trials.

Holding this source is not authorisation to publish or dispatch it. A parent
and the owner must admit the complete exact tree before a single branch push.
No dispatch input, generic app entry point, upload, shell fallback or retry.
"""
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types

REPO = "UntaDotMy/laju-bootstrap-lab"
BRANCH = "refs/heads/experiment/stage0-p28-two-input-native-v1"
PARENT = "cbebb201cda3da6f499dccfc3c13eec3068f4696"
PARENT_TREE = "27c0ec125a1ed50dbd60c1a5a837578f67c2fa66"
OVERLAY = frozenset({".github/workflows/p28-two-input-native.yml", "ci/p28_two_input_native.py",
                     "ci/verify_p28_static.py", "tests/verify_p28_static_reference.py"})
PACKED = ("ci/packed96_digit_compile.py",28218,"c15d04bd316f73a3a1b2342d437649e1f86718102b1c6ef50c919fdffe812cb6")
VERIFY = ("ci/verify_p28_static.py",11239,"d12ac40db79fa0a897449c4963cdb0acb232f49ffec827fe58ccefeaf0dddd7c")
TEST = ("tests/verify_p28_static_reference.py",7915,"e81b5e5e6ee0895c5c84d032697de073e1cdb9cdff149d79f13e782739412dee")
HELD = ("ci/owned_held_coverage_reader.py",20464,"1be1cf991ca25758e8c7ddb08955ba789368feb2c667bce393565975186d0f8d")
LAUNCH = ("ci/owned_mutation_compile.py",12107,"54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7")
ID = "P28"
KEY = "std-namespace"
SRC = (133,"65cf58cabad6f604f104bccf4df19832e1d21cbd10bd283c8e7e9fd0697b9305")
WORKER = (820392,"4ca11902d68439360a841db3950d72a6e2c8fa0bc519ddfb574ec77aebfd712a")
IMAGE = (264,"c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079")
RECORD = {
    "source_bytes":65302,"source_sha256":"0f4b2573f27dd080ae6458b7a959b2c904ca7553f52153e42588a4e3bb62fd24",
    "single_pin_translator_sha256":"5896ab1a4d29a6eb8979c064f2c45739253a21572d5c438616daca651d2d44d9",
    "translation_bytes":257910,"translation_sha256":"de7d3a5551a43b4db7e49aa1c81c811ea42336618ced31719e083835b5ed8d45",
    "worker_bytes":WORKER[0],"worker_sha256":WORKER[1],
}
CASE = {"role":"candidate","key":KEY,"status":0,"prior":False}
TRIALS = ((b"0",42),(b"/",7))

def need(ok, why):
    if not ok:
        raise ValueError(why)

def tuple_id(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,
            st.st_size,st.st_mtime_ns,st.st_ctime_ns)

def dir_id(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)

def fd_ro(path, directory=False):
    return os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK|
                   (os.O_DIRECTORY if directory else os.O_NOCTTY))

def pin(raw):
    return len(raw),hashlib.sha256(raw).hexdigest()

def pinned(repo, spec, module=True):
    name,n,digest = spec
    path = repo/name
    with os.fdopen(fd_ro(path),"rb") as f:
        old=os.fstat(f.fileno())
        need(stat.S_ISREG(old.st_mode) and old.st_nlink==1 and old.st_size==n, "wrong module shape")
        b=f.read(n+1)
        need(pin(b)==(n,digest) and tuple_id(old)==tuple_id(os.fstat(f.fileno()))==
             tuple_id(path.lstat()), "pinned source changed")
    if not module:
        return b
    m=types.ModuleType("_p28_frozen_"+path.stem)
    m.__file__=str(path)
    exec(compile(b,str(path),"exec"),m.__dict__)
    return m

def event():
    env=os.environ
    need(len(sys.argv)==1 and env.get("GITHUB_ACTIONS")=="true" and
         env.get("RUNNER_ENVIRONMENT")=="github-hosted" and env.get("GITHUB_EVENT_NAME")=="push" and
         env.get("GITHUB_REF")==BRANCH and env.get("GITHUB_REPOSITORY")==REPO and
         env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("ImageVersion")=="20261129.29.1" and
         os.uname().sysname=="Linux" and os.uname().machine=="x86_64" and
         b'VERSION_ID="24.04"' in Path("/etc/os-release").read_bytes().splitlines(),
         "wrong event, image, host or attempt")
    rev,run=env["GITHUB_SHA"],env["GITHUB_RUN_ID"]
    need(re.fullmatch(r"[0-9a-f]{40}",rev) and re.fullmatch(r"[0-9]+",run), "invalid run identity")
    e=Path(env["GITHUB_EVENT_PATH"])
    with os.fdopen(fd_ro(e),"rb") as f:
        st=os.fstat(f.fileno())
        need(stat.S_ISREG(st.st_mode) and 0<st.st_size<=1024*1024, "unexpected event record")
        rec=json.loads(f.read(st.st_size+1))
    need(rec.get("repository",{}).get("full_name")==REPO and rec.get("ref")==BRANCH and
         rec.get("before")==PARENT and rec.get("after")==rev and rec.get("forced") is False and
         rec.get("created") is False and rec.get("deleted") is False, "not the fixed first fast-forward")
    return rev,run

def tree(base, repo, rev):
    git=["/usr/bin/git","--no-replace-objects","-C",str(repo)]
    get=lambda args:base.demand(git+args,repo,caps=65536,seconds=15)
    need(get(["rev-parse","--verify","HEAD^{commit}"]).strip()==rev.encode() and
         get(["rev-parse","--verify",PARENT+"^{tree}"]).strip()==PARENT_TREE.encode(),
         "wrong checkout")
    head=get(["cat-file","commit",rev]).split(b"\n\n",1)[0].splitlines()
    need([x for x in head if x.startswith(b"parent ")]==[("parent "+PARENT).encode()],
         "not the one-parent change")
    names=sorted(OVERLAY)
    need(get(["diff-tree","--no-commit-id","--no-renames","--no-ext-diff","-r","--name-status",
              "-z",PARENT,rev])==b"".join(b"A\0"+n.encode()+b"\0" for n in names), "not the exact scope")
    for name in names:
        raw=get(["ls-tree","-z",rev,"--",name])
        need(re.fullmatch(rb"100644 blob [0-9a-f]{40}\t"+re.escape(name.encode())+b"\0",raw),
             "not a regular reviewed path")
        # Compare actual checked-out bytes, not just Git metadata. Exact
        # resulting full tree is verified off-runner before the one push.
        with os.fdopen(fd_ro(repo/name),"rb") as f:
            st=os.fstat(f.fileno())
            need(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<65536,"wrong overlay file")
            body=f.read(65536)
            oid=hashlib.sha1(b"blob "+str(len(body)).encode()+b"\0"+body).hexdigest()
            need(tuple_id(st)==tuple_id(os.fstat(f.fileno()))==tuple_id((repo/name).lstat()) and
                 raw==("100644 blob "+oid+"\t"+name).encode()+b"\0", "worktree bytes changed")
    return get(["rev-parse","--verify",rev+"^{tree}"]).decode("ascii").strip()

def private_dir(path):
    z=path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(z.st_mode) and stat.S_IMODE(z.st_mode)==0o700
         and z.st_uid==os.getuid() and z.st_gid==os.getgid(), "expected owned private directory")
    return dir_id(z)

def seccomp(base, docker, cwd):
    data=base.demand([base.DOCKER,"info","--format","{{json .SecurityOptions}}"],
                     cwd,caps=4096,seconds=10,env=docker.env)
    policies=json.loads(data)
    need(type(policies) is list and "name=seccomp,profile=builtin" in policies,
         "built-in Docker seccomp unavailable")

def inputs(pack,base,repo,work):
    staged=work/"inputs"
    for d in ("upstream","bridge","fixtures"):
        (staged/d).mkdir(parents=True)
    for name,digest in base.PINS.items():
        base.fresh(staged/name,base.known(repo/name,digest),0o444)
    co=pack.CORES["candidate"]
    raw=pack.sealed(repo/pack.CORE,65536,co[1:])
    need(pack.oid(raw)==co[0]=="af701466e80a8cd9987d28aa47cdadcea4af1005" and
         pack.pin(raw)==(RECORD["source_bytes"],RECORD["source_sha256"]), "wrong candidate source")
    base.fresh(staged/"upstream/candidate.laju",raw,0o444)
    obj=json.loads(pack.sealed(repo/pack.PACK,pack.PACK_PIN[0],pack.PACK_PIN))
    need(obj["format"]=="packed-digit-v1" and type(obj["literals"][KEY]) is str,"wrong fixed input")
    case=obj["literals"][KEY].encode("ascii")
    need(pack.pin(case)==SRC and pack.GOLD[KEY]==IMAGE, "reference inputs changed")
    base.fresh(staged/"fixtures/std-namespace.laju",case,0o444)
    note={"path":"upstream/candidate.laju","bytes":co[1],"sha256":co[2]}
    matrix={"inputs":{KEY:{"path":"fixtures/std-namespace.laju","bytes":SRC[0],"sha256":SRC[1]}}}
    return staged,note,matrix,case

def run_app_pair(base,pack,guard,reader,custody,work,quota,capture):
    # Application has a distinct client area and minimum content-pinned
    # root. No compiler-side wrapper can select or launch an app image.
    area=work/"sealed-app-domain"
    area.mkdir(mode=0o700)
    initial_work=private_dir(work)
    initial_area=private_dir(area)
    docker=base.Docker(area)
    try:
        seccomp(base,docker,area)
        app_root=base.min_image(area,"application")
        empty=(0o600,0,hashlib.sha256(b"").hexdigest())
        files={k:empty for k in ("bin/app","etc/hosts","etc/hostname","etc/resolv.conf")}
        pack.inspect_root(app_root,files,{},{"bin","etc"},0o755)
        app_img=docker.image(app_root,"application")
        need(re.fullmatch(r"sha256:[0-9a-f]{64}",app_img), "invalid imported app image")
        # Probe is built by the known, sealed toolroot BEFORE any candidate
        # source builds; it is not a Laju-produced application. Check the
        # immutable, isolated read-only root with the original app-mode probe.
        probe=work/"helper75-probe"
        pbytes,pst=base.small_read(probe,base.MAX_COMPILER)
        need(pst.st_uid==os.getuid() and pst.st_nlink==1 and stat.S_IMODE(pst.st_mode)==0o500,
             "invalid trusted probe copy")
        with contextlib.ExitStack() as resources:
            w=fd_ro(work,True);resources.callback(os.close,w)
            q=fd_ro(quota,True);resources.callback(os.close,q)
            c=resources.enter_context(custody._entry(w,capture.name,directory=True))
            with custody._entry(q,"helper75-probe-build",directory=True) as built:
                need(set(os.listdir(built))=={"probe.elf"}, "unexpected probe outputs")
                pb=custody._pinned(w,"helper75-probe",pin(pbytes),0o500)
                # Link the actual independently built preflight file and its
                # private copy so no candidate's output becomes the probe.
                with pb as (_,pheld):
                    stat0=os.stat("probe.elf",dir_fd=built,follow_symlinks=False)
                    mode=stat.S_IMODE(stat0.st_mode)
                    need(stat.S_ISREG(stat0.st_mode) and stat0.st_uid==os.getuid() and
                         not(mode & 0o7111), "unexpected compiled preflight mode")
                    with custody._pinned(built,"probe.elf",pin(pbytes),mode) as (_,bb):
                        need(bb==pheld, "trusted probe differs")
                        ack=docker.run(app_img,"/bin/app",[(probe,"/bin/app",True)],
                                       ("app",str(work/"helper75-synthetic-outer-marker")),cap=0)
                        need(ack[0]==0 and ack[1]==ack[2]==b"","app isolation probe failed")
            results=[]
            for index,(stdin,rc) in enumerate(TRIALS,1):
                need((index,stdin,rc) in ((1,b"0",42),(2,b"/",7)) and
                     len(results)==index-1, "unexpected trial")
                with contextlib.ExitStack() as keep:
                    wt=keep.enter_context(custody._pinned(w,"helper75-worker-candidate",WORKER,0o500))
                    live=keep.enter_context(custody._entry(q,"helper75-out-P28",directory=True))
                    cap=keep.enter_context(custody._entry(c,"P28",directory=True))
                    need(set(os.listdir(live))=={"program.elf"} and set(os.listdir(c))=={"P28"} and
                         set(os.listdir(cap))=={"fact.json","input.laju","compiler.rc","compiler.stdout",
                                                "compiler.stderr","output.elf"}, "capture inventory changed")
                    lfd,actual=keep.enter_context(custody._pinned(live,"program.elf",IMAGE,0o600))
                    fd,copy=keep.enter_context(custody._pinned(cap,"output.elf",IMAGE,0o600))
                    need(copy==actual and os.fstat(lfd).st_uid==os.fstat(fd).st_uid==os.getuid()
                         and os.fstat(wt[0]).st_uid==os.getuid(), "pinned output custody changed")
                    contract=guard.inspect_p28(fd,copy,reader)
                    need(contract==(36,30,6,1,2), "P28 static admission failed")
                    # The fresh disposable inode is itself inspected while 0600,
                    # then fchmod'd once and held through the read-only mount.
                    # Local trusted hosted runner/daemon and sole host writer:
                    # this is not OS immutability against a privileged host.
                    with tempfile.TemporaryDirectory(prefix="p28-only-",dir=area) as private:
                        leaf=Path(private)
                        lid=private_dir(leaf)
                        app=leaf/"app"
                        base.fresh(app,copy,0o600)
                        ad=fd_ro(area,True);keep.callback(os.close,ad)
                        with custody._entry(ad,leaf.name,directory=True) as leaf_fd:
                            app_fd=os.open("app",os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|
                                           os.O_NONBLOCK|os.O_NOCTTY,dir_fd=leaf_fd)
                            try:
                                first=os.fstat(app_fd)
                                need(stat.S_ISREG(first.st_mode) and stat.S_IMODE(first.st_mode)==0o600
                                     and first.st_size==IMAGE[0] and first.st_uid==os.getuid()
                                     and first.st_gid==os.getgid() and first.st_nlink==1,
                                     "unapproved new launch inode")
                                need((first.st_dev,first.st_ino) not in
                                     {(os.fstat(f).st_dev,os.fstat(f).st_ino) for f in (fd,lfd,wt[0])},
                                     "launch copy aliases a provenance file")
                                def stable(mark):
                                    info=os.fstat(app_fd)
                                    need(tuple_id(info)==tuple_id(mark)==tuple_id(app.lstat())==
                                         tuple_id(os.stat("app",dir_fd=leaf_fd,follow_symlinks=False)) and
                                         os.pread(app_fd,IMAGE[0]+1,0)==copy==actual and pin(copy)==IMAGE and
                                         os.pread(fd,IMAGE[0]+1,0)==copy and
                                         os.pread(lfd,IMAGE[0]+1,0)==actual and
                                         set(os.listdir(leaf_fd))=={"app"} and app.resolve(strict=True)==app and
                                         dir_id(os.fstat(leaf_fd))==private_dir(leaf)==lid and
                                         dir_id(os.fstat(ad))==private_dir(area)==initial_area and
                                         dir_id(os.fstat(w))==private_dir(work)==initial_work,
                                         "named bind is not the verified held inode and bytes")
                                stable(first)
                                need(guard.inspect_p28(app_fd,copy,reader)==(36,30,6,1,2),
                                     "launch inode failed independent static admission")
                                stable(first)
                                os.fchmod(app_fd,0o500)
                                admitted=os.fstat(app_fd)
                                # ctime may change for fchmod, not mtime, inode,
                                # type, owner, group, nlink or length.
                                fixed_fields=lambda st: (st.st_dev,st.st_ino,stat.S_IFMT(st.st_mode),
                                    st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_mtime_ns)
                                need(fixed_fields(admitted)==fixed_fields(first)
                                     and stat.S_IMODE(admitted.st_mode)==0o500,
                                     "change exceeded the single 0600-to-0500 transition")
                                stable(admitted)
                                try:
                                    sample=docker.run(app_img,"/bin/app",[(app,"/bin/app",True)],
                                                      cap=0,input_data=stdin)
                                finally:
                                    # Inherited run waits for a verified cleanup
                                    # of its owned container even on timeout.
                                    stable(admitted)
                                need(type(sample[0]) is int and sample[0]==rc and sample[1]==sample[2]==b""
                                     and type(sample[3]) is float and math.isfinite(sample[3])
                                     and 0<=sample[3]<=16,"wrong native receipt")
                                results.append({"input_hex":stdin.hex(),"actual_exit":sample[0],
                                                "stdout_bytes":0,"stderr_bytes":0,"wall_s":sample[3]})
                            finally:
                                os.close(app_fd)
            need(len(results)==2,"incomplete native observations")
            return results
    finally:
        docker.cleanup()

def main():
    os.umask(0o022)
    rev,run=event()
    repo=Path(__file__).resolve(strict=True).parents[1]
    need(repo==Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True),"wrong checkout")
    pack=pinned(repo,PACKED)
    launcher=pinned(repo,LAUNCH)
    proof=launcher.prior_proof(repo)
    _,base=proof.inherited(repo)
    tree_oid=tree(base,repo,rev)
    pinned(repo,TEST,module=False)  # Staged reference test is not executed.
    guard=pinned(repo,VERIFY)
    reader=pinned(repo,HELD)
    prior=proof.launcher(repo)
    custody=proof.load(repo/"ci/owned_artifact_custody.py",pack.CUSTODY_SHA,"p28_custody")
    temp=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="p28-two-input-",dir=temp) as path:
        work=Path(path)
        private_dir(work)
        need(base.safe_docker_path(work)==str(work) and work.parent==temp,"wrong private scope")
        staged,note,matrix,src=inputs(pack,base,repo,work)
        capture=work/"p28-compile-capture"
        capture.mkdir(mode=0o700)
        view=pack.FrozenView(base)
        with base.quota(work,os.getuid(),os.getgid()) as quota:
            compiler=pack.docker_for(base,view,work,quota,{ID:CASE})
            try:
                seccomp(base,compiler,work)
                imgs=launcher.setup_compile_only(view,repo,work,quota,compiler)
                need(imgs==compiler.images and set(imgs)=={"build","compiler"},"compiler cannot launch an app")
                worker,record=prior.build_worker(view,staged,work,quota,compiler,imgs["build"],"candidate",note)
                need({k:record[k] for k in RECORD}==RECORD and set(record)==set(RECORD)|{"supervisor_build_wall_seconds"}
                     and worker==work/"helper75-worker-candidate","unapproved compiler build")
                elapsed=record["supervisor_build_wall_seconds"]
                prior.compile_case(view,staged,work,quota,compiler,imgs["compiler"],capture,matrix,
                                   ID,CASE,worker,WORKER[1])
                q=fd_ro(quota,True)
                try:
                    c=fd_ro(capture,True)
                    try:
                        seen={}
                        pack.verify_case(base,proof,custody,q,c,capture,ID,CASE,src,WORKER[1],seen)
                        need(seen=={ID:IMAGE} and os.listdir(c)==[ID],"incorrect exact compile result")
                    finally:
                        os.close(c)
                finally:
                    os.close(q)
            finally:
                compiler.cleanup()
            results=run_app_pair(base,pack,guard,reader,custody,work,quota,capture)
    base.stage("P28-TWO-FIXED-INPUTS",{"run_id":run,"commit":rev,"tree":tree_oid,
               "case":ID,"candidate_sha256":RECORD["source_sha256"],"worker_sha256":WORKER[1],
               "source_sha256":SRC[1],"elf_sha256":IMAGE[1],"elf_bytes":IMAGE[0],
               "candidate_builds":1,"compile_calls":1,"application_runs":2,"app_probes":1,
               "held_elf_observations":4,"capture_inspections":2,"launch_inode_inspections":2,"artifact_exports":0,"supervisor_worker_build_wall_s":elapsed,
               "covered_instructions":36,"main_graph_instructions":30,"dead_helper_instructions":6,
               "trials":results})
if __name__=="__main__":
    try:
        main()
    except Exception:
        print("P28 FIXED LAB BLOCKED",flush=True)
        sys.exit(1)
