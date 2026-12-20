"""Trusted outer supervisor for the reviewed, dedicated public bootstrap lab.
GitHub's disposable standard Linux runner only. Never start candidate code on a host.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import uuid
def installed_toolroot():
    # -I avoids sys.path reliance; import only the reviewed sibling source.
    path=Path(__file__).resolve().with_name("toolroot.py")
    spec=importlib.util.spec_from_file_location("lab_known_toolroot",path)
    if not spec or not spec.loader:
        raise RuntimeError("trusted toolroot source cannot be loaded")
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m.Closure

BOOTSTRAP = "6af1e779414de6a54149c7cb69110dce7666b388"
LAB = "UntaDotMy/laju-bootstrap-lab"
FIXTURES = {
    "exit42": ("exit42.laju", "46da79b7d85c7b481854c4c58f3708ad2512fb89b7d6569d6fc4a10f780d10ad", 0),
    "return41": ("return41.laju", "5b4c4bda255997ded9c24ba33da62900112595dc6b1534a4eafb69aa7716c50a", 0),
    "malformed-new": ("missing-semicolon.laju", "9e67f025476478ad8ed7054ed7e0ac9e480ec0ac99d81df7f30c9c40fd4b3d2f", 65),
    "malformed-existing": ("missing-semicolon.laju", "9e67f025476478ad8ed7054ed7e0ac9e480ec0ac99d81df7f30c9c40fd4b3d2f", 65),
    "valid-existing": ("exit42.laju", "46da79b7d85c7b481854c4c58f3708ad2512fb89b7d6569d6fc4a10f780d10ad", 73),
}
PINS = {
    "upstream/stage0.laju": "302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd",
    "bridge/translate.py": "a6ec2f1ecba752fe669e95da478b5a6ed5de60dfcbd136ae1f4b8b5a42409dce",
    "bridge/adapter.c": "843b0905458aad341d5d922f5d36b07cb487edee6e2873655bddade056119baa",
    "bridge/bridge.h": "27e2c1bf1b13a107659772be3f14c2a3f7cb3bef1fa7de8e95bd4f0be11dbf85",
    "bridge/checked.h": "e357eb30938cd74be7483b3fa50c40366ba5bef1bc2d388f666d1210a34c8444",
    "bridge/build-only.sh": "ac45bf54fa2dab21a6c3f285e644286afe05a8ce46d5182bd4c82d7592a9df3a",
}
NOTE = "one hosted worker only; not formal Seed A, fixed point, release, or performance evidence"
SENTINEL = b"Laju sandbox: preserve this existing output.\n"
HOSTENV = {"LC_ALL": "C", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}
MAX_SOURCE = 65536
MAX_COMPILER = 8 * 1024 * 1024
QUOTA = 32 * 1024 * 1024
NINODES = 1024
DOCKER = "/usr/bin/docker"
PYTHON = "/usr/bin/python3"
NAMES = {"program.elf", ".stage0-pending"}

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)
def hash256(b):
    return hashlib.sha256(b).hexdigest()
def canonical(s):
    return json.dumps(s, sort_keys=True, separators=(",", ":"))
def stage(msg, fields):
    print("LAJU-LAB " + msg + " " + canonical(fields), flush=True)
def small_read(path, cap):
    fd = os.open(path, os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= cap, f"nonregular/oversized file: {Path(path).name}")
        val = f.read(cap+1)
        need(len(val) == a.st_size and identity(os.fstat(f.fileno())) == identity(a), f"unstable file: {Path(path).name}")
        return val, a
def identity(s):
    return [s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns]
def fresh(path, data, mode=0o600):
    fd = os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW|os.O_CLOEXEC, mode)
    with os.fdopen(fd,"wb") as f:
        f.write(data)
def known(path, digest):
    actual, _ = small_read(path, MAX_SOURCE)
    need(hash256(actual) == digest, f"input pin mismatch: {path.name}")
    return actual
def safe_docker_path(p):
    x = os.path.abspath(p)
    need(x == str(p) and re.fullmatch(r"/[A-Za-z0-9_./-]+", x) is not None, "unsuitable stage pathname")
    return x

def elapsed_cmd(argv, cwd, caps=32768, seconds=30, env=None, input_file=None):
    # Concurrent bounded capture; cannot allocate an unbounded string from the candidate.
    buffers = [bytearray(), bytearray()]
    start = time.monotonic()
    p = subprocess.Popen(argv, cwd=cwd, env=env if env is not None else HOSTENV,
                         stdin=subprocess.DEVNULL if input_file is None else input_file,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(p.stdout,selectors.EVENT_READ,0)
            selector.register(p.stderr,selectors.EVENT_READ,1)
            while selector.get_map():
                left = seconds - (time.monotonic() - start)
                if left <= 0:
                    raise RuntimeError("supervisor wall deadline exceeded")
                for key,_ in selector.select(left):
                    data = os.read(key.fd,4096)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    buf=buffers[key.data]
                    need(len(buf)+len(data) <= caps, "supervisor stream capture limit exceeded")
                    buf += data
        rem = max(0.1,seconds-(time.monotonic()-start))
        rc = p.wait(timeout=rem)
        return rc, bytes(buffers[0]), bytes(buffers[1]), round(time.monotonic()-start,6)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait(timeout=4)
        p.stdout.close(); p.stderr.close()

def demand(argv, cwd, **opts):
    r = elapsed_cmd(argv,cwd,**opts)
    if r[0]!=0:
        # JSON escaping in the workflow error strips terminal controls; never pipe this to the shell.
        extra = r[2].decode("ascii",errors="replace")[:1700]
        raise RuntimeError(f"trusted supervisor command failed ({r[0]}): {Path(argv[0]).name} " + canonical(extra))
    return r[1]

def check_static_x64(blob, limit):
    need(64 <= len(blob) <= limit and blob[:7] == b"\x7fELF\x02\x01\x01",
         "bad ELF magic/class/endian")
    kind,machine,version = struct.unpack_from("<HHI",blob,16)
    off, = struct.unpack_from("<Q",blob,32)
    ents,num = struct.unpack_from("<HH",blob,54)
    need(kind in (2,3) and machine == 62 and version == 1 and ents == 56 and 1 <= num <= 100 and
         64 <= off <= len(blob)-ents*num, "bad ELF x86-64 program-header table")
    types=[]
    for i in range(num):
        tag,flags,pos,_,_,size,mem,_ = struct.unpack_from("<IIQQQQQQ",blob,off+i*ents)
        need(pos <= len(blob) and size <= len(blob)-pos and (tag!=1 or size<=mem), "malformed ELF segment")
        need(tag not in (2,3) and not (tag in (1,0x6474E551) and (flags & 3)==3),
             "ELF dynamic/interpreter/W+X segment refused")
        types.append(tag)
    need(1 in types,"ELF has no load segment")

def exact_mount(path, expected_uid, expected_gid):
    f = Path("/proc/self/mountinfo").read_text().splitlines()
    a = [line.split(" - ",1) for line in f if line.split()[4] == str(path)]
    need(len(a) == 1,"no unique quota mount")
    left,right=a[0]
    fs=right.split()
    opts=set(left.split()[5].split(","))
    need(fs[0]=="tmpfs" and "rw" in opts and {"nosuid","nodev","noexec"}<=opts, "quota mount flags refused")
    m=os.stat(path); v=os.statvfs(path)
    need(m.st_uid==expected_uid and m.st_gid==expected_gid and stat.S_IMODE(m.st_mode)==0o700 and
         0<v.f_frsize*v.f_blocks<=QUOTA and 0<v.f_files<=NINODES,"quota mount ownership/limits refused")

@contextlib.contextmanager
def quota(d, uid, gid):
    q=d/"quota"
    q.mkdir(mode=0o700)
    demand(["/usr/bin/sudo","-n","--","/usr/bin/mount","-t","tmpfs","-o",
            f"rw,size={QUOTA},nr_inodes={NINODES},uid={uid},gid={gid},mode=0700,nosuid,nodev,noexec",
            "tmpfs",safe_docker_path(q)],d)
    try:
        exact_mount(q,uid,gid)
        yield q
    finally:
        demand(["/usr/bin/sudo","-n","--","/usr/bin/umount","--",safe_docker_path(q)],d)

class Docker:
    def __init__(self,d):
        self.d=d
        envdir=d/"docker-client-config"
        envdir.mkdir(mode=0o700)
        self.uid,self.gid=os.getuid(),os.getgid()
        need(self.uid>0 and self.gid>0,"nonroot GitHub runner required")
        self.env=HOSTENV | {"DOCKER_CONFIG": str(envdir),"DOCKER_HOST":"unix:///var/run/docker.sock",
                            "LAJU_HOST_ONLY":"synthetic host-only value"}
        self.intern=[]
        self.host_conf=d/"isolated-config"
        self.host_conf.mkdir()
        for name,data in (("hosts",b"127.0.0.1 localhost\n"),("hostname",b"laju-lab\n"),("resolv.conf",b"# offline\n")):
            fresh(self.host_conf/name,data,0o444)
        self.engine=demand([DOCKER,"version","--format","{{.Server.Version}}"],d,env=self.env).decode("ascii").strip()
        need(re.fullmatch(r"[0-9A-Za-z.+-]+",self.engine),"bad Docker engine identifier")

    def image(self,path,key):
        t=self.d/(key+".tar")
        demand(["/usr/bin/tar","--sort=name","--mtime=@0","--owner=0","--group=0","--numeric-owner",
                "-cf",safe_docker_path(t),"-C",safe_docker_path(path),"."],self.d,seconds=45)
        tag="laju-bootstrap-lab-"+key+":"+uuid.uuid4().hex
        out=demand([DOCKER,"image","import","--platform=linux/amd64",safe_docker_path(t),tag],self.d,env=self.env,seconds=75)
        image=out.decode("ascii").strip()
        self.intern.append(tag)
        need(re.fullmatch(r"sha256:[0-9a-f]{64}",image),"missing imported immutable image ID")
        v=demand([DOCKER,"image","inspect","--format","{{.Id}}",tag],self.d,env=self.env).decode().strip()
        need(v==image,"imported image identity mismatch")
        return image

    @staticmethod
    def bind(host,dest,readonly=True):
        return "type=bind,source="+safe_docker_path(host)+",target="+dest+(",readonly" if readonly else "")
    def run(self,img,entry,mounts,args=(),build=False,cap=8192,input_data=None):
        nm="laju-bootstrap-lab-"+uuid.uuid4().hex
        command=[DOCKER,"run","--rm","--pull=never","--network=none","--platform=linux/amd64","--read-only",
                 "--cap-drop=ALL","--security-opt=no-new-privileges:true","--ipc=none","--cgroupns=private",
                 "--user",f"{self.uid}:{self.gid}","--pids-limit","64" if build else "16","--cpus","1",
                 "--memory","1g" if build else "64m","--memory-swap","1g" if build else "64m",
                 "--ulimit","core=0:0","--ulimit","nofile=64:64",
                 "--ulimit","cpu=60:60" if build else "cpu=5:5",
                 "--ulimit","fsize=8388608:8388608" if build else "fsize=131072:131072",
                 "--log-driver=none","--no-healthcheck","--name",nm,
                 "--entrypoint",entry]
        # Override Docker's generated files with read-only, non-secret originals.
        for item in ("hosts","hostname","resolv.conf"):
            command+=["--mount",self.bind(self.host_conf/item,"/etc/"+item)]
        if build:
            command+=["--tmpfs","/tmp:rw,noexec,nosuid,nodev,size=128m,mode=1777","--workdir","/tmp",
                      "--env","LC_ALL=C","--env","PATH=/usr/bin:/bin","--env","TMPDIR=/tmp",
                      "--env","SOURCE_DATE_EPOCH=0"]
        for host,dest,ro in mounts:
            command+=["--mount",self.bind(host,dest,ro)]
        try:
            if input_data is None:
                return elapsed_cmd(command+[img,*args],self.d,cap,130 if build else 16,env=self.env)
            # The only nonempty stdin is the reviewed app-control trial. No
            # host file is bind-mounted or passed to the compiler as a channel.
            need(entry=="/bin/app" and not build and not args and len(mounts)==1
                 and mounts[0][1:]==("/bin/app",True)
                 and type(input_data) is bytes and len(input_data)==1,
                 "unexpected application stdin capability")
            with tempfile.TemporaryFile(dir=self.d) as f:
                f.write(input_data)
                f.seek(0)
                return elapsed_cmd(command+["--interactive",img],self.d,cap,16,env=self.env,input_file=f)
        finally:
            # No unrelated resources touched; ensure a timeout didn't leave a living container.
            r = elapsed_cmd([DOCKER,"rm","--force",nm],self.d,env=self.env,seconds=12)
            need(r[0]==0 or b"No such container" in r[2],"owned sandbox container cleanup was not verified")

    def cleanup(self):
        for name in reversed(self.intern):
            demand([DOCKER,"image","rm",name],self.d,env=self.env,seconds=30)

def shell_preflight():
    return b"""#!/bin/sh
set -euC
umask 077
test -z "${GITHUB_TOKEN-}${GITHUB_WORKSPACE-}${LAJU_HOST_ONLY-}${ACTIONS_RUNTIME_TOKEN-}"
test ! -e /run/docker.sock
test ! -e /.git
test ! -e /home/runner
test ! -e "$2"
if ( printf nope > /not-allowed ) 2>/dev/null; then exit 19; fi
if ( printf nope > /src/not-allowed ) 2>/dev/null; then exit 20; fi
/usr/bin/python3 -I -S -B -c 'import hashlib,re; assert len(hashlib.sha256(b"toolcheck").digest())==32; assert re.fullmatch("a","a")'
case "$1" in gcc|clang) cc=/usr/bin/"$1";; *) exit 64;; esac
"$cc" -std=c17 -O2 -static -Wall -Wextra -Werror -Wl,--build-id=none -Wl,-z,noexecstack /src/probe.c -o /tmp/probe
/bin/cat /tmp/probe >/out/probe.elf
"""
def min_image(d,key):
    p=d/(key+"-root")
    for entry in ("bin","etc"):
        (p/entry).mkdir(parents=True)
    if key=="compiler":
        for entry in ("in","out"): (p/entry).mkdir()
        fresh(p/"in/input.laju",b"")
    fresh(p/"bin"/("app" if key=="application" else "worker"),b"")
    for n in ("hosts","hostname","resolv.conf"): fresh(p/"etc"/n,b"")
    return p

def allow_status(r,want,label,quiet=False):
    msg={"expected":want,"observed":r[0],"stdout_bytes":len(r[1]),"stderr_bytes":len(r[2])}
    stage(label,msg)
    if r[0]!=want:
        # bounded, escaped diagnostics; never interpreted as Workflow commands
        stage("diagnostic",{"stage":label,"stderr":r[2][:1500].decode("ascii",errors="replace")})
    need(r[0]==want and ((not r[1] and not r[2]) if quiet else True),label+" failed")

def verify(repo,captures,mode,d):
    raw=demand([PYTHON,"-I","-S","-B",str(repo/"ci/verify_stage0.py"),mode,str(repo),str(captures)],d)
    r=json.loads(raw)
    need(r["cases_checked"]==len(FIXTURES) and r["output_bytes"]==132 and r["official_gate"]=="unpassed",
         "verifier result incomplete")
    return r

def verify_source_capability(repo,captures,phase,d):
    raw=demand([PYTHON,"-I","-S","-B",str(repo/"ci/verify_source_capability.py"),phase,str(captures)],d)
    return json.loads(raw)

def compiler_source_experiment(repo,d,q,docker,candidate_image,app_image,worker):
    original=known(repo/"upstream/stage0.laju",PINS["upstream/stage0.laju"])
    body=known(repo/"tests/source-capability.laju","6fd02ac7740425a73b9e9fac21f782825769a60b352fcdbef66c230f068c9027")
    need(len(original)==50622 and original[144:].startswith(b"struct Build {")
         and original[606:].startswith(b"struct Comparison {"),"unexpected exact record cut")
    pairs=(("full-source-new",original,False),
           ("full-source-existing",original,True),
           ("scalar-control",original[:144]+body,False),
           ("record-prefix",original[:606]+body,False))
    captures=d/"capability-captures"
    captures.mkdir(mode=0o700)
    for label,source,prior in pairs:
        case=captures/label
        case.mkdir(mode=0o700)
        i=d/("capability-"+label+".laju")
        fresh(i,source,0o444)
        o=q/("capability-"+label)
        o.mkdir(mode=0o700)
        dest=o/"program.elf"
        if prior:
            fresh(dest,SENTINEL)
            old,meta=small_read(dest,MAX_SOURCE)
            fresh(case/"before.bin",old)
            fresh(case/"before-id.json",canonical(identity(meta)).encode("ascii"))
        before=sorted(p.name for p in o.iterdir())
        r=docker.run(candidate_image,"/bin/worker",[(worker,"/bin/worker",True),(i,"/in/input.laju",True),(o,"/out",False)])
        after=sorted(p.name for p in o.iterdir())
        need(set(after)<=NAMES,"unrecognised output in capability test")
        fresh(case/"input.laju",small_read(i,MAX_SOURCE)[0])
        fresh(case/"compiler.rc",f"{r[0]}\n".encode("ascii"))
        fresh(case/"stdout",r[1]); fresh(case/"stderr",r[2])
        fresh(case/"before-names.json",canonical(before).encode("ascii"))
        fresh(case/"after-names.json",canonical(after).encode("ascii"))
        output=None
        if "program.elf" in after:
            output,meta=small_read(dest,MAX_SOURCE)
            need(stat.S_IMODE(meta.st_mode)==0o600,"capability output mode not 0600")
            fresh(case/"output.elf",output)
            if prior:
                fresh(case/"after-id.json",canonical(identity(meta)).encode("ascii"))
        stage("source-capability/compile",{"case":label,"input_sha256":hash256(source),"input_bytes":len(source),
              "compiler_status":r[0],"stdout_bytes":len(r[1]),"stderr_bytes":len(r[2]),
              "supervisor_wall_seconds":r[3],"before_names":before,"after_names":after,
              "output_bytes":len(output) if output is not None else None,
              "output_sha256":hash256(output) if output is not None else None})
    # There is no golden for this particular scalar program. The distinct
    # verifier checks actual input provenance, reject/no-replace outcomes and
    # static ELF shape before *any* further target is loaded. Unexpected full
    # source output is inspected as data, never run as a compiler.
    first=verify_source_capability(repo,captures,"before",d)
    stage("source-capability/verified-before",first)
    exact=known(captures/"scalar-control/output.elf",first["scalar_elf_sha256"])
    check_static_x64(exact,MAX_SOURCE)
    control=d/"source-capability-checked.elf"
    fresh(control,exact,0o500)
    runs=captures/"native"
    runs.mkdir(mode=0o700)
    for label,data in (("a",b"A"),("b",b"B"),("z",b"Z")):
        app=known(control,first["scalar_elf_sha256"])
        r=docker.run(app_image,"/bin/app",[(control,"/bin/app",True)],input_data=data)
        need(known(control,hash256(app))==app,"checked scalar binary changed during run")
        case=runs/label
        case.mkdir(mode=0o700)
        fresh(case/"input",data)
        fresh(case/"app.sha256",(hash256(app)+"\n").encode("ascii"))
        fresh(case/"runtime.rc",f"{r[0]}\n".encode("ascii"))
        fresh(case/"stdout",r[1]); fresh(case/"stderr",r[2])
        stage("source-capability/runtime",{"case":label,"app_sha256":hash256(app),"native_status":r[0],
              "stdout_bytes":len(r[1]),"stderr_bytes":len(r[2]),"supervisor_wall_seconds":r[3]})
    result=verify_source_capability(repo,captures,"after",d)
    stage("source-capability/verified-after",result)
    return result

def experiment(repo,d,q,docker,flavor,source_capability=False):
    src=d/"six-only"
    src.mkdir()
    for rel,pin in PINS.items():
        name=repo/rel
        fresh(src/name.name,known(name,pin),0o444)
    prime=d/"trusted-probe"
    prime.mkdir()
    fresh(prime/"probe.c",small_read(repo/"ci/probe.c",MAX_SOURCE)[0],0o444)
    fresh(prime/"preflight.sh",shell_preflight(),0o444)
    outer=d/"host-only"
    fresh(outer,b"synthetic-only")
    rr=d/"toolchain-root";rr.mkdir()
    tool_info=installed_toolroot()(rr).content(flavor)
    for n in ("hosts","hostname","resolv.conf"): fresh(rr/"etc"/n,b"")
    inventory=canonical(tool_info).encode("ascii")
    host_image=docker.image(rr,"build")
    candidate_image=docker.image(min_image(d,"compiler"),"compiler")
    app_image=docker.image(min_image(d,"application"),"application")
    stage("toolchain",{"source":"checksummed installed Ubuntu packages; no network download",
                        "host_image":host_image,"compiler_image":candidate_image,"application_image":app_image,
                        "tool_manifest_sha256":hash256(inventory),"tool_files":len(tool_info["entries"]),
                        "tool_versions":tool_info["versions"],"packages":tool_info["packages"],
                        "tool_entry_hashes": {p:v["sha256"] for p,v in tool_info["entries"].items()
                                              if re.search(r"/(?:cc1|collect2|ld[^/]*|[^/]+-gcc-[0-9]+|clang-[0-9]+|python3\.[0-9]+)$",p)}})
    bo=q/"probe-build";bo.mkdir(mode=0o700)
    r=docker.run(host_image,"/bin/sh",[(prime,"/src",True),(bo,"/out",False)],
                 ("/src/preflight.sh",flavor,str(outer)),build=True)
    allow_status(r,0,"isolation/build-preflight",quiet=True)
    need({x.name for x in bo.iterdir()}=={"probe.elf"},"unexpected toolchain probe outputs")
    probe,_=small_read(bo/"probe.elf",MAX_COMPILER); check_static_x64(probe,MAX_COMPILER)
    probe_exe=d/"trusted-probe.elf"
    fresh(probe_exe,probe,0o500)
    probe_in=d/"probe-input.laju";fresh(probe_in,b"sandbox probe\n",0o444)
    probe_out=q/"probe-compile";probe_out.mkdir(mode=0o700)
    r=docker.run(candidate_image,"/bin/worker",[(probe_exe,"/bin/worker",True),(probe_in,"/in/input.laju",True),(probe_out,"/out",False)],("case",str(outer)))
    allow_status(r,0,"isolation/compile-preflight",quiet=True)
    need({x.name for x in probe_out.iterdir()}=={"probe-ok"} and small_read(probe_out/"probe-ok",64)[0]==b"sandbox probe\n",
         "unexpected compile preflight writes")
    r=docker.run(app_image,"/bin/app",[(probe_exe,"/bin/app",True)],("app",str(outer)))
    allow_status(r,0,"isolation/run-preflight",quiet=True)

    out=q/"build";out.mkdir(mode=0o700)
    b=docker.run(host_image,"/bin/sh",[(src,"/src",True),(out,"/out",False)],
                 ("/src/build-only.sh",flavor),build=True)
    allow_status(b,0,"canonical Stage 0 translated and linked")
    need({x.name for x in out.iterdir()}=={"stage0-host","stage0.c"},"unexpected stage build writes")
    executable,_=small_read(out/"stage0-host",MAX_COMPILER)
    generated,_=small_read(out/"stage0.c",MAX_COMPILER)
    check_static_x64(executable,MAX_COMPILER)
    need(bool(generated),"missing generated source")
    # Execute from a private copy on an executable filesystem, not the quota tmpfs.
    # Verify original generated outputs separately; never chmod candidate/sentinel files.
    worker=d/"stage0-host";fresh(worker,executable,0o500)
    report={"host":{"sha256":hash256(executable),"bytes":len(executable)},
            "translation":{"sha256":hash256(generated),"bytes":len(generated)},
            "build_supervisor_wall_seconds":b[3],"cases":{}}
    stage("stage0-image",{"host":report["host"],"translation":report["translation"]})
    cases=d/"verifier-input";cases.mkdir(mode=0o700)
    for name,(filename,pin,expected) in FIXTURES.items():
        i=d/(name+".laju")
        x=known(repo/"upstream"/filename,pin)
        fresh(i,x,0o444)
        folder=q/name
        folder.mkdir(mode=0o700)
        candidate=folder/"program.elf"
        has_before=name.endswith("-existing")
        before, first = None, None
        if has_before:
            fresh(candidate,SENTINEL)
            before,first=small_read(candidate,MAX_SOURCE)
        cap=cases/name
        cap.mkdir(mode=0o700)
        initial=sorted(p.name for p in folder.iterdir())
        r=docker.run(candidate_image,"/bin/worker",[(worker,"/bin/worker",True),(i,"/in/input.laju",True),(folder,"/out",False)])
        allow_status(r,expected,"compile "+name,quiet=True)
        ended=sorted(p.name for p in folder.iterdir())
        need(set(ended)<=NAMES,"unsupervised case output")
        actual,after=(small_read(candidate,MAX_SOURCE) if "program.elf" in ended else (None,None))
        fresh(cap/"input.laju",small_read(i,MAX_SOURCE)[0])
        fresh(cap/"compiler.rc",f"{r[0]}\n".encode("ascii"))
        fresh(cap/"before-names.json",canonical(initial).encode("ascii"))
        fresh(cap/"after-names.json",canonical(ended).encode("ascii"))
        if has_before:
            need(first is not None and after is not None,"sentinel disappeared")
            fresh(cap/"before.bin",before)
            fresh(cap/"before-id.json",canonical(identity(first)).encode("ascii"))
            fresh(cap/"after-id.json",canonical(identity(after)).encode("ascii"))
        if actual is not None:
            need(stat.S_IMODE(after.st_mode)==0o600,"case output mode not 0600")
            fresh(cap/"output.elf",actual)
        report["cases"][name]={"input_sha256":hash256(x),"input_hex":x.hex(),
                                "compiler_status":r[0],"compile_stdout_hex":r[1].hex(),"compile_stderr_hex":r[2].hex(),
                                "compile_supervisor_wall_seconds":r[3],"output_names_before":initial,"output_names_after":ended}
        if has_before:
            report["cases"][name]["sentinel_unchanged"]=(before==actual and identity(first)==identity(after))
        if actual is not None: report["cases"][name]["output_hex"]=actual.hex()
    first=verify(repo,cases,"--bytes-only",d)
    stage("independent-bytes-only",first)
    for name,want,digest in (("exit42",42,first["exit42_sha256"]),("return41",41,first["canary_sha256"])):
        exact=known(cases/name/"output.elf",digest)
        check_static_x64(exact,MAX_SOURCE)
        disposable=d/(name+".checked.elf")
        fresh(disposable,exact,0o500)
        need(small_read(disposable,MAX_SOURCE)[0]==exact,"validated private copy changed")
        r=docker.run(app_image,"/bin/app",[(disposable,"/bin/app",True)])
        allow_status(r,want,"native "+name,quiet=True)
        for key,value in (("runtime.rc",f"{r[0]}\n".encode("ascii")),("runtime.stdout",r[1]),("runtime.stderr",r[2])):
            fresh(cases/name/key,value)
        report["cases"][name].update(runtime_status=r[0],runtime_stdout_hex=r[1].hex(),runtime_stderr_hex=r[2].hex(),
                                     runtime_supervisor_wall_seconds=r[3])
    final=verify(repo,cases,"--check",d)
    report.update(verifier=final,scope=NOTE,canonical_upstream=BOOTSTRAP,tool_manifest_sha256=hash256(inventory))
    if source_capability:
        report["source_capability"]=compiler_source_experiment(repo,d,q,docker,candidate_image,app_image,worker)
    return report

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--compiler",choices=("gcc","clang"),required=True)
    ap.add_argument("--source-capability",action="store_true")
    args=ap.parse_args()
    branch=("experiment/stage0-source-capability-v1" if args.source_capability else "experiment/stage0-ci-v1")
    # The launcher is intentionally not usable as a bypass for a Dot/local capability denial.
    need(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         os.environ.get("GITHUB_REPOSITORY")==LAB and
         os.environ.get("GITHUB_REF")==("refs/heads/"+branch) and
         os.environ.get("GITHUB_EVENT_NAME") in ("create","push","workflow_dispatch"),
         "only the reviewed experiment branch on GitHub's hosted lab runner")
    need(os.uname().sysname=="Linux" and os.uname().machine=="x86_64","Linux x86-64 only")
    release=Path("/etc/os-release").read_text()
    need('ID=ubuntu' in release.splitlines() and 'VERSION_ID="24.04"' in release.splitlines(),"Ubuntu 24.04 only")
    need(all(Path(p).is_file() for p in (DOCKER,"/usr/bin/sudo","/usr/bin/mount","/usr/bin/umount")),
         "required preinstalled GitHub runner tools missing")
    sha=os.environ.get("GITHUB_SHA","")
    run_id=os.environ.get("GITHUB_RUN_ID","")
    image=os.environ.get("ImageVersion","not-reported")
    need(re.fullmatch("[a-f0-9]{40}",sha) and re.fullmatch("[0-9]+",run_id)
         and re.fullmatch("[0-9A-Za-z_.-]+",image),"invalid GitHub run identity")
    repo=Path(__file__).resolve().parents[1]
    need(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True)==repo, "launch checkout directory mismatch")
    checked=demand(["/usr/bin/git","-C",str(repo),"rev-parse","--verify","HEAD^{commit}"],repo)
    need(checked.decode("ascii").strip()==sha,"runner did not verify the reviewed event commit")
    t=Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-bootstrap-lab-",dir=t) as scratch:
        d=Path(scratch)
        need(re.fullmatch(r"/[A-Za-z0-9_./-]+",str(d)) and d.stat().st_uid==os.getuid()
             and stat.S_IMODE(d.stat().st_mode)==0o700,"untrusted runner temporary directory")
        # Test the verifier itself before a producer can start; it has no mounted references.
        first=demand([PYTHON,"-I","-S","-B",str(repo/"ci/verify_stage0.py"),"--self-test",str(repo)],d)
        stage("independent-self-test",json.loads(first))
        docker=Docker(d)
        stage("runner",{"id":run_id,"lab_commit":sha,"image_version":image,"kernel":os.uname().release,
                        "docker":docker.engine,"host_compiler":args.compiler,"scope":NOTE})
        with quota(d,docker.uid,docker.gid) as q:
            stage("isolation/quota",{"bytes":QUOTA,"inodes":NINODES,"noexec":True,"owned_nonroot":True})
            try:
                result=experiment(repo,d,q,docker,args.compiler,args.source_capability)
            finally:
                docker.cleanup()
    # Bounded public data ONLY: exact public inputs/fixture output in hex, no C, compiler,
    # writable dir paths, secrets, image tarballs, or raw diagnostics uploaded as artifacts.
    result.update(run_id=run_id,lab_commit=sha,host_compiler=args.compiler)
    stage("EVIDENCE",result)

if __name__=="__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as e:
        # Workflow output always has a controlled prefix and a single JSON-escaped line.
        stage("BLOCKED",{"why":str(e)[:2200],"scope":NOTE})
        sys.exit(1)
