"""Compiler-output parity on a single fixed public Stage 0 experiment. Never run emitted programs."""
from hashlib import file_digest, sha1, sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types

REPO = "UntaDotMy/laju-bootstrap-lab"
BRANCH = "refs/heads/experiment/stage0-owned-borrow-leaf-v1"
PARENT = "09e9b192bced04e73a5cfa63e7a68a3fd268bab9"
PARENT_TREE = "fe7802a7137744c39579aacf4cc311845aa4b00a"
LAUNCH = "ci/owned_mutation_compile.py"
LAUNCH_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
PACK = "upstream/owned-borrow-leaf/cases.json"
WORKFLOW = ".github/workflows/owned-borrow-leaf-compile.yml"
DRIVER = "ci/owned_borrow_leaf_compile.py"
CORE = "upstream/owned-borrow-leaf/stage0.laju"
ADD = frozenset((WORKFLOW, DRIVER, PACK, CORE))
PACK_PIN = (7727, "16827487fbec30372571c3622e3652acc33653a2f8f4992b8c269a4fef2dd141")
# The parent compiler is reconstructed by the exact already-reviewed public
# driver. The candidate is the independently reviewed source, not a new bridge.
PREVIOUS_DRIVER = "ci/owned_product_compile.py"
PREVIOUS_DRIVER_PIN = (21120, "fed5d73bd97cee0e30d2315f628dbf78700a1d0533103b5644789f4e7fcd8d04")
CORES = {
    "baseline": ("c74c6ffba7effb11ab370189f1ad3f785b6baeab", 65419, "f4fdfe0d74f418f671709b6a54e3780cc11de425aaf13e24046d8ce85a54d413"),
    "borrow": ("8cfb047b7440347d4796f7c70a8777e97cf2c6fe", 65088, "dc8c85c56f7e317b781be295d42ed4d9d3335a588ff1f09fe8a3dd13506f8a12"),
}
RELAY = {"baseline": "81e70dfd410126ef0ea1e793a099afb122ddfa753dc42ec8292bafbafefa0e36", "borrow": "ed614065f00eeecea862656a73d65b6073d1d696d8c99de410546f62c6c3fc14"}
BASE_WORKER = "a93e9f586560c3bcb67e543a244d74cc6186eb38f42cf3f08a94b1710ff1de3c"
TOOLROOT = "122445325dd703df544b96006da991d2739f2fddeb2802940231bb365503dfb4"
IMAGE_VERSION = "20261129.29.1"
EXIT42 = (132, "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179")
MAX_OUTPUT = 8192


def need(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def pin(raw):
    return (len(raw), sha256(raw).hexdigest())


def oid(raw):
    return sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def sealed(path, maximum, expected=None):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and a.st_nlink == 1 and 0 < a.st_size <= maximum, "invalid input object")
        raw = f.read(maximum + 1)
        ident = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        need(len(raw) == a.st_size and ident(a) == ident(os.fstat(f.fileno())) == ident(os.lstat(path)), "unstable input")
        if expected is not None:
            need(pin(raw) == expected, "sealed content mismatch")
        return raw


def exact_tree(repo, base, rev):
    git = ["/usr/bin/git", "--no-replace-objects", "-C", str(repo)]
    take = lambda tail: base.demand(git + tail, repo, caps=65536, seconds=15)
    need(take(["rev-parse", "--verify", "HEAD^{commit}"]) == (rev + "\n").encode(), "checkout differs from event")
    headers = take(["cat-file", "commit", rev]).split(b"\n\n", 1)[0].splitlines()
    need([h for h in headers if h.startswith(b"parent ")] == [("parent " + PARENT).encode()], "wrong direct parent")
    need(take(["rev-parse", "--verify", PARENT + "^{tree}"]) == (PARENT_TREE + "\n").encode(), "wrong parent tree")
    delta = take(["diff-tree", "--no-commit-id", "--no-renames", "--no-ext-diff", "-r", "--name-status", "-z", PARENT, rev])
    complete = sorted(ADD)
    need(delta == b"".join(b"A\0" + n.encode() + b"\0" for n in complete), "not the exact additive overlay")
    for name in complete:
        data = sealed(repo / name, 65536)
        want = ("100644 blob " + oid(data) + "\t" + name).encode() + b"\0"
        need(take(["ls-tree", "-z", rev, "--", name]) == want, "added path mode/blob mismatch")


POS = ("second-42", "first-37", "different-17", "nested-43", "main-owned-42", "last-field-42")
NEG = ("reject-by-value", "reject-scalar", "reject-literal", "reject-second-arg", "reject-member-borrow", "reject-mutable-arg", "reject-mutable-formal", "reject-second-formal", "reject-record-second", "reject-wrong-field-type", "reject-unknown-field", "reject-foreign-formal", "reject-bare-ref", "reject-ref-return", "reject-store", "reject-address-escape", "reject-wrong-nominal", "reject-self-borrow-init", "reject-mutable-local")
HIST = ("build-value-42", "pick-b-42", "pick-a-37", "pick-b-17")
GOLD = {
    "second-42": (288, "772e55e60a2cba23080f5e150bc5f931ca26bb588b90e358d6553ef1fc6455f2"),
    "first-37": (288, "64dfa48e07773cc9bdc3da0f8d3bc92030a937b35e050d36dc5330905d0d31a8"),
    "different-17": (288, "8340605241046d98195076b246bfe2c20374a2dac91885094b1a05c67dd87895"),
    "nested-43": (319, "47e2e80999a3883c45be674d56b61db74144d38b4a9a80001e27c684c2e182f7"),
    "main-owned-42": (203, "f427e5ba3f6fb7248bd8ccc3c734e2567478d1e28208a402f19eb0e9aa6a4872"),
    "last-field-42": (564, "b6735c62b680b9418e130fa8dcefd3731ec14259793381b709992324985467e5"),
    "build-value-42": (430, "bf62fd2901d54d95c9bba7ce641110b70f8ab0c3d6f1218c24781080f4a9a65a"),
    "pick-b-42": (275, "9c504ab77f0dea90f7ddc77e4fc962240ac6fa71169ddc9a2efaebf0f0db30ec"),
    "pick-a-37": (275, "980354ae0a30e5be05f00af6ed6acbd350265d32f61d1c377bf2ba7d46d1c467"),
    "pick-b-17": (275, "e865e910b4bbd8bbab36f11da9fb2e8061e0d5c59bde9121b3317824414796d3"),
    "exit42": EXIT42,
    "scalar-control": (461, "044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844"),
}


def inputs(repo):
    previous = types.ModuleType("frozen_record_product")
    previous.__file__ = str(repo/PREVIOUS_DRIVER)
    old = sealed(repo/PREVIOUS_DRIVER, PREVIOUS_DRIVER_PIN[0], PREVIOUS_DRIVER_PIN)
    exec(compile(old,previous.__file__,"exec"),previous.__dict__)
    former, controls = previous.inputs(repo)
    cores = {"baseline":former["record"], "borrow":sealed(repo/CORE,65536,CORES["borrow"][1:])}
    for role, data in cores.items():
        need((oid(data), *pin(data)) == CORES[role], "incorrect compiler bytes")
    obj = json.loads(sealed(repo/PACK,PACK_PIN[0],PACK_PIN))
    need(set(obj)=={"format","inputs"} and obj["format"]=="immutable-borrow-leaf-product-v1"
         and set(obj["inputs"])==set(POS+NEG), "incorrect fixture inventory")
    raw = {k: obj["inputs"][k].encode("ascii") for k in POS+NEG}
    for k in HIST+("exit42",):
        raw[k] = controls[k]
    raw["scalar-control"] = sealed(repo/"upstream/leading-records/scalar-control.laju",1133)
    need(oid(raw["scalar-control"])=="11faeb4cac5e485aae86f2d28bc0d33343878635","bad scalar control")
    need(all(0<len(data)<=1133 for data in raw.values()) and len(set(raw.values()))==31,"bad fixed inputs")
    return cores, raw


def trials():
    groups = {}
    def add(label, role, key, status, prior=False):
        need(label not in groups, "duplicate case")
        groups[label] = {"role":role,"key":key,"status":status,"prior":prior}
    for i,name in enumerate(POS,1):
        add("B%02d"%i,"baseline",name,65)
        add("P%02d"%i,"borrow",name,0)
    for i,name in enumerate(NEG,1):
        add("N%02d"%i,"borrow",name,65)
        add("S%02d"%i,"borrow",name,65,True)
    for i,name in enumerate(HIST,1):
        add("H%02d"%i,"borrow",name,0)
    for i,role in enumerate(("baseline","borrow"),1):
        add("E%02d"%i,role,"exit42",0)
        add("C%02d"%i,role,"scalar-control",0)
    add("X01","borrow",POS[0],73,True)
    need(len(groups)==59,"out-of-scope case census")
    return groups


def inspect_root(root, regular, aliases, extra_dirs, root_mode):
    dirs = set(extra_dirs)
    for rel in list(regular) + list(aliases) + list(extra_dirs):
        dirs.update(str(p) for p in Path(rel).parents if p != Path("."))
    seen = set()
    need(stat.S_ISDIR(root.lstat().st_mode) and stat.S_IMODE(root.lstat().st_mode) == root_mode, "root mode changed")
    def onerror(e):
        raise e
    for parent, ds, fs in os.walk(root, followlinks=False, onerror=onerror):
        for name in ds + fs:
            p = Path(parent) / name
            rel = p.relative_to(root).as_posix()
            s = p.lstat()
            need(rel not in seen and s.st_uid == os.getuid(), "unexpected image owner/path")
            seen.add(rel)
            if rel in regular:
                mode, size, digest = regular[rel]
                need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and stat.S_IMODE(s.st_mode) == mode and s.st_size == size, "image file metadata differs")
                with p.open("rb") as f:
                    need(file_digest(f, "sha256").hexdigest() == digest, "image file bytes differ")
            elif rel in aliases:
                need(stat.S_ISLNK(s.st_mode) and os.readlink(p) == aliases[rel], "image alias differs")
            else:
                need(rel in dirs and stat.S_ISDIR(s.st_mode) and stat.S_IMODE(s.st_mode) == 0o755, "unlisted image entry")
    need(seen == set(regular) | set(aliases) | dirs, "missing or unexpected image paths")


class FrozenView:
    """Narrow the existing public compile-only supervisor, with no changes to its pins."""
    def __init__(self, base):
        self.base, self.build_info, self.build_root = base, None, None

    def __getattr__(self, name):
        return getattr(self.base, name)

    def installed_toolroot(self):
        base_class = self.base.installed_toolroot()
        outer = self
        class FixedClosure(base_class):
            def content(self, flavor):
                need(flavor == "gcc" and outer.build_info is None, "not the single reviewed GCC closure")
                info = super().content(flavor)
                need(sha256(outer.base.canonical(info).encode("ascii")).hexdigest() == TOOLROOT, "installed toolchain differs from admission")
                outer.build_info, outer.build_root = info, self.root
                return info
        return FixedClosure

    def allow_status(self, result, want, label, quiet=False):
        # Retain every check; do not send any candidate text into public logs.
        need(result[0] == want and (not quiet or (result[1] == b"" and result[2] == b"")), "bounded worker status or stream differs")


def docker_for(base, view, work, quota, cases):
    empty = (0o600, 0, sha256(b"").hexdigest())
    class FixedDocker(base.Docker):
        def __init__(self):
            super().__init__(work)
            self.images = {}
        def image(self, path, key):
            need(key in ("build", "compiler") and key not in self.images, "out-of-scope image")
            if key == "build":
                info = view.build_info
                need(view.build_root == path and info is not None, "unverified toolroot")
                files = {k.lstrip("/"): (v["mode"], v["bytes"], v["sha256"]) for k, v in info["entries"].items()}
                aliases = {k.lstrip("/"): v for k, v in info["aliases"].items()}
                aliases.update({"bin":"usr/bin", "lib":"usr/lib", "lib64":"usr/lib64"})
                files.update({"etc/" + k:empty for k in ("hosts", "hostname", "resolv.conf")})
                inspect_root(path, files, aliases, {"src","tmp","out","in","etc","usr/bin","usr/lib","usr/lib64"}, 0o700)
            else:
                files = {k:empty for k in ("bin/worker","in/input.laju","etc/hosts","etc/hostname","etc/resolv.conf")}
                inspect_root(path, files, {}, {"bin","in","out","etc"}, 0o755)
            img = super().image(path, key)
            need(img not in self.images.values(), "duplicate imported image identity")
            self.images[key] = img
            return img
        def run(self, img, entry, mounts, args=(), build=False, cap=8192, input_data=None):
            need(input_data is None and cap == 8192 and type(build) is bool, "unexpected run option")
            if build:
                need(entry == "/bin/sh" and self.images.get("build") == img, "not the supervised build image")
                if args == ("/src/preflight.sh","gcc",str(work / "helper75-synthetic-outer-marker")):
                    expected = [(work/"helper75-trusted-preflight","/src",True),(quota/"helper75-probe-build","/out",False)]
                else:
                    need(args == ("/src/build-only.sh","gcc"), "out-of-scope build arguments")
                    role = next((w for w in ("baseline","borrow") if mounts[0][0] == work/("helper75-build-src-"+w)), None)
                    need(role, "unapproved build source")
                    expected = [(work/("helper75-build-src-"+role),"/src",True),(quota/("helper75-build-out-"+role),"/out",False)]
            else:
                need(entry == "/bin/worker" and self.images.get("compiler") == img, "not the supervised compiler image")
                if args == ("case",str(work/"helper75-synthetic-outer-marker")):
                    expected = [(work/"helper75-probe","/bin/worker",True),(work/"helper75-probe-in","/in/input.laju",True),(quota/"helper75-probe-compile","/out",False)]
                else:
                    need(not args and len(mounts) == 3, "compiler accepts no arguments or data channel")
                    key = next((k for k in cases if mounts[1][0] == work/("helper75-src-"+k)), None)
                    need(key is not None, "not a fixed compiler case")
                    role = cases[key]["role"]
                    expected = [(work/("helper75-worker-"+role),"/bin/worker",True),(work/("helper75-src-"+key),"/in/input.laju",True),(quota/("helper75-out-"+key),"/out",False)]
            need(mounts == expected, "mounts changed")
            return super().run(img, entry, mounts, args, build=build, cap=cap, input_data=None)
    return FixedDocker()


def verify_case(base, proof, custody, qfd, cfd, capture, case_id, case, src, digest, observed):
    prior, status = case["prior"], case["status"]
    before = ["program.elf"] if prior else []
    after = ["program.elf"] if prior or status == 0 else []
    rec = capture / case_id
    names = {"fact.json","input.laju","compiler.rc","compiler.stdout","compiler.stderr"}
    if prior: names.add("before.bin")
    if after: names.add("output.elf")
    need(proof.names(rec) == names, "wrong captured case paths")
    receipt = json.loads(proof.read(rec / "fact.json", 4096))
    need(set(receipt) == {"worker_sha256","before_names","after_names","before_id","after_id","output_mode","output_sha256"}, "bad facts")
    need(receipt["worker_sha256"] == digest and receipt["before_names"] == before and receipt["after_names"] == after
         and proof.read(rec/"input.laju",1133) == src and proof.read(rec/"compiler.rc",8) == ("%d\n"%status).encode()
         and proof.read(rec/"compiler.stdout",32) == proof.read(rec/"compiler.stderr",32) == b"", "bad status, input or streams")
    with custody._entry(qfd, "helper75-out-"+case_id, directory=True) as q, custody._entry(cfd, case_id, directory=True) as c:
        need(sorted(os.listdir(q)) == after and set(os.listdir(c)) == names, "wrong live/captured path set")
        if not after:
            need(all(receipt[k] is None for k in ("before_id","after_id","output_mode","output_sha256")), "unexpected file survived refusal")
            return
        if prior:
            wanted = base.SENTINEL
        else:
            key = case["key"]
            need(status == 0 and key in GOLD and (case["role"]=="borrow" or key in ("exit42","scalar-control")), "unexpected successful compiler result")
            wanted = proof.read(rec/"output.elf", MAX_OUTPUT)
            need(pin(wanted) == GOLD[key], "output length or hash differs from independent oracle")
            observed[case_id] = pin(wanted)
        fixed = pin(wanted)
        need(receipt["output_mode"] == 0o600 and receipt["output_sha256"] == fixed[1], "wrong mode or output hash")
        with custody._pinned(q,"program.elf",fixed,0o600) as live, custody._pinned(c,"output.elf",fixed,0o600) as copy:
            need(live[1] == copy[1] == wanted, "byte parity failed")
            if prior:
                with custody._pinned(c,"before.bin",fixed,0o600) as old:
                    need(old[1] == wanted and receipt["before_id"] == receipt["after_id"] == base.identity(os.fstat(live[0])), "preexisting output modified")
            else:
                need(receipt["before_id"] is None and receipt["after_id"] is None, "spurious preexisting identity")


def main():
    os.umask(0o022)
    env = os.environ
    need(len(sys.argv)==1 and env.get("GITHUB_ACTIONS")=="true" and env.get("RUNNER_ENVIRONMENT")=="github-hosted"
         and env.get("GITHUB_EVENT_NAME")=="push" and env.get("GITHUB_REPOSITORY")==REPO
         and env.get("GITHUB_REF")==BRANCH and env.get("GITHUB_RUN_ATTEMPT")=="1" and env.get("ImageVersion")==IMAGE_VERSION,
         "wrong event, image, branch, or attempt")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64" and b'VERSION_ID="24.04"' in Path("/etc/os-release").read_bytes().splitlines(), "wrong host")
    rev, run = env["GITHUB_SHA"], env["GITHUB_RUN_ID"]
    need(re.fullmatch("[a-f0-9]{40}",rev) and re.fullmatch("[0-9]+",run), "invalid event id")
    repo = Path(__file__).resolve().parents[1]
    need(repo == Path(env["GITHUB_WORKSPACE"]).resolve(strict=True), "wrong worktree")
    launcher = types.ModuleType("frozen_compile_only")
    launcher.__file__ = str(repo/LAUNCH)
    text = sealed(repo/LAUNCH, 12107, (12107,LAUNCH_SHA))
    exec(compile(text,launcher.__file__,"exec"),launcher.__dict__)
    proof = launcher.prior_proof(repo)
    _, base = proof.inherited(repo)
    exact_tree(repo, base, rev)
    prior = proof.launcher(repo)
    custody = proof.load(repo/"ci/owned_artifact_custody.py",CUSTODY_SHA,"frozen_custody")
    cores, sources = inputs(repo)
    cs, observed = trials(), {}
    temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-borrow-leaf-product-compile-",dir=temp) as wd:
        work = Path(wd)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid() and stat.S_IMODE(work.stat().st_mode)==0o700, "invalid private staging")
        staged = work/"inputs"
        (staged/"upstream").mkdir(parents=True)
        (staged/"bridge").mkdir()
        (staged/"fixtures").mkdir()
        for rel, checksum in base.PINS.items():
            base.fresh(staged/rel,base.known(repo/rel,checksum),0o444)
        spec = lambda path,data: {"path":path,"bytes":len(data),"sha256":sha256(data).hexdigest()}
        workers, notes, records = {}, {}, {}
        relay = base.known(staged/"bridge/translate.py",base.PINS["bridge/translate.py"])
        for role, data in cores.items():
            rel = "upstream/"+role+".laju"
            base.fresh(staged/rel,data,0o444)
            notes[role] = spec(rel,data)
            need(sha256(prior.relay(base,relay,notes[role])).hexdigest()==RELAY[role], "single-source relay differs before build")
        matrix = {"inputs":{}}
        for key, raw in sources.items():
            item = "fixtures/"+key+".laju"
            base.fresh(staged/item,raw,0o444)
            matrix["inputs"][key] = spec(item,raw)
        capture = work/"borrow-leaf-product-compile-capture"
        capture.mkdir(mode=0o700)
        view = FrozenView(base)
        with base.quota(work,os.getuid(),os.getgid()) as quota:
            docker = docker_for(base,view,work,quota,cs)
            try:
                images = launcher.setup_compile_only(view,repo,work,quota,docker)
                need(images == docker.images and set(images)=={"build","compiler"}, "not two isolated content-pinned images")
                for role in ("baseline","borrow"):
                    workers[role], rec = prior.build_worker(view,staged,work,quota,docker,images["build"],role,notes[role])
                    need(rec["single_pin_translator_sha256"]==RELAY[role] and rec["source_sha256"]==notes[role]["sha256"] and rec["source_bytes"]==notes[role]["bytes"],"incorrect build provenance")
                    records[role]=rec
                need(records["borrow"]["worker_sha256"]!=records["baseline"]["worker_sha256"]==BASE_WORKER,"unchanged worker")
                flags=os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_DIRECTORY
                qfd=os.open(quota,flags)
                try:
                    cfd=os.open(capture,flags)
                    try:
                        for key,case in cs.items():
                            r=case["role"]
                            digest=records[r]["worker_sha256"]
                            prior.compile_case(view,staged,work,quota,docker,images["compiler"],capture,matrix,key,case,workers[r],digest)
                            verify_case(base,proof,custody,qfd,cfd,capture,key,case,sources[case["key"]],digest,observed)
                    finally:
                        os.close(cfd)
                finally:
                    os.close(qfd)
                need(proof.names(capture)==set(cs) and set(observed)=={k for k,v in cs.items() if v["status"]==0} and len(observed)==14,"incomplete positive or control evidence")
            finally:
                docker.cleanup()
    base.stage("BORROW-LEAF-COMPILE-ONLY", {"run_id":run,"lab_commit":rev,"parent":PARENT,
               "baseline_source":CORES["baseline"][2],"candidate_source":CORES["borrow"][2],
               "baseline_worker_sha256":records["baseline"]["worker_sha256"],"candidate_worker_sha256":records["borrow"]["worker_sha256"],
               "toolchain_content":TOOLROOT,"fixture_files":31,"compile_calls":59,"baseline_borrow_refusals":6,
               "candidate_borrow_output_matches":6,"invalid_new":19,"invalid_existing":19,"valid_existing":1,
               "old_record_controls":4,"exit42_controls":2,"scalar_controls":2,"workspace_bytes":65536,
               "application_runs":0,"disassembly_runs":0,"exported_files":0})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("BORROW-LEAF COMPILE-ONLY BLOCKED", flush=True)
        sys.exit(1)
