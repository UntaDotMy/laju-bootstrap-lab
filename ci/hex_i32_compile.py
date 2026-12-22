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
BRANCH = "refs/heads/experiment/stage0-hex-i32-compile-v1"
PARENT = "98a29ebe04d212c8f9ab62eeb4ca49d8b0849f43"
PARENT_TREE = "681067e7beac0d16b93663731a983ef796f79a25"
LAUNCH = "ci/owned_mutation_compile.py"
LAUNCH_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
PATCH = "upstream/hex-i32/worker.patch"
PACK = "upstream/hex-i32/cases.json"
WORKFLOW = ".github/workflows/hex-i32-compile.yml"
DRIVER = "ci/hex_i32_compile.py"
ADD = frozenset((WORKFLOW, DRIVER, PATCH, PACK))
PATCH_SHA = "11391f63b725461e5616b4f82b58e994507c63b4620aa3cbd7b52a7349054a3a"
PACK_SHA = "06cdd134719d9f68a66e8292a7981328b35deacca78a421c353c8246e5de17a9"
OLD = ("e28d666ff2993f7279891d2c56feb0fea08372f1", 65519, "b83b850b67fc5a2fc8ce7b93660d148c588a1efa58b531489c01784e6e44e151")
NEW = ("687589d448c3242ebb7aff3d4e18e88b57172466", 65408, "fa62ab37afa96f711e023606e6901da160bfa053d67ccd9ac8bc0fbb8d38b639")
OLD_PATH = "upstream/stage0-owned-i32-mutation.laju"
RELAY = {"baseline": "e3b52a6060c3303937c55d3f9f5eb76d1dbce97329efe96958246fdde18ad605",
         "hex": "803bffff5a18db5abeb734187a7b5dcdb9ac5268264d7cf56d8247ceb75aa800"}
# Prior independent hosted observations: public jobs 156260198161 and 156280478791.
TOOLROOT = "122445325dd703df544b96006da991d2739f2fddeb2802940231bb365503dfb4"
IMAGE_VERSION = "20261129.29.1"
BASE_WORKER = (828232, "71359c47ab62045dd7791875d9257ccdc70661626c290eaab594b69f5ae854ad")
BASE_C = (244966, "ff5f04c940420e53ba2b4af722e9b3d6a7563d6faa362e3bf4d5dd0bd1dc206c")
EXIT42 = (132, "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179")
PLAIN = "46da79b7d85c7b481854c4c58f3708ad2512fb89b7d6569d6fc4a10f780d10ad"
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


def reconstruct(original, patch):
    need((oid(original), *pin(original)) == OLD and pin(patch) == (7328, PATCH_SHA), "wrong original or patch")
    # Inert exact replay, no filesystem path or command is taken from the diff.
    ls = patch.splitlines(keepends=True)
    name = OLD_PATH.encode()
    need(ls[:4] == [b"diff --git a/" + name + b" b/" + name + b"\n",
                    ("index " + OLD[0] + ".." + NEW[0] + " 100644\n").encode(),
                    b"--- a/" + name + b"\n", b"+++ b/" + name + b"\n"], "wrong diff header")
    src = original.splitlines(keepends=True)
    pos, ix, hunks, result = 0, 4, 0, []
    while ix < len(ls):
        h = re.fullmatch(rb"@@ -([0-9]+),([0-9]+) \+([0-9]+),([0-9]+) @@[^\n]*\n", ls[ix])
        need(h, "bad hunk header")
        oldstart, oldlength, newstart, newlength = map(int, h.groups())
        end = oldstart - 1
        need(pos <= end <= len(src), "overlapping old span")
        result.extend(src[pos:end])
        need(len(result) == newstart - 1, "changed new start")
        pos, ix, a, b = end, ix + 1, 0, 0
        while ix < len(ls) and not ls[ix].startswith(b"@@ "):
            slot = ls[ix]
            c, line = slot[:1], slot[1:]
            need(c in (b" ", b"-", b"+") and line.endswith(b"\n"), "unexpected patch record")
            if c != b"+":
                need(pos < len(src) and src[pos] == line, "hunk differs from original")
                pos += 1
                a += 1
            if c != b"-":
                result.append(line)
                b += 1
            ix += 1
        need((a, b) == (oldlength, newlength), "hunk lengths differ")
        hunks += 1
    raw = b"".join(result + src[pos:])
    need(hunks == 13 and (oid(raw), *pin(raw)) == NEW, "reconstructed candidate differs")
    return raw


def case_bytes(pack):
    need(pin(pack) == (5848, PACK_SHA), "wrong case pack")
    obj = json.loads(pack)
    need(set(obj) == {"schema", "inputs"} and obj["schema"] == "hex-i32-compiler-fixtures-v1", "bad fixture schema")
    rows = {}
    keys = {f"{who}{n:02}" for who in ("D", "H") for n in range(1, 11)} | {f"N{i:02}" for i in range(1, 19)}
    need(type(obj["inputs"]) is list and len(obj["inputs"]) == 38, "bad fixture count")
    for row in obj["inputs"]:
        need(type(row) is list and len(row) == 4 and all(type(v) is str for v in row), "bad fixture")
        key, label, checksum, body = row
        need(key in keys and key not in rows and re.fullmatch(r"[PN][0-9]{2}_[a-z0-9_]+(?:\.decimal)?\.laju", label), "invalid fixture identity")
        data = body.encode("ascii")
        need(0 < len(data) <= 256 and re.fullmatch(r"[0-9a-f]{64}", checksum) and sha256(data).hexdigest() == checksum, "fixture content differs")
        rows[key] = data
    need(set(rows) == keys and sha256(rows["D01"]).hexdigest() == PLAIN, "bad input set or first control")
    return rows


def trials():
    # Each returned name and mount component is owned by this fixed list.
    groups = {}
    for i in range(1, 11):
        n = "%02d" % i
        for case, worker, key in [("B"+n, "baseline", "D"+n), ("D"+n, "hex", "D"+n), ("H"+n, "hex", "H"+n)]:
            groups[case] = {"role": worker, "key": key, "status": 0, "prior": False}
    for i in range(1, 19):
        n = "%02d" % i
        for letter, prior in [("N", False), ("S", True)]:
            groups[letter+n] = {"role": "hex", "key": "N"+n, "status": 65, "prior": prior}
    groups["X01"] = {"role": "hex", "key": "H01", "status": 73, "prior": True}
    need(len(groups) == 67, "wrong trial census")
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
                    role = next((w for w in ("baseline","hex") if mounts[0][0] == work/("helper75-build-src-"+w)), None)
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


def verify_case(base, proof, custody, qfd, cfd, capture, case_id, case, src, digest, baseline):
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
         and proof.read(rec/"input.laju",256) == src and proof.read(rec/"compiler.rc",8) == ("%d\n"%status).encode()
         and proof.read(rec/"compiler.stdout",32) == proof.read(rec/"compiler.stderr",32) == b"", "bad status, input or streams")
    with custody._entry(qfd, "helper75-out-"+case_id, directory=True) as q, custody._entry(cfd, case_id, directory=True) as c:
        need(sorted(os.listdir(q)) == after and set(os.listdir(c)) == names, "wrong live/captured path set")
        if not after:
            need(all(receipt[k] is None for k in ("before_id","after_id","output_mode","output_sha256")), "unexpected file survived refusal")
            return
        if prior:
            wanted = base.SENTINEL
        elif case["role"] == "baseline":
            # Read as bounded inert bytes; never load, disassemble or execute.
            wanted = proof.read(rec/"output.elf", MAX_OUTPUT)
            need(0 < len(wanted) <= MAX_OUTPUT, "empty/oversized old control")
            if case_id == "B01":
                need(pin(wanted) == EXIT42, "historical exit42 bytes differ")
            baseline[case["key"][1:]] = wanted
        else:
            wanted = baseline[case["key"][1:]]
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
    orig = sealed(repo/OLD_PATH, OLD[1], OLD[1:])
    changed = reconstruct(orig, sealed(repo/PATCH,7328,(7328,PATCH_SHA)))
    sources = case_bytes(sealed(repo/PACK,5848,(5848,PACK_SHA)))
    cs, golden = trials(), {}
    temp = Path(env["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-hex-compile-",dir=temp) as wd:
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
        for role, data in (("baseline",orig),("hex",changed)):
            rel = "upstream/"+role+".laju"
            base.fresh(staged/rel,data,0o444)
            notes[role] = spec(rel,data)
            need(sha256(prior.relay(base,relay,notes[role])).hexdigest()==RELAY[role], "single-source relay differs before build")
        matrix = {"inputs":{}}
        for key, raw in sources.items():
            item = "fixtures/"+key+".laju"
            base.fresh(staged/item,raw,0o444)
            matrix["inputs"][key] = spec(item,raw)
        capture = work/"hex-compile-capture"
        capture.mkdir(mode=0o700)
        view = FrozenView(base)
        with base.quota(work,os.getuid(),os.getgid()) as quota:
            docker = docker_for(base,view,work,quota,cs)
            try:
                images = launcher.setup_compile_only(view,repo,work,quota,docker)
                need(images == docker.images and set(images)=={"build","compiler"}, "not two isolated content-pinned images")
                for role in ("baseline","hex"):
                    workers[role], rec = prior.build_worker(view,staged,work,quota,docker,images["build"],role,notes[role])
                    need(rec["single_pin_translator_sha256"]==RELAY[role] and rec["source_sha256"]==notes[role]["sha256"] and rec["source_bytes"]==notes[role]["bytes"],"incorrect build provenance")
                    if role == "baseline":
                        need((rec["worker_bytes"],rec["worker_sha256"])==BASE_WORKER and (rec["translation_bytes"],rec["translation_sha256"])==BASE_C,"baseline GCC build differs")
                    records[role]=rec
                need(records["hex"]["worker_sha256"]!=records["baseline"]["worker_sha256"],"unchanged worker")
                flags=os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_DIRECTORY
                qfd=os.open(quota,flags)
                try:
                    cfd=os.open(capture,flags)
                    try:
                        for key,case in cs.items():
                            r=case["role"]
                            digest=records[r]["worker_sha256"]
                            prior.compile_case(view,staged,work,quota,docker,images["compiler"],capture,matrix,key,case,workers[r],digest)
                            verify_case(base,proof,custody,qfd,cfd,capture,key,case,sources[case["key"]],digest,golden)
                    finally:
                        os.close(cfd)
                finally:
                    os.close(qfd)
                need(proof.names(capture)==set(cs) and len(golden)==10 and len({golden[i] for i in ("01","05","06")})==3,"incomplete or nondistinct controls")
            finally:
                docker.cleanup()
    base.stage("HEX-I32-COMPILE-ONLY", {"run_id":run,"lab_commit":rev,"parent":PARENT,"worker_source":NEW[2],
               "worker_sha256":records["hex"]["worker_sha256"],"toolchain_content":TOOLROOT,
               "fixture_files":38,"baseline_decimal":10,"candidate_decimal":10,"candidate_hex":10,
               "invalid_new":18,"invalid_existing":18,"valid_existing":1,
               "application_runs":0,"disassembly_runs":0,"exported_files":0})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never log compiler-controlled text/bytes on failure.
        print("HEX-I32 COMPILE-ONLY BLOCKED", flush=True)
        sys.exit(1)
