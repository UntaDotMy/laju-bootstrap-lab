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
BRANCH = "refs/heads/experiment/stage0-peek-forward-product-v1"
PARENT = "f603576db9fe0d7d1dc377485c2c3b873b5738b3"
PARENT_TREE = "5fd51a6b77fa0bd9f4bace6cab8bf615fa86c0c4"
LAUNCH = "ci/owned_mutation_compile.py"
LAUNCH_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
PACK = "upstream/peek-forward-product/cases.json"
WORKFLOW = ".github/workflows/peek-forward-compile.yml"
DRIVER = "ci/peek_forward_compile.py"
CORE = "upstream/peek-forward-product/stage0.laju"
ADD = frozenset((WORKFLOW, DRIVER, PACK, CORE))
PACK_PIN = (54801, "acc5855c04c16b06060d943cf22c3adf0f6afa9b0c5802f99dd1a307920ed0ad",)
# The parent compiler is reconstructed by the exact already-reviewed public
# driver. The candidate is the independently reviewed source, not a new bridge.
PREVIOUS_DRIVER = "ci/owned_borrow_leaf_compile.py"
PREVIOUS_DRIVER_PIN = (22241, "48789c358940cd81883f05f09d956a1595066ec0601669819a02f56e26298adc")
CORES = {
    "baseline": ("8cfb047b7440347d4796f7c70a8777e97cf2c6fe", 65088, "dc8c85c56f7e317b781be295d42ed4d9d3335a588ff1f09fe8a3dd13506f8a12",),
    "forward": ("105f5d95b5542c01a34a566df914cc980a73d157", 65393, "44adcd80cc423ca824cf98f0b3286a0ec936b7d113e639622983007d10f374a2",),
}
RELAY = {"baseline":"ed614065f00eeecea862656a73d65b6073d1d696d8c99de410546f62c6c3fc14","forward":"77ff5faaea748c5a0ec1950b110a36b0e08cc552041224e4ee88fb8067ff9043"}
BASE_WORKER = "d7efcf8bc766a0a5815c88093e47c901a1f3441dd593c9828322a7d798e30a01"
TOOLROOT = "122445325dd703df544b96006da991d2739f2fddeb2802940231bb365503dfb4"
IMAGE_VERSION = "20261129.29.1"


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


POS = ("p-real-peek-42", "p-first-65", "p-second-66", "p-empty-fallback-255", "p-equal-len-13", "p-escaped-newline-10", "p-utf8-second-byte-169", "p-nested-67", "p-alternate-index-65", "p-guard-wins-23", "p-trap-past-end", "p-trap-second-field", "f-real-peek-through-formals-42", "f-direct-66", "f-two-hops-66", "f-same-callee-other-data-122", "f-outer-guard-23", "f-inner-guard-0", "f-trap-inner-past-end", "f-nested-stack-67", "f-empty-inner-0", "f-utf8-tail-169", "f-accepted-64-helpers",)
NEG = ("p-reject-missing-cast", "p-reject-signed-cast", "p-reject-missing-owner", "p-reject-mutable-owner", "p-reject-integer-slice", "p-reject-extra-arg", "p-reject-wrong-order", "p-reject-slice-mut", "p-reject-slice-i32", "p-reject-mutable-formal", "p-reject-same-formal", "p-reject-unknown-record", "p-reject-widen-return", "p-reject-wrong-guard-owner", "p-reject-wrong-length-owner", "p-reject-false-len-field", "p-reject-guard-wide-fallback", "p-reject-index-is-u8", "p-reject-index-negative", "p-reject-guard-not-contiguous", "p-reject-wrong-data-owner", "p-reject-missing-guard", "p-reject-inline-store", "p-reject-invalid-escape", "p-reject-wrong-nominal", "p-reject-mutable-binding", "f-reject-65-helpers", "f-reject-swapped", "f-reject-duplicate-actual", "f-reject-renamed-actual", "f-reject-nonexistent-callee", "f-reject-self-call", "f-reject-future-callee", "f-reject-literal-not-formal", "f-reject-address-of-borrow", "f-reject-extra-argument", "f-reject-discard-second", "f-reject-callee-shadowed-by-record", "f-reject-callee-shadowed-by-slice", "f-reject-non-tail-add", "f-reject-return-ref", "f-reject-unsigned-cast", "f-reject-wrong-nominal-record", "f-reject-scalar-target", "f-reject-record-only-target", "f-reject-no-guard-read", "f-reject-unknown-member-guard", "f-reject-wrong-guard-formal",)
HIST = ("build-value-42", "nested-43", "last-field-42",)
WRITE_OK = ("write-empty", "write-escaped", "write-cap")
WRITE_BAD = ("write-over-cap", "write-malformed")
BASE_REFUSE = ("p-real-peek-42", "f-real-peek-through-formals-42")
CTRL = ("exit42", "scalar-control")
GOLD = {
    "p-real-peek-42": (495, "737b8e3d370d1e8506b36efd599a6c5802ef6d30af58ba129b18750a02b13d97",),
    "p-first-65": (268, "e24873641b55a187f7a1fc8e3837117de655f36de860cb8d4864081b90931ae8",),
    "p-second-66": (268, "c130c4d6d28898b8de77f2c50856a190a376df98bfc16f7520c7441f3c558223",),
    "p-empty-fallback-255": (266, "1f6b8920fbe4683a675fc95f31106d4ce9e1f8a1457d5bbb858ec46d958064ae",),
    "p-equal-len-13": (268, "a5b1cc1ebc1748153ecd696a4932c3f7d328a6c9f949309260db506ecece6571",),
    "p-escaped-newline-10": (269, "239ff547dcecf870e81b6eec1e6a1a4e0322c55b6bf03313f703b8e782660e57",),
    "p-utf8-second-byte-169": (268, "be3a12f49cfb93e01d3cfd9669f6bf803065021ae24929caebf53b43c76cb9f8",),
    "p-nested-67": (299, "b1ce2eb310d9fd6c0cf85a33d301584ab25c4186b3d84334ac2331ce9774f43c",),
    "p-alternate-index-65": (275, "8841058bdbf6047a3c692ecd12066fac51bb64d698d1ac450bce6033a8c53809",),
    "p-guard-wins-23": (275, "b780ce6ee56550f17c3d9d96b8fbd918fa6f665b26001fbcaa54dd646d7f1780",),
    "p-trap-past-end": (268, "dbca8cb446418afc8be1e0bc1d3ee3e66aaca36d1d6e8cbf01789ed731039796",),
    "p-trap-second-field": (275, "ad57c27c5bf67e8803e2f65c4f42fcbd88deabdd20ff881cb2f8ac4f655cb4d7",),
    "f-real-peek-through-formals-42": (500, "3a190511eb0d37da277de05d48fe44951ea3fa4ce7c3a6ef31834c82a30149c4",),
    "f-direct-66": (296, "1345b5fb82d124775d21d225a422f2179f3013b45554497e70ad1464c34ea9e9",),
    "f-two-hops-66": (296, "69faadf65af74d17e536e6b1a35c776dbffcc8525b131c67612e64dd4e121732",),
    "f-same-callee-other-data-122": (296, "df242bdf3a0964e178cdba7cf5ba571cda5b9c5ce2a46918bfbd43032edd58eb",),
    "f-outer-guard-23": (296, "a4bfde179ee7cb6c7bf00fe1ae017705c36d07370dc04a7d8649a32d7a0a9e15",),
    "f-inner-guard-0": (296, "b9c9b9649325997e266399accd8224243b1895c4903387698ead611891648eee",),
    "f-trap-inner-past-end": (296, "d4a22447ad9eeb2bbc24a3a9d8a3c85986d4480dc73bace6c867aa9d6e950a35",),
    "f-nested-stack-67": (327, "6a8d9f16f1d3ad1d5354c4024bb013e077170066f0854396bb3c986857e848c6",),
    "f-empty-inner-0": (294, "32e2833314edca5aa144fa1a56c16cc35db5dbdaaebffe35425bbff18e7e6e16",),
    "f-utf8-tail-169": (296, "466c336c07f358cc432a27814e7a569108a505c1c87181ce2a0a8623eb88c6bb",),
    "f-accepted-64-helpers": (583, "428025c67a8148de47a7390d10aa53026f85993d78fb92db332e91e316343fe9",),
    "build-value-42": (430, "bf62fd2901d54d95c9bba7ce641110b70f8ab0c3d6f1218c24781080f4a9a65a",),
    "nested-43": (319, "47e2e80999a3883c45be674d56b61db74144d38b4a9a80001e27c684c2e182f7",),
    "last-field-42": (564, "b6735c62b680b9418e130fa8dcefd3731ec14259793381b709992324985467e5",),
    "scalar-control": (461, "044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844",),
    "exit42": (132, "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179",),
    "write-empty": (155, "95f526a1cfcdc0daa9b436ffc5dc987a1a698e249b06d431d66ca13040774102",),
    "write-escaped": (236, "1c93d1efa56c96db91fb5fa90c4ca0dcb18382ec2fe76ed240bd0a1ba4b34905",),
    "write-cap": (8421, "950e2a8338116e76bb5cbb901358196448587a5bfc37e210265ba01dd1de4e6a",),
}


def inputs(repo):
    previous = types.ModuleType("frozen_borrow_product")
    previous.__file__ = str(repo/PREVIOUS_DRIVER)
    old = sealed(repo/PREVIOUS_DRIVER, PREVIOUS_DRIVER_PIN[0], PREVIOUS_DRIVER_PIN)
    exec(compile(old, previous.__file__, "exec"), previous.__dict__)
    former, controls = previous.inputs(repo)
    cores = {"baseline": former["borrow"], "forward": sealed(repo/CORE, 65536, CORES["forward"][1:])}
    for role, data in cores.items():
        need((oid(data), *pin(data)) == CORES[role], "incorrect compiler bytes")
    obj = json.loads(sealed(repo/PACK, PACK_PIN[0], PACK_PIN))
    names = POS + NEG + WRITE_OK + WRITE_BAD
    need(set(obj) == {"format", "inputs"} and obj["format"] == "peek-forward-product-v1"
         and len(set(names)) == 76 and set(obj["inputs"]) == set(names), "incorrect fixture inventory")
    raw = {k: obj["inputs"][k].encode("utf-8") for k in names}
    for k in HIST + CTRL:
        raw[k] = controls[k]
    need(all(0 < len(data) <= 8241 for data in raw.values()) and len(raw) == len(set(raw.values())) == 81,
         "bad fixed inputs")
    return cores, raw


def trials():
    groups = {}
    def add(label, role, key, status, prior=False):
        need(label not in groups, "duplicate case")
        groups[label] = {"role":role, "key":key, "status":status, "prior":prior}
    for i, key in enumerate(BASE_REFUSE, 1):
        add("B%02d"%i, "baseline", key, 65)
    for i, key in enumerate(POS, 1):
        add("P%02d"%i, "forward", key, 0)
    for i, key in enumerate(NEG + WRITE_BAD, 1):
        add("N%02d"%i, "forward", key, 65)
        add("S%02d"%i, "forward", key, 65, True)
    for i, key in enumerate(HIST, 1):
        add("H%02d"%i, "forward", key, 0)
    for i, role in enumerate(("baseline", "forward"), 1):
        for j, key in enumerate(CTRL + WRITE_OK, 1):
            add("C%d%02d"%(i,j), role, key, 0)
    add("X01", "forward", POS[0], 73, True)
    need(len(groups) == 139 and len({(x["role"],x["key"],x["prior"]) for x in groups.values()}) == 139,
         "out-of-scope case census")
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
                    role = next((w for w in ("baseline","forward") if mounts[0][0] == work/("helper75-build-src-"+w)), None)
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
         and proof.read(rec/"input.laju",len(src)) == src and proof.read(rec/"compiler.rc",8) == ("%d\n"%status).encode()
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
            need(status == 0 and key in GOLD and (case["role"]=="forward" or key in CTRL + WRITE_OK), "unexpected successful compiler result")
            wanted = proof.read(rec/"output.elf", GOLD[key][0])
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
    with tempfile.TemporaryDirectory(prefix="laju-peek-forward-product-compile-",dir=temp) as wd:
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
        capture = work/"peek-forward-product-compile-capture"
        capture.mkdir(mode=0o700)
        view = FrozenView(base)
        with base.quota(work,os.getuid(),os.getgid()) as quota:
            docker = docker_for(base,view,work,quota,cs)
            try:
                images = launcher.setup_compile_only(view,repo,work,quota,docker)
                need(images == docker.images and set(images)=={"build","compiler"}, "not two isolated content-pinned images")
                for role in ("baseline","forward"):
                    workers[role], rec = prior.build_worker(view,staged,work,quota,docker,images["build"],role,notes[role])
                    need(rec["single_pin_translator_sha256"]==RELAY[role] and rec["source_sha256"]==notes[role]["sha256"] and rec["source_bytes"]==notes[role]["bytes"],"incorrect build provenance")
                    records[role]=rec
                need(records["forward"]["worker_sha256"]!=records["baseline"]["worker_sha256"]==BASE_WORKER,"unchanged worker")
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
                need(proof.names(capture)==set(cs) and set(observed)=={k for k,v in cs.items() if v["status"]==0} and len(observed)==36,"incomplete positive or control evidence")
            finally:
                docker.cleanup()
    base.stage("PEEK-FORWARD-COMPILE-ONLY", {"run_id":run,"lab_commit":rev,"parent":PARENT,
               "baseline_source":CORES["baseline"][2],"candidate_source":CORES["forward"][2],
               "baseline_worker_sha256":records["baseline"]["worker_sha256"],"candidate_worker_sha256":records["forward"]["worker_sha256"],
               "toolchain_content":TOOLROOT,"fixture_files":81,"compile_calls":139,"baseline_feature_refusals":2,
               "peek_elf_matches":12,"forward_elf_matches":11,"invalid_new":50,"invalid_existing":50,"valid_existing":1,
               "historical_record_and_borrow_controls":3,"exit42_controls":2,"scalar_controls":2,"literal_write_controls":6,
               "workspace_bytes":65536,"application_runs":0,"disassembly_runs":0,"exported_files":0})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("PEEK-FORWARD COMPILE-ONLY BLOCKED", flush=True)
        sys.exit(1)
