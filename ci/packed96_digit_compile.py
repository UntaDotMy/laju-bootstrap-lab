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
BRANCH = "refs/heads/experiment/stage0-packed96-digit-product-v1"
PARENT = "615fdc923e0e2c4f6f1dd34deeb662a714607367"
PARENT_TREE = "7bed7c8db543e0932f3db98d991f8698a3ff0fa8"
LAUNCH = "ci/owned_mutation_compile.py"
LAUNCH_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
PACK = "upstream/packed96-digit-product/cases.json"
WORKFLOW = ".github/workflows/packed96-digit-compile.yml"
DRIVER = "ci/packed96_digit_compile.py"
CORE = "upstream/packed96-digit-product/stage0.laju"
ADD = frozenset((WORKFLOW, DRIVER, PACK, CORE))
PACK_PIN = (50759, "bae34960105d01814f6cdd8047f8aa5cfe6438b61ca92b4fd98101115989cc90",)
PREVIOUS_DRIVER = "ci/peek_forward_compile.py"
PREVIOUS_DRIVER_PIN = (25817, "12a7dbc23e9148114e6bb50bd261c4be88ab4c08695a9835f34d56df30b07fed")
CORES = {
    "baseline": ("105f5d95b5542c01a34a566df914cc980a73d157", 65393, "44adcd80cc423ca824cf98f0b3286a0ec936b7d113e639622983007d10f374a2"),
    "candidate": ("af701466e80a8cd9987d28aa47cdadcea4af1005", 65302, "0f4b2573f27dd080ae6458b7a959b2c904ca7553f52153e42588a4e3bb62fd24"),
}
RELAY = {"baseline":"77ff5faaea748c5a0ec1950b110a36b0e08cc552041224e4ee88fb8067ff9043","candidate":"5896ab1a4d29a6eb8979c064f2c45739253a21572d5c438616daca651d2d44d9"}
BASE_WORKER = "4f254527c93673d3b00f91c98b3dc8870913c6c7ebef7fb0c6b7020fe721b692"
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


PACK_OK = ("literal42", "one-helper", "adjacent-names", "long-span-unreferenced", "name-near-ceiling", "code-offset-high", "nominal-slot-96", "mixed-chain-64", "mixed-chain-65", "mixed-chain-90", "mixed-chain-96",)
DIGIT_OK = ("below-47", "lower-48", "upper-57", "above-58", "eof-0", "guard-byte-255", "unsigned-tail-169", "empty-range", "single-value", "odd-stack", "inner-bounds-trap", "forwarded", "renamed-checked", "canonical-peek-digit", "integer-shadow", "depth-boundary", "std-namespace", "std-namespace-trivia", "renamed-namespace-control", "std-predicate", "std-predicate-trivia", "std-predicate-while",)
PACK_BAD = ("mixed-chain-97", "wrong-nominal-slot-96", "duplicate-slot-96", "nonexistent-after-96", "borrowed-edge-flag",)
DIGIT_BAD = ("reject-wrong-param", "reject-wrong-result", "reject-missing-result", "reject-second-param", "reject-first-formal", "reject-second-formal", "reject-lower-overflow", "reject-upper-overflow", "reject-negative-bound", "reject-dynamic-bound", "reject-not-ge", "reject-split-ge", "reject-split-and", "reject-split-le", "reject-or", "reject-arithmetic-bound", "reject-scalar-literal", "reject-wrong-widen", "reject-raw-bool", "reject-cast-bool", "reject-compare-bool-as-int", "reject-predicate-as-arg", "reject-arg-shape", "reject-extra-arg", "reject-unknown-target", "reject-unknown-byte", "reject-int-producer", "reject-record-producer", "reject-shadow-pred", "reject-shadow-byte", "reject-wrong-nominal", "reject-beyond-depth", "reject-shadow-param", "reject-unchecked-range-return", "reject-extra-statement", "reject-split-namespace", "reject-bare-helper", "reject-unknown-namespace", "reject-int-namespace-condition", "reject-empty-predicate", "reject-bad-predicate-arg", "reject-std-while-integer",)
HIST = ("scalar-control", "write-escaped", "build-value-42", "p-real-peek-42", "f-real-peek-through-formals-42",)
HIST_BAD = ("write-malformed", "p-reject-missing-guard", "f-reject-swapped",)
BASE_REFUSE = ("mixed-chain-65", "below-47")
GOLD = {
    "literal42": (132, "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179",),
    "one-helper": (164, "3760a22c9126fc14671a31c0127293af3b106ef99b82b4d764f72782c2dac01c",),
    "adjacent-names": (175, "51c6b8174ff6682ac410be5f79fd85ce4bfa6f336c2a1ad6d4e2861e4c9bc873",),
    "long-span-unreferenced": (175, "839fda54a9bcd20b7a20240f9df53ca67cd4116d519f75e34d407c9421bcd9f0",),
    "name-near-ceiling": (164, "3760a22c9126fc14671a31c0127293af3b106ef99b82b4d764f72782c2dac01c",),
    "code-offset-high": (36975, "f48ca23a6da866ceae76e9251c2e1e1c7630f87d57962d18a5a545e996bb9946",),
    "nominal-slot-96": (1237, "2fb95e4b591a71e7fda4c3bd37f2bfb97a50d983fd67eb720c35d0a2c2ac557d",),
    "mixed-chain-64": (583, "428025c67a8148de47a7390d10aa53026f85993d78fb92db332e91e316343fe9",),
    "mixed-chain-65": (588, "c8ae6336e7f5b7136f5b84f56d53a109774a2f50f2f9d2e1d9272e2498878532",),
    "mixed-chain-90": (713, "92649a4ab82baba9ad7b66c2b21ff0f993d5c1f1a04a79e190491843e4ac80f7",),
    "mixed-chain-96": (743, "77e6619efc3d1b2bc904a6215900e2cbaeac49cc6b841ea90e77646b158b4394",),
    "below-47": (291, "e86eea679095022d689a0fe29a846cf3866a91796ae707fc421f6a852307da76",),
    "lower-48": (291, "849e8e1b26b714c63c14e0fc5945d5b152722ebd3ab1971213298fb7172a9dbd",),
    "upper-57": (291, "83505462c817a05ef9952750ec33318907ba4f9aacc8a33dc22c26511406ff0a",),
    "above-58": (291, "60894338ca9583bb9971c7919b6ac16e5b12c139fbbcd67b9c155abc09d23eed",),
    "eof-0": (290, "1ada6bb70fcfb99b0d1ecc2a8d2360348354e702524864c4da0cca98d143a631",),
    "guard-byte-255": (290, "f956a2c40c9d543a63d32082f3043af22c7ec3dbb07392f8f5c20140e39dede9",),
    "unsigned-tail-169": (292, "c0d28b8295ef39b8338eb5142651564db603a1f4f75c250f5326e1b17ff326fc",),
    "empty-range": (291, "7924b758b2ac44c5d97a73d39cff92c799ea3bf6c8cc1de465b4002491f4e716",),
    "single-value": (291, "437534fd7b169662bf044e7d79b42848078c9f183f349cd83c160657e66a6474",),
    "odd-stack": (330, "b326b374609144fdb0390474ab261843b3e00429d8409b2ea2cc44ec8b96c943",),
    "inner-bounds-trap": (291, "701beb2119a2a3e55b8dc7affd345abbf2ab3543f9f68f7c95704333f7cfc55a",),
    "forwarded": (297, "7bd59888e623862db9406290bcd355ba438baa6f1a405fbf535b3168a2599405",),
    "renamed-checked": (291, "c9281c18372efc3752fcc75ccb608da2c19687d46ff500dd88e61b2d84d265e5",),
    "canonical-peek-digit": (547, "e3542216145d704285de1474906ac40acf10658182ef6d92882489a6c509e51a",),
    "integer-shadow": (265, "dc73fc155535276395ecdf01550820231240a4580a27dcf179ed9090f77d0b1c",),
    "depth-boundary": (291, "849e8e1b26b714c63c14e0fc5945d5b152722ebd3ab1971213298fb7172a9dbd",),
    "std-namespace": (264, "c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079",),
    "std-namespace-trivia": (264, "c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079",),
    "renamed-namespace-control": (264, "c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079",),
    "std-predicate": (291, "849e8e1b26b714c63c14e0fc5945d5b152722ebd3ab1971213298fb7172a9dbd",),
    "std-predicate-trivia": (291, "849e8e1b26b714c63c14e0fc5945d5b152722ebd3ab1971213298fb7172a9dbd",),
    "std-predicate-while": (300, "9c68e7ed4bfe97720b6f1d48642cbbedd637f702c061f1b4cd8c4b7fb3a5c264",),
    "scalar-control": (461, "044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844",),
    "write-escaped": (236, "1c93d1efa56c96db91fb5fa90c4ca0dcb18382ec2fe76ed240bd0a1ba4b34905",),
    "build-value-42": (430, "bf62fd2901d54d95c9bba7ce641110b70f8ab0c3d6f1218c24781080f4a9a65a",),
    "p-real-peek-42": (495, "737b8e3d370d1e8506b36efd599a6c5802ef6d30af58ba129b18750a02b13d97",),
    "f-real-peek-through-formals-42": (500, "3a190511eb0d37da277de05d48fe44951ea3fa4ce7c3a6ef31834c82a30149c4",),
}
# Input pins for sources not already held as exact literals in this pack.
DERIVED = {
    "mixed-chain-64": (3535, "12425b671ffd84318105cffadb8872a39315142716a158c21a6e0e592f5b193d",),
    "mixed-chain-65": (3587, "8f2c630ce4e015fc0f589141ec788130b58217e916e3d8eb7d1243aa3bb2151e",),
    "literal42": (29, "dd612901516df506bc5cbac4e011a607c29cde7585e629ce4f7cbf522f3b8f17",),
    "name-near-ceiling": (65536, "63b4fc1f4e7b8ebb9805b243a03e1a813805b548fe5fe11e503a97fdea646ee4",),
    "source-over-ceiling": (65537, "40d6c2d60577ce8cf035bde33a013caed5b43944f445509d42d1aa3a1a10ce48",),
    "long-span-unreferenced": (32849, "0ca713cbbb1690748291bfd15f73daf8d412d923efd402bd92a454cfc06f3a21",),
    "nonexistent-after-96": (5199, "0b94e9ad0a844443c05d4945e2545d66326dd551d60b65dc1527bd1d6ad45acb",),
    "borrowed-edge-flag": (2766, "4e3692e2f04a5d4cd0cd6a25afe6ec944b09a5dcae8a2758e501e1e6e20028fd",),
}


def inputs(repo):
    prev = types.ModuleType("pinned_peek_forward")
    prev.__file__ = str(repo/PREVIOUS_DRIVER)
    data = sealed(repo/PREVIOUS_DRIVER, PREVIOUS_DRIVER_PIN[0], PREVIOUS_DRIVER_PIN)
    exec(compile(data, prev.__file__, "exec"), prev.__dict__)
    former, controls = prev.inputs(repo)
    cores = {"baseline": former["forward"], "candidate": sealed(repo/CORE, 65536, CORES["candidate"][1:])}
    for role, data in cores.items():
        need((oid(data), *pin(data)) == CORES[role], "incorrect compiler bytes")
    obj = json.loads(sealed(repo/PACK, PACK_PIN[0], PACK_PIN))
    names = PACK_OK + DIGIT_OK + PACK_BAD + DIGIT_BAD
    need(len(names) == len(set(names)) == 80 and set(obj) == {"format","literals"} and obj["format"] == "packed-digit-v1"
         and set(obj["literals"]) == set(names) - set(DERIVED), "incorrect literal inventory")
    raw = {k:v.encode("utf-8") for k,v in obj["literals"].items()}
    raw["mixed-chain-64"] = controls["f-accepted-64-helpers"]
    raw["mixed-chain-65"] = controls["f-reject-65-helpers"]
    raw["literal42"] = b"fn main() i32 { return 42; }\n"
    raw["long-span-unreferenced"] = b"fn " + b"X"*32769 + b"() i32 { return 5; }\nfn X() i32 { return 42; }\nfn main() i32 { return X(); }\n"
    raw["name-near-ceiling"] = b" "*65481 + raw["one-helper"]
    raw["nonexistent-after-96"] = raw["mixed-chain-96"].replace(b'return f95("AB", &rec)', b'return f96("AB", &rec)')
    raw["borrowed-edge-flag"] = raw["nominal-slot-96"].replace(b"return value(&a)",b"return value()")
    # Host-only boundary control; never stage, mount or call the compiler with it.
    excess = b" " + raw["name-near-ceiling"]
    need(len(excess) == 65537 and pin(excess) == DERIVED["source-over-ceiling"], "oversize recipe drift")
    for k in set(DERIVED) - {"source-over-ceiling"}:
        need(pin(raw[k]) == DERIVED[k], "derived input mismatch")
    for k in HIST + HIST_BAD:
        raw[k] = controls[k]
    need(set(raw) == set(names + HIST + HIST_BAD) and len(raw) == len(set(raw.values())) == 88
         and all(0 < len(data) <= 65536 for data in raw.values()) and set(GOLD)==set(PACK_OK+DIGIT_OK+HIST), "bad inputs or oracle set")
    return cores, raw


def trials():
    groups = {}
    def add(label, role, key, status, prior=False):
        need(label not in groups, "duplicate case")
        groups[label] = {"role":role, "key":key, "status":status, "prior":prior}
    for i, key in enumerate(BASE_REFUSE,1):
        add("B%02d"%i, "baseline", key, 65)
        add("T%02d"%i, "baseline", key, 65, True)
    for i, key in enumerate(PACK_OK + DIGIT_OK,1):
        add("P%02d"%i, "candidate", key, 0)
    for i, key in enumerate(PACK_BAD + DIGIT_BAD + HIST_BAD, 1):
        add("N%02d"%i, "candidate", key, 65)
        add("S%02d"%i, "candidate", key, 65, True)
    for i, role in enumerate(("baseline","candidate"),1):
        for j, key in enumerate(HIST,1):
            add("C%d%02d"%(i,j), role, key, 0)
    add("H01", "baseline", "mixed-chain-64", 0)
    add("X01", "candidate", "lower-48", 73, True)
    need(len(groups) == len({(x["role"],x["key"],x["prior"]) for x in groups.values()}) == 149, "out-of-scope case census")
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
                    role = next((w for w in ("baseline","candidate") if mounts[0][0] == work/("helper75-build-src-"+w)), None)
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
            need(status == 0 and key in GOLD and (case["role"]=="candidate" or key in HIST + ("mixed-chain-64",)), "unexpected successful compiler result")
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
    with tempfile.TemporaryDirectory(prefix="laju-packed96-digit-product-compile-",dir=temp) as wd:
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
        capture = work/"packed96-digit-product-compile-capture"
        capture.mkdir(mode=0o700)
        view = FrozenView(base)
        with base.quota(work,os.getuid(),os.getgid()) as quota:
            docker = docker_for(base,view,work,quota,cs)
            try:
                images = launcher.setup_compile_only(view,repo,work,quota,docker)
                need(images == docker.images and set(images)=={"build","compiler"}, "not two isolated content-pinned images")
                for role in ("baseline","candidate"):
                    workers[role], rec = prior.build_worker(view,staged,work,quota,docker,images["build"],role,notes[role])
                    need(rec["single_pin_translator_sha256"]==RELAY[role] and rec["source_sha256"]==notes[role]["sha256"] and rec["source_bytes"]==notes[role]["bytes"],"incorrect build provenance")
                    records[role]=rec
                need(records["candidate"]["worker_sha256"]!=records["baseline"]["worker_sha256"]==BASE_WORKER,"unchanged worker")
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
                need(proof.names(capture)==set(cs) and set(observed)=={k for k,v in cs.items() if v["status"]==0} and len(observed)==44,"incomplete positive or control evidence")
            finally:
                docker.cleanup()
    base.stage("PACKED96-DIGIT-COMPILE-ONLY", {"run_id":run,"lab_commit":rev,"parent":PARENT,
               "baseline_source":CORES["baseline"][2],"candidate_source":CORES["candidate"][2],
               "baseline_worker_sha256":records["baseline"]["worker_sha256"],"candidate_worker_sha256":records["candidate"]["worker_sha256"],
               "toolchain_content":TOOLROOT,"fixture_files":88,"compile_calls":149,"successful_fresh":44,
               "packed_elf_references":11,"predicate_elf_references":22,"refused_fresh":52,"refused_existing":52,
               "valid_existing":1,"oversize_host_only":1,"oversize_compiler_calls":0,"workspace_bytes":65536,
               "application_runs":0,"disassembly_runs":0,"exported_files":0})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("PACKED96 DIGIT COMPILE-ONLY BLOCKED", flush=True)
        sys.exit(1)
