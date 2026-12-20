"""Compile-only owned-record mutation experiment. No produced app is runnable here."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types

REPO_NAME = "UntaDotMy/laju-bootstrap-lab"
BRANCH = "refs/heads/experiment/stage0-owned-mutation-compile-v1"
PARENT = "16d80f895630fc56edd72b6424998f15cc8dbef0"
PARENT_TREE = "2077adcd3bb7be02472c04b516b63935185cd6e3"
PRIOR_VERIFY = "7592fa367a3fc3426b776bed8b645d28ce5a5a211d20390d8d873d86bb4b1fca"
CAPTURE_VERIFIER = "ci/verify_owned_mutation_compile.py"
CAPTURE_SHA = "4661c2dd2df28b726b1e1d3b11a5db7f73c7d2a1853ee257e2d7f0aefd66928c"
MATRIX_PATH = "upstream/owned-mutation/compile-cases.json"
MATRIX_SHA = "61a3f8ac0f6e8dfdaedea085d259c8b9e1928cc2e28eda5ac65b4eaa9810de89"
SCOPE = "One Linux hosted worker. Candidate compiler compilation/status/parity only; zero generated application runs."
OLD = {"path": "upstream/stage0-owned-records.laju", "bytes": 64149,
       "sha256": "2872face2b9ca5694304418f5bc99675bb9d97b7d2694988d749c283ca664d62"}
NEW = {"path": "upstream/stage0-owned-i32-mutation.laju", "bytes": 65519,
       "sha256": "b83b850b67fc5a2fc8ce7b93660d148c588a1efa58b531489c01784e6e44e151"}


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def prior_proof(repo):
    path = repo / "ci/verify_literal_leaf75_lab.py"
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK), "rb") as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size < 65536, "not the prior fixed verifier")
        text = f.read(65536)
        after = os.fstat(f.fileno())
    fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
    need(len(text) == before.st_size and all(getattr(before, k) == getattr(after, k) for k in fields)
         and hashlib.sha256(text).hexdigest() == PRIOR_VERIFY, "prior verifier changed")
    mod = types.ModuleType("owned_mutation_compile_prior")
    mod.__file__ = str(path)
    exec(compile(text, str(path), "exec"), mod.__dict__)
    return mod


def matrix(repo, proof):
    table = json.loads(proof.sealed(repo / MATRIX_PATH, MATRIX_SHA))
    need(set(table) == {"workers", "inputs", "cases", "historical_parity"} and
         table["workers"] == {"old": OLD, "candidate": NEW}, "changed fixed matrix roles")
    need(len(table["inputs"]) == 11 and len(table["historical_parity"]) == 3 and
         set(table["cases"]) == {f"C{i:02d}" for i in range(1, 20)}, "wrong matrix census")
    for item in [*table["workers"].values(), *table["inputs"].values()]:
        need(set(item) == {"path", "sha256", "bytes"} and
             re.fullmatch(r"upstream/(?:[a-z][a-z0-9-]+/)?[a-z][a-z0-9-]+\.laju", item["path"]) and
             re.fullmatch(r"[a-f0-9]{64}", item["sha256"]) and type(item["bytes"]) is int and 0 < item["bytes"] <= 65536,
             "wrong exact source spec")
        proof.exact_source(repo, item)
    for row in table["cases"].values():
        need(set(row) == {"key", "role", "prior", "status"} and row["key"] in table["inputs"] and
             row["role"] in table["workers"] and type(row["prior"]) is bool and
             type(row["status"]) is int and row["status"] in (0, 65, 73), "bad exact case")
    need(Counter(r["status"] for r in table["cases"].values()) == {0: 9, 65: 9, 73: 1}
         and sum(r["prior"] for r in table["cases"].values()) == 2, "wrong acceptance census")
    return table




TOOLROOT_SHA = "d636596e5c30305251a050d006f98872a43d36a1e2de9b2b8a006357c21c6050"
PROBE_SHA = "75f596330e9b354aa21994f3c847c67877974e760b472c0482d01844c4104bdb"

def setup_compile_only(base, repo, d, quota, docker):
    required_root = repo / "ci/toolroot.py"
    base.known(required_root, TOOLROOT_SHA)
    prime = d / "helper75-trusted-preflight"
    prime.mkdir(mode=0o700)
    base.fresh(prime / "probe.c", base.known(repo / "ci/probe.c", PROBE_SHA), 0o444)
    base.fresh(prime / "preflight.sh", base.shell_preflight(), 0o444)
    host_only = d / "helper75-synthetic-outer-marker"
    base.fresh(host_only, b"synthetic-only")
    root = d / "helper75-installed-toolroot"
    root.mkdir(mode=0o700)
    info = base.installed_toolroot()(root).content("gcc")
    for n in ("hosts", "hostname", "resolv.conf"):
        base.fresh(root / "etc" / n, b"")
    images = {
        "build": docker.image(root, "build"),
        "compiler": docker.image(base.min_image(d, "compiler"), "compiler"),
    }
    bo = quota / "helper75-probe-build"
    bo.mkdir(mode=0o700)
    r = docker.run(images["build"], "/bin/sh", [(prime, "/src", True), (bo, "/out", False)],
                   ("/src/preflight.sh", "gcc", str(host_only)), build=True)
    base.allow_status(r, 0, "helper75/isolation-build", quiet=True)
    require({x.name for x in bo.iterdir()} == {"probe.elf"}, "probe output scope changed")
    data, _ = base.small_read(bo / "probe.elf", base.MAX_COMPILER)
    base.check_static_x64(data, base.MAX_COMPILER)
    probe = d / "helper75-probe"
    base.fresh(probe, data, 0o500)
    ex = d / "helper75-probe-in"
    base.fresh(ex, b"sandbox probe\n", 0o444)
    p = quota / "helper75-probe-compile"
    p.mkdir(mode=0o700)
    r = docker.run(images["compiler"], "/bin/worker",
                   [(probe, "/bin/worker", True), (ex, "/in/input.laju", True), (p, "/out", False)],
                   ("case", str(host_only)))
    base.allow_status(r, 0, "helper75/isolation-compile", quiet=True)
    require({x.name for x in p.iterdir()} == {"probe-ok"}
            and base.small_read(p / "probe-ok", 64)[0] == b"sandbox probe\n", "unexpected compile preflight writes")
    base.stage("helper75/toolroot", {"images": images, "manifest_sha256": base.hash256(base.canonical(info).encode("ascii")),
                                       "versions": info["versions"], "network": "none"})
    return images


def require(ok, why):
    need(ok, why)

def checked_base_tree(repo, rev, base, m):
    commit = base.demand(["/usr/bin/git", "-C", str(repo), "cat-file", "commit", rev], repo)
    lines = commit.split(b"\n\n", 1)[0].splitlines()
    need([x for x in lines if x.startswith(b"parent ")] == [("parent " + PARENT).encode("ascii")],
         "experiment event is not one additive child of the verified baseline")
    data = base.demand(["/usr/bin/git", "-C", str(repo), "ls-tree", "-rz", "--full-tree", rev], repo,
                       caps=131072, seconds=15)
    fixed = {'.github/workflows/owned-mutation-compile.yml', 'ci/owned_mutation_compile.py', CAPTURE_VERIFIER, MATRIX_PATH, NEW['path']}
    fixed.update(i['path'] for i in m['inputs'].values() if i['path'].startswith('upstream/owned-mutation/'))
    need(len(fixed) == 13, 'wrong additive path count')
    dropped = set()
    inherited_paths = {}
    for row in data.rstrip(b"\0").split(b"\0"):
        left, name = row.decode("ascii").split("\t")
        mode, typ, object_id = left.split()
        need(mode in ("100644", "100755") and typ == "blob" and re.fullmatch("[a-f0-9]{40}", object_id)
             and re.fullmatch(r"[A-Za-z0-9_./-]+", name)
             and not any(part in ("", ".", "..") for part in name.split("/")), "unexpected tracked path")
        if name in fixed:
            need(mode == "100644", "unexpected mode for additive file")
            dropped.add(name)
        else:
            inherited_paths[name] = (mode, object_id)
    need(dropped == fixed, "unreviewed additive path set")
    node = {}
    for path, record in inherited_paths.items():
        parts = path.split("/")
        here = node
        for piece in parts[:-1]:
            here = here.setdefault(piece, {})
            need(isinstance(here, dict), "inherited paths overlap")
        need(parts[-1] not in here, "inherited file and tree overlap")
        here[parts[-1]] = record
    def subtree(mapping):
        flat = []
        for name, child in mapping.items():
            if isinstance(child, dict):
                flat.append((name.encode() + b"/", "40000", name, subtree(child)))
            else:
                flat.append((name.encode(), child[0], name, child[1]))
        binary = b"".join((mode + " " + key).encode("ascii") + b"\0" + bytes.fromhex(id_)
                          for _, mode, key, id_ in sorted(flat))
        return hashlib.sha1(b"tree " + str(len(binary)).encode() + b"\0" + binary).hexdigest()
    need(subtree(node) == PARENT_TREE, "some inherited Git path, mode or bytes changed")


def main():
    need(len(sys.argv) == 1 and os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == REPO_NAME
         and os.environ.get("GITHUB_REF") == BRANCH and os.environ.get("GITHUB_EVENT_NAME") == "push",
         "runner restricted to exact GitHub-hosted branch pushes")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    release = Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in release and 'VERSION_ID="24.04"' in release, "Ubuntu 24.04 required")
    rev, run = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    need(re.fullmatch(r"[a-f0-9]{40}", rev) and re.fullmatch(r"[0-9]+", run), "wrong event identity")
    repo = Path(__file__).resolve().parents[1]
    need(repo == Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True), "wrong exact checkout")
    proof = prior_proof(repo)
    _old_review, base = proof.inherited(repo)
    prior = proof.launcher(repo)
    current = base.demand(["/usr/bin/git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"], repo)
    need(current.decode("ascii").strip() == rev, "event and checkout differ")
    checker = proof.load(repo / CAPTURE_VERIFIER, CAPTURE_SHA, "owned_mutation_compile_capture")
    table = matrix(repo, proof)
    checked_base_tree(repo, rev, base, table)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-owned-mutation-compile-", dir=temp) as path:
        work = Path(path)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
             and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid owned workspace")
        docker = base.Docker(work)
        base.stage("owned-mutation-compile/runner", {"run_id": run, "event_commit": rev,
                   "parent": PARENT, "parent_tree": PARENT_TREE, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                images = setup_compile_only(base, repo, work, quota, docker)
                need(set(images) == {"build", "compiler"}, "unexpected image scope")
                workers, records = {}, {}
                for role, note in table["workers"].items():
                    workers[role], records[role] = prior.build_worker(
                        base, repo, work, quota, docker, images["build"], role, note)
                need(len({r["worker_sha256"] for r in records.values()}) == 2, "workers must be distinct")
                capture = work / "owned-mutation-compile-capture"
                capture.mkdir(mode=0o700)
                for key, case in sorted(table["cases"].items()):
                    role = case["role"]
                    prior.compile_case(base, repo, work, quota, docker, images["compiler"],
                                       capture, table, key, case, workers[role], records[role]["worker_sha256"])
                result = checker.verify_capture(repo, work, quota, table, records, proof, base)
            finally:
                docker.cleanup()
    result.update(phase="compile-only", run_id=run, lab_commit=rev, workers=records, scope=SCOPE)
    base.stage("OWNED-MUTATION-COMPILE-EVIDENCE", result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError) as problem:
        print("OWNED MUTATION COMPILE LAB BLOCKED " + json.dumps({"why": str(problem)[:1400]}), flush=True)
        sys.exit(1)

