"""Trusted outer launcher for the isolated, 65th completed application helper experiment."""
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
BRANCH = "refs/heads/experiment/stage0-helper65-v1"
PARENT = "5de0e5d16ba6a4b4f67a62d6e4d15fe493c3d38d"
PARENT_TREE = "6dcb36c6a52028b62650bc50ad8550ba1b932fea"
SCOPE = "one Linux GitHub-hosted sandbox worker; 65th completed application helper only; no compiler self-build, Stage 1, Seed A, release or benchmark"
VERIFY_PATH = "ci/verify_helper65_lab.py"
VERIFY_SHA = "d1564c424163392be20cd7cf4e4993de61588f6253e2cc1a008cf2a8a0a83dde"
TOOLROOT_SHA = "d636596e5c30305251a050d006f98872a43d36a1e2de9b2b8a006357c21c6050"
PROBE_SHA = "75f596330e9b354aa21994f3c847c67877974e760b472c0482d01844c4104bdb"
PY = "/usr/bin/python3"


def require(predicate, message):
    if not predicate:
        raise RuntimeError(message)


def verifier(repo):
    import hashlib
    p = repo / VERIFY_PATH
    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        require(stat.S_ISREG(a.st_mode) and 0 < a.st_size < 65536, "not the fixed verifier")
        source = f.read(65536)
        b = os.fstat(f.fileno())
        require(len(source) == a.st_size and a.st_mtime_ns == b.st_mtime_ns and a.st_ctime_ns == b.st_ctime_ns
                and hashlib.sha256(source).hexdigest() == VERIFY_SHA, "exact verifier source changed")
    mod = types.ModuleType("helper65_fixed_verifier")
    mod.__file__ = str(p)
    exec(compile(source, str(p), "exec"), mod.__dict__)
    return mod


def setup(base, repo, d, quota, docker):
    required_root = repo / "ci/toolroot.py"
    base.known(required_root, TOOLROOT_SHA)
    prime = d / "helper65-trusted-preflight"
    prime.mkdir(mode=0o700)
    base.fresh(prime / "probe.c", base.known(repo / "ci/probe.c", PROBE_SHA), 0o444)
    base.fresh(prime / "preflight.sh", base.shell_preflight(), 0o444)
    host_only = d / "helper65-synthetic-outer-marker"
    base.fresh(host_only, b"synthetic-only")
    root = d / "helper65-installed-toolroot"
    root.mkdir(mode=0o700)
    info = base.installed_toolroot()(root).content("gcc")
    for n in ("hosts", "hostname", "resolv.conf"):
        base.fresh(root / "etc" / n, b"")
    images = {
        "build": docker.image(root, "build"),
        "compiler": docker.image(base.min_image(d, "compiler"), "compiler"),
        "application": docker.image(base.min_image(d, "application"), "application"),
    }
    bo = quota / "helper65-probe-build"
    bo.mkdir(mode=0o700)
    r = docker.run(images["build"], "/bin/sh", [(prime, "/src", True), (bo, "/out", False)],
                   ("/src/preflight.sh", "gcc", str(host_only)), build=True)
    base.allow_status(r, 0, "helper65/isolation-build", quiet=True)
    require({x.name for x in bo.iterdir()} == {"probe.elf"}, "probe output scope changed")
    data, _ = base.small_read(bo / "probe.elf", base.MAX_COMPILER)
    base.check_static_x64(data, base.MAX_COMPILER)
    probe = d / "helper65-probe"
    base.fresh(probe, data, 0o500)
    ex = d / "helper65-probe-in"
    base.fresh(ex, b"sandbox probe\n", 0o444)
    p = quota / "helper65-probe-compile"
    p.mkdir(mode=0o700)
    r = docker.run(images["compiler"], "/bin/worker",
                   [(probe, "/bin/worker", True), (ex, "/in/input.laju", True), (p, "/out", False)],
                   ("case", str(host_only)))
    base.allow_status(r, 0, "helper65/isolation-compile", quiet=True)
    require({x.name for x in p.iterdir()} == {"probe-ok"}
            and base.small_read(p / "probe-ok", 64)[0] == b"sandbox probe\n", "unexpected compile preflight writes")
    r = docker.run(images["application"], "/bin/app", [(probe, "/bin/app", True)], ("app", str(host_only)))
    base.allow_status(r, 0, "helper65/isolation-app", quiet=True)
    base.stage("helper65/toolroot", {"images": images, "manifest_sha256": base.hash256(base.canonical(info).encode("ascii")),
                                       "versions": info["versions"], "network": "none"})
    return images


def source_for(base, repo, note):
    src = base.known(repo / note["path"], note["sha256"])
    require(len(src) == note["bytes"], "exact input byte count changed")
    return src


def relay(base, tool, item):
    source_sha = base.PINS["upstream/stage0.laju"]
    before = (f'SOURCE_SHA = "{source_sha}"\nSOURCE_SIZE = 50622\n').encode("ascii")
    after = (f'SOURCE_SHA = "{item["sha256"]}"\nSOURCE_SIZE = {item["bytes"]}\n').encode("ascii")
    require(base.hash256(tool) == base.PINS["bridge/translate.py"] and tool.count(before) == 1,
            "fixed two-constant pin seam changed")
    # The interpreter grammar, type checks, host interface and actual hash gate are untouched.
    result = tool.replace(before, after, 1)
    require(result.count(after) == 1 and result.replace(after, before, 1) == tool,
            "translator change outside sole private source-pin pair")
    return result


def build_worker(base, repo, work, quota, docker, image, role, note):
    core = source_for(base, repo, note)
    src = work / ("helper65-build-src-" + role)
    src.mkdir(mode=0o700)
    relay_hash = None
    for rel, expected in base.PINS.items():
        data = base.known(repo / rel, expected)
        if rel == "upstream/stage0.laju":
            data = core
        if rel == "bridge/translate.py":
            data = relay(base, data, note)
            relay_hash = base.hash256(data)
        base.fresh(src / Path(rel).name, data, 0o444)
    require(relay_hash is not None, "missing single exact translator pin")
    out = quota / ("helper65-build-out-" + role)
    out.mkdir(mode=0o700)
    r = docker.run(image, "/bin/sh", [(src, "/src", True), (out, "/out", False)],
                   ("/src/build-only.sh", "gcc"), build=True)
    base.allow_status(r, 0, "helper65/build-" + role)
    require({x.name for x in out.iterdir()} == {"stage0-host", "stage0.c"}, "out-of-scope build artifact")
    program, _ = base.small_read(out / "stage0-host", base.MAX_COMPILER)
    translation, _ = base.small_read(out / "stage0.c", base.MAX_COMPILER)
    base.check_static_x64(program, base.MAX_COMPILER)
    require(bool(translation), "empty translator result")
    worker = work / ("helper65-worker-" + role)
    base.fresh(worker, program, 0o500)
    record = {"source_sha256": note["sha256"], "source_bytes": note["bytes"],
              "worker_sha256": base.hash256(program), "worker_bytes": len(program),
              "translation_sha256": base.hash256(translation), "translation_bytes": len(translation),
              "single_pin_translator_sha256": relay_hash, "supervisor_build_wall_seconds": r[3]}
    base.stage("helper65/host-" + role, record)
    return worker, record


def compile_case(base, repo, work, quota, docker, image, capture, m, key, case, worker, identity):
    src = source_for(base, repo, m["inputs"][case["key"]])
    inp = work / ("helper65-src-" + key)
    base.fresh(inp, src, 0o444)
    out = quota / ("helper65-out-" + key)
    out.mkdir(mode=0o700)
    rec = capture / key
    rec.mkdir(mode=0o700)
    dest = out / "program.elf"
    before_id = None
    if case["prior"]:
        base.fresh(dest, base.SENTINEL)
        data, st = base.small_read(dest, base.MAX_SOURCE)
        before_id = base.identity(st)
        base.fresh(rec / "before.bin", data)
    before = sorted(x.name for x in out.iterdir())
    require(base.hash256(base.small_read(worker, base.MAX_COMPILER)[0]) == identity, "wrong compiler mounted")
    r = docker.run(image, "/bin/worker", [(worker, "/bin/worker", True), (inp, "/in/input.laju", True), (out, "/out", False)])
    base.allow_status(r, case["status"], "helper65/compile-" + key, quiet=True)
    after = sorted(x.name for x in out.iterdir())
    require(after == (["program.elf"] if case["prior"] or case["status"] == 0 else []), "output path inventory changed")
    require(base.hash256(base.small_read(worker, base.MAX_COMPILER)[0]) == identity, "compiler identity changed")
    meta = {"worker_sha256": identity, "before_names": before, "after_names": after, "before_id": before_id,
            "after_id": None, "output_mode": None, "output_sha256": None}
    if after:
        data, st = base.small_read(dest, base.MAX_SOURCE)
        meta.update(output_mode=stat.S_IMODE(st.st_mode), output_sha256=base.hash256(data))
        if case["prior"]:
            meta["after_id"] = base.identity(st)
        base.fresh(rec / "output.elf", data)
    for name, data in (("fact.json", base.canonical(meta).encode("ascii")),
                       ("input.laju", base.small_read(inp, base.MAX_SOURCE)[0]),
                       ("compiler.rc", ("%d\n" % r[0]).encode("ascii")),
                       ("compiler.stdout", r[1]), ("compiler.stderr", r[2])):
        base.fresh(rec / name, data)
    base.stage("helper65/compile-receipt", {"case": key, "role": case["role"], "status": r[0],
               "output_digest": meta["output_sha256"], "input_digest": base.hash256(src),
               "supervisor_compile_wall_seconds": r[3]})


def review(base, repo, work, capture, phase):
    # No candidate identity, expected output or verifier inputs are mounted.
    path = repo / VERIFY_PATH
    base.known(path, VERIFY_SHA)
    record = base.demand([PY, "-I", "-S", "-B", str(path), phase, str(repo), str(capture)], work)
    decoded = json.loads(record)
    require(decoded["phase"] == phase, "independent verifier ran the wrong phase")
    return decoded


def matrix_run(base, proof, repo, work, quota, docker):
    images = setup(base, repo, work, quota, docker)
    m = proof.matrix(repo)
    candidates = {}
    records = {}
    for k, v in m["workers"].items():
        candidates[k], records[k] = build_worker(base, repo, work, quota, docker, images["build"], k, v)
    require(records["prior"]["worker_sha256"] != records["extra"]["worker_sha256"]
            and records["prior"]["translation_sha256"] != records["extra"]["translation_sha256"],
            "65th completed helper option could not be distinguished from the prior-only compiler")
    capture = work / "helper65-capture"
    capture.mkdir(mode=0o700)
    base.fresh(capture / "workers.json", base.canonical(records).encode("ascii"))
    for key, case in sorted(m["cases"].items()):
        role = case["role"]
        compile_case(base, repo, work, quota, docker, images["compiler"], capture, m, key, case,
                     candidates[role], records[role]["worker_sha256"])
    first = review(base, repo, work, capture, "before")
    require(set(first["approved"]) == set(m["run"]) and first["compile_statuses"] == {"0": 27, "65": 73, "73": 3},
            "independent proof lacks the complete benign artifact allowlist")
    base.stage("helper65/verified-before-native", first)
    native = capture / "native"
    native.mkdir(mode=0o700)
    for key, rows in m["run"].items():
        receipt = first["approved"][key]
        data = base.known(capture / key / "output.elf", receipt["sha256"])
        require(len(data) == receipt["bytes"], "artifact length changed after independent proof")
        base.check_static_x64(data, base.MAX_SOURCE)
        app = work / ("helper65-app-" + key)
        base.fresh(app, data, 0o500)
        for trial, h, want in rows:
            stdin = bytes.fromhex(h)
            require(stdin in (b"", b"A", b"B", b"Z"), "unapproved app input")
            base.known(app, receipt["sha256"])
            r = docker.run(images["application"], "/bin/app", [(app, "/bin/app", True)], input_data=stdin or None)
            base.known(app, receipt["sha256"])
            base.allow_status(r, want, "helper65/app-" + key + "-" + trial, quiet=True)
            entry = native / (key + "-" + trial)
            entry.mkdir(mode=0o700)
            for f, value in (("app.sha256", (receipt["sha256"] + "\n").encode("ascii")),
                             ("runtime.rc", ("%d\n" % r[0]).encode("ascii")),
                             ("stdin", stdin), ("stdout", r[1]), ("stderr", r[2])):
                base.fresh(entry / f, value)
            base.stage("helper65/actual-benign-app", {"case": key + "-" + trial, "artifact_sha256": receipt["sha256"],
                       "input_hex": h, "status": r[0], "supervisor_app_wall_seconds": r[3]})
    last = review(base, repo, work, capture, "after")
    require(last["approved"] == first["approved"] and last["workers"] == first["workers"]
            and len(last["runtime"]) == 16, "post-run result changed from independently authorized artifact")
    return last


def main():
    require(len(sys.argv) == 1, "no user-supplied runner arguments")
    require(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
            and os.environ.get("GITHUB_REPOSITORY") == LAB and os.environ.get("GITHUB_REF") == BRANCH
            and os.environ.get("GITHUB_EVENT_NAME") in ("create", "push", "workflow_dispatch"),
            "this launcher is only authorized on the exact dedicated lab hosted branch")
    require(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    lines = Path("/etc/os-release").read_text().splitlines()
    require("ID=ubuntu" in lines and 'VERSION_ID="24.04"' in lines, "Ubuntu 24.04 required")
    rev, run = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    version = os.environ.get("ImageVersion", "not-reported")
    require(re.fullmatch("[a-f0-9]{40}", rev) and re.fullmatch("[0-9]+", run)
            and re.fullmatch("[0-9A-Za-z._-]+", version), "invalid CI identity")
    repo = Path(__file__).resolve().parents[1]
    require(Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True) == repo, "wrong lab checkout")
    proof = verifier(repo)
    base = proof.load_base(repo)
    checkout = base.demand(["/usr/bin/git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"], repo)
    require(checkout.decode("ascii").strip() == rev, "event commit does not match checkout")
    directory = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-helper65-", dir=directory) as tmp:
        work = Path(tmp)
        require(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
                and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid private scratch directory")
        docker = base.Docker(work)
        base.stage("helper65/runner", {"run_id": run, "event_commit": rev, "reference_parent": PARENT,
                   "reference_parent_tree": PARENT_TREE, "image_version": version, "docker": docker.engine, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                result = matrix_run(base, proof, repo, work, quota, docker)
            finally:
                docker.cleanup()
    result.update(run_id=run, lab_commit=rev, scope=SCOPE)
    base.stage("HELPER65-EVIDENCE", result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        print("HELPER65 LAB BLOCKED " + json.dumps({"why": str(problem)[:1800], "scope": SCOPE}, sort_keys=True),
              flush=True)
        sys.exit(1)
