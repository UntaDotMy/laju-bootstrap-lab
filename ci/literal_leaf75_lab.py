"""Branch-only outer launch of the fixed checked byte leaf on the verified 75-helper base."""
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
BRANCH = "refs/heads/experiment/stage0-first-literal-byte-leaf-v1"
VERIFY = "ci/verify_literal_leaf75_lab.py"
VERIFY_SHA = "7592fa367a3fc3426b776bed8b645d28ce5a5a211d20390d8d873d86bb4b1fca"
PY = "/usr/bin/python3"
SCOPE = ("One installed GCC/Linux GitHub-hosted sandbox worker; scoped literal-owned shared [u8] and i32 index only; "
         "no actual Peek, compiler self-build, Stage 1, Seed A, release or benchmark")


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def verifier(repo):
    path = repo / VERIFY
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size < 65536, "not the fixed review verifier")
        data = f.read(65536)
        after = os.fstat(f.fileno())
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        need(len(data) == before.st_size and all(getattr(before, n) == getattr(after, n) for n in fields)
             and hashlib.sha256(data).hexdigest() == VERIFY_SHA, "fixed verifier identity changed")
    m = types.ModuleType("exact_literal_leaf75_review")
    m.__file__ = str(path)
    exec(compile(data, str(path), "exec"), m.__dict__)
    return m


def independent(repo, work, capture, base, phase):
    path = repo / VERIFY
    base.known(path, VERIFY_SHA)
    text = base.demand([PY, "-I", "-S", "-B", str(path), phase, str(repo), str(capture)], work)
    record = json.loads(text)
    need(record["phase"] == phase, "outside independent verifier phase")
    return record


def experiment(repo, work, quota, docker, base, prior, proof, matrix):
    # The prior implementation alone constructs toolroots, imports images,
    # exercises sandbox preflight, relays an exact SHA/length and captures
    # compiles. Do not add Docker mounts, options, credentials or input types.
    images = prior.setup(base, repo, work, quota, docker)
    workers, receipts = {}, {}
    for role, note in matrix["workers"].items():
        workers[role], receipts[role] = prior.build_worker(base, repo, work, quota, docker, images["build"], role, note)
    need(len({r["worker_sha256"] for r in receipts.values()}) == 4, "four distinct isolated workers not built")
    capture = work / "literal-leaf75-capture"
    capture.mkdir(mode=0o700)
    base.fresh(capture / "workers.json", base.canonical(receipts).encode("ascii"))
    for key, spec in sorted(matrix["cases"].items()):
        role = spec["role"]
        prior.compile_case(base, repo, work, quota, docker, images["compiler"], capture, matrix, key, spec,
                           workers[role], receipts[role]["worker_sha256"])
    before = independent(repo, work, capture, base, "before")
    need(set(before["approved"]) == set(matrix["run"]) and before["compile_statuses"] == proof.TOTALS
         and before["sentinels"] == 5 and not before["runtime"] and not before["actual_peek"],
         "independent before-run proof is incomplete")
    base.stage("literal-leaf75/verified-before-native", before)
    native = capture / "native"
    native.mkdir(mode=0o700)
    for key, runs in matrix["run"].items():
        evidence = before["approved"][key]
        data = base.known(capture / key / "output.elf", evidence["sha256"])
        need(len(data) == evidence["bytes"], "authorized app length changed")
        base.check_static_x64(data, base.MAX_SOURCE)
        app = work / ("literal-leaf75-app-" + key)
        base.fresh(app, data, 0o500)
        for trial, h, want in runs:
            stdin = bytes.fromhex(h)
            need(stdin in (b"", b"A", b"B", b"Z"), "unapproved app input")
            base.known(app, evidence["sha256"])
            r = docker.run(images["application"], "/bin/app", [(app, "/bin/app", True)], input_data=stdin or None)
            base.known(app, evidence["sha256"])
            base.allow_status(r, want, "literal-leaf75/app-" + key + "-" + trial, quiet=True)
            output = native / (key + "-" + trial)
            output.mkdir(mode=0o700)
            for file, content in (("app.sha256", (evidence["sha256"] + "\n").encode("ascii")),
                                  ("runtime.rc", ("%d\n" % r[0]).encode("ascii")),
                                  ("stdin", stdin), ("stdout", r[1]), ("stderr", r[2])):
                base.fresh(output / file, content)
            base.stage("literal-leaf75/actual-benign-app", {"case": key + "-" + trial, "input_hex": h,
                       "artifact_sha256": evidence["sha256"], "status": r[0], "supervisor_app_wall_seconds": r[3]})
    after = independent(repo, work, capture, base, "after")
    need(all(after[k] == before[k] for k in before if k not in ("phase", "runtime")) and len(after["runtime"]) == 14,
         "post-run proof does not preserve the independent release-to-run dossier")
    return after


def main():
    need(len(sys.argv) == 1, "no user-supplied runner arguments")
    need(os.environ.get("GITHUB_ACTIONS") == "true" and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == LAB and os.environ.get("GITHUB_REF") == BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") in ("create", "push", "workflow_dispatch"),
         "launcher restricted to the exact dedicated hosted branch")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    lines = Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in lines and 'VERSION_ID="24.04"' in lines, "Ubuntu 24.04 required")
    rev, run = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    version = os.environ.get("ImageVersion", "not-reported")
    need(re.fullmatch("[a-f0-9]{40}", rev) and re.fullmatch("[0-9]+", run) and
         re.fullmatch("[0-9A-Za-z._-]+", version), "invalid event identity")
    repo = Path(__file__).resolve().parents[1]
    need(repo == Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True), "wrong exact checkout")
    proof = verifier(repo)
    old_review, base = proof.inherited(repo)
    prior = proof.launcher(repo)
    scope = proof.load(repo / "ci/verify_checked_slice_lab.py", proof.SLICE_VERIFY, "leaf75_definition")
    m = proof.matrix(repo, old_review, scope)
    actual = base.demand(["/usr/bin/git", "-C", str(repo), "rev-parse", "--verify", "HEAD^{commit}"], repo)
    need(actual.decode("ascii").strip() == rev, "event commit and exact checkout do not match")
    proof.checked_base_tree(repo, rev, base, m)
    directory = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-literal-leaf75-", dir=directory) as tmp:
        work = Path(tmp)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
             and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid private scratch")
        docker = base.Docker(work)
        base.stage("literal-leaf75/runner", {"run_id": run, "event_commit": rev, "exact_parent": proof.PARENT,
                   "parent_tree": proof.PARENT_TREE, "image_version": version, "docker": docker.engine, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                result = experiment(repo, work, quota, docker, base, prior, proof, m)
            finally:
                docker.cleanup()
    result.update(run_id=run, lab_commit=rev, scope=SCOPE)
    base.stage("LITERAL-LEAF75-EVIDENCE", result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as problem:
        print("LITERAL LEAF LAB BLOCKED " + json.dumps({"why": str(problem)[:1800], "scope": SCOPE}, sort_keys=True),
              flush=True)
        sys.exit(1)
