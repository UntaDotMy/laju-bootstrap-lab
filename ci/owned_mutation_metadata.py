"""Compile the exact former matrix and observe three fixed ELF envelopes only."""

from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import types


REPO = "UntaDotMy/laju-bootstrap-lab"
BRANCH = "refs/heads/experiment/stage0-owned-mutation-metadata-v1"
PARENT = "0dd182d912a52f15028564ee416e7e7276270a88"
PARENT_TREE = "1590e757a87a5225c13e73e247cc875855281771"
BASE_LAUNCHER = "ci/owned_mutation_compile.py"
BASE_LAUNCHER_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY = "ci/owned_artifact_custody.py"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
ENVELOPE = "ci/owned_elf_envelope.py"
ENVELOPE_SHA = "3f722e6368dc8445277b7d18e81125f9cbeefd2d3992be6f110f050d958808c6"
ADD = frozenset({".github/workflows/owned-mutation-metadata.yml",
                 "ci/owned_mutation_metadata.py", CUSTODY, ENVELOPE})
FOCUS = ("C02", "C04", "C06")
PREVIOUS_RUN = "50629905320"
OLD_WORKER = (828232, "b9c1c33a1eda9424a7d70857cd15f61cac1444a92cb168be33aa17ddc0dd4b6c")
SCOPE = ("One Linux hosted worker. Frozen compiler and compile-only matrix replay; "
         "read-only ELF metadata on three exact captures. No disassembly, "
         "generated application execution or artifact export.")


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def entry_id(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def load_frozen_launcher(repo):
    path = repo / BASE_LAUNCHER
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        need(stat.S_ISREG(before.st_mode) and before.st_size == 12107,
             "unexpected inherited launcher type or size")
        data = stream.read(12108)
        need(len(data) == before.st_size and sha256(data).hexdigest() == BASE_LAUNCHER_SHA and
             entry_id(before) == entry_id(os.fstat(stream.fileno())) ==
             entry_id(os.stat(path, follow_symlinks=False)), "inherited launcher changed")
    module = types.ModuleType("owned_mutation_compile_frozen")
    module.__file__ = str(path)
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


def checked_tree(base, repo, rev):
    git = ["/usr/bin/git", "-C", str(repo)]
    actual = base.demand(git + ["rev-parse", "--verify", "HEAD^{commit}"], repo)
    need(actual == (rev + "\n").encode("ascii"), "event and checkout differ")
    commit = base.demand(git + ["cat-file", "commit", rev], repo)
    header = commit.split(b"\n\n", 1)[0].splitlines()
    need([x for x in header if x.startswith(b"parent ")] == [("parent " + PARENT).encode("ascii")],
         "not one additive child of the frozen compile-only head")
    data = base.demand(git + ["ls-tree", "-rz", "--full-tree", rev], repo, caps=131072, seconds=15)
    need(data.endswith(b"\0"), "missing Git tree records")
    dropped, seen, nested = set(), set(), {}
    for row in data[:-1].split(b"\0"):
        left, path = row.decode("ascii").split("\t")
        mode, kind, oid = left.split()
        parts = path.split("/")
        need(mode in ("100644", "100755") and kind == "blob" and re.fullmatch(r"[a-f0-9]{40}", oid)
             and re.fullmatch(r"[A-Za-z0-9_./-]+", path)
             and not any(x in ("", ".", "..") for x in parts) and path not in seen, "unexpected Git path")
        seen.add(path)
        if path in ADD:
            need(mode == "100644", "metadata addition is not ordinary text mode")
            dropped.add(path)
            continue
        here = nested
        for part in parts[:-1]:
            here = here.setdefault(part, {})
            need(isinstance(here, dict), "overlapping Git paths")
        need(parts[-1] not in here, "overlapping Git leaf")
        here[parts[-1]] = (mode, oid)
    need(dropped == ADD and len(seen - dropped) == 318, "wrong exact overlay inventory")

    def subtree(mapping):
        items = []
        for name, value in mapping.items():
            key = name.encode("ascii")
            if isinstance(value, dict):
                items.append((key + b"/", b"40000 " + key + b"\0" + subtree(value)))
            else:
                mode, oid = value
                items.append((key, mode.encode("ascii") + b" " + key + b"\0" + bytes.fromhex(oid)))
        payload = b"".join(item for _, item in sorted(items))
        return sha1(b"tree " + str(len(payload)).encode("ascii") + b"\0" + payload).digest()

    need(subtree(nested).hex() == PARENT_TREE, "inherited Git path, bytes or mode changed")


def check_worker(base, work, role, worker, record, expected):
    need(worker == work / ("helper75-worker-" + role)
         and (record["worker_bytes"], record["worker_sha256"]) == expected, "historical worker was not reproduced")
    raw, info = base.small_read(worker, base.MAX_COMPILER)
    need((len(raw), sha256(raw).hexdigest()) == expected and
         stat.S_IMODE(info.st_mode) == 0o500 and info.st_nlink == 1, "frozen worker file differs")


def check_compile_result(result, table, custody):
    need(set(result) == {"compile_statuses", "sentinels", "byte_parity_groups", "outputs", "application_runs"}
         and result["compile_statuses"] == {"0": 9, "65": 9, "73": 1}
         and result["sentinels"] == 2 and result["byte_parity_groups"] == 3
         and result["application_runs"] == 0, "underlying compile receipts differ")
    outputs = {}
    for key, row in table["cases"].items():
        if key in FOCUS:
            need(row["role"] == "candidate" and row["status"] == 0 and row["prior"] is False,
                 "metadata requested outside a new candidate compile")
            length, digest = custody.CASES[key]
            outputs[key] = {"bytes": length, "sha256": digest}
        elif row["status"] == 0:
            outputs[key] = table["historical_parity"][row["key"]]
    need(len(outputs) == 9 and result["outputs"] == outputs, "some exact output fingerprints differ")


def observe(temp, work, quota, custody, envelope):
    need(work.parent == temp and quota == work / "quota" and
         re.fullmatch(r"laju-owned-mutation-metadata-[a-z0-9_]+", work.name), "unexpected held roots")
    fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(entry_id(os.fstat(fd)) == entry_id(os.stat(temp, follow_symlinks=False)),
             "runner temp directory changed")
        with custody._entry(fd, work.name, directory=True) as work_fd:
            with custody._entry(work_fd, "quota", directory=True) as quota_fd:
                result = {key: custody.inspect_case(PARENT, key, work_fd, quota_fd, envelope.inspect_envelope)
                          for key in FOCUS}
        need(entry_id(os.fstat(fd)) == entry_id(os.stat(temp, follow_symlinks=False)),
             "runner temp directory changed")
        return result
    finally:
        os.close(fd)


def main():
    need(len(sys.argv) == 1 and os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push", "not the exact hosted metadata branch")
    need(os.uname().sysname == "Linux" and os.uname().machine == "x86_64", "Linux x86-64 required")
    release = Path("/etc/os-release").read_text().splitlines()
    need("ID=ubuntu" in release and 'VERSION_ID="24.04"' in release, "Ubuntu 24.04 required")
    rev, run = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    need(re.fullmatch(r"[a-f0-9]{40}", rev) and re.fullmatch(r"[0-9]+", run), "invalid event attestation")
    repo = Path(__file__).resolve().parents[1]
    need(repo == Path(os.environ["GITHUB_WORKSPACE"]).resolve(strict=True), "wrong checkout")
    launcher = load_frozen_launcher(repo)
    proof = launcher.prior_proof(repo)
    _, base = proof.inherited(repo)
    checked_tree(base, repo, rev)
    table = launcher.matrix(repo, proof)
    prior = proof.launcher(repo)
    checker = proof.load(repo / launcher.CAPTURE_VERIFIER, launcher.CAPTURE_SHA, "metadata_compile_capture")
    custody = proof.load(repo / CUSTODY, CUSTODY_SHA, "metadata_fixed_custody")
    envelope = proof.load(repo / ENVELOPE, ENVELOPE_SHA, "metadata_fixed_envelope")
    need(custody.COMPILE_BASE == PARENT and set(custody.CASES) == set(FOCUS), "incorrect custody pins")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-owned-mutation-metadata-", dir=temp) as path:
        work = Path(path)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
             and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid owned workspace")
        docker = base.Docker(work)
        base.stage("owned-mutation-metadata/runner", {"run_id": run, "event_commit": rev,
                   "parent": PARENT, "parent_tree": PARENT_TREE, "compile_reference_run": PREVIOUS_RUN, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                images = launcher.setup_compile_only(base, repo, work, quota, docker)
                need(set(images) == {"build", "compiler"}, "invalid compile-only image scope")
                workers, records = {}, {}
                for role, spec in table["workers"].items():
                    workers[role], records[role] = prior.build_worker(
                        base, repo, work, quota, docker, images["build"], role, spec)
                    check_worker(base, work, role, workers[role], records[role],
                                 custody.WORKER if role == "candidate" else OLD_WORKER)
                capture = work / "owned-mutation-compile-capture"
                capture.mkdir(mode=0o700)
                for key, row in sorted(table["cases"].items()):
                    role = row["role"]
                    prior.compile_case(base, repo, work, quota, docker, images["compiler"],
                                       capture, table, key, row, workers[role], records[role]["worker_sha256"])
                result = checker.verify_capture(repo, work, quota, table, records, proof, base)
                check_compile_result(result, table, custody)
                metadata = observe(temp, work, quota, custody, envelope)
            finally:
                docker.cleanup()
    result.update(phase="metadata-only", run_id=run, lab_commit=rev, workers=records, scope=SCOPE,
                  metadata=metadata, compile_reference_run=PREVIOUS_RUN, disassembly_runs=0, artifact_exports=0)
    base.stage("OWNED-MUTATION-METADATA-EVIDENCE", result)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError) as problem:
        print("OWNED MUTATION METADATA LAB BLOCKED " + json.dumps({"why": str(problem)[:1400]}), flush=True)
        sys.exit(1)
