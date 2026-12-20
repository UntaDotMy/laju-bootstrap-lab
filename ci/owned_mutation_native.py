"""Run only three verified owned-record arithmetic outputs in the original sandbox."""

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
BRANCH = "refs/heads/experiment/stage0-owned-mutation-native-v1"
PARENT = "4ed5498dac15d5d3b7d3ef1ac0c4604e04941f36"
COMPILE_BASE = "0dd182d912a52f15028564ee416e7e7276270a88"
PARENT_TREE = "0b76279d93e86e6ad4fa66fd093032a48b3ec835"
BASE_LAUNCHER = "ci/owned_mutation_compile.py"
BASE_LAUNCHER_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY = "ci/owned_artifact_custody.py"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
ENVELOPE = "ci/owned_elf_envelope.py"
ENVELOPE_SHA = "3f722e6368dc8445277b7d18e81125f9cbeefd2d3992be6f110f050d958808c6"
READER = "ci/owned_held_coverage_reader.py"
READER_SHA = "1be1cf991ca25758e8c7ddb08955ba789368feb2c667bce393565975186d0f8d"
OPERANDS = "ci/owned_att_operand_guard.py"
OPERANDS_SHA = "b7fc54c40863869638d300a2cbbaccda87558c42a810aa722397ae5df5c4a8fc"
TRACE = "ci/owned_semantic_trace.py"
TRACE_SHA = "7c51695b092223634a91d3dba1e7b14fcd320b25b4a6382d9553be38da2786a2"
ADD = frozenset({".github/workflows/owned-mutation-native.yml", "ci/owned_mutation_native.py"})
TRIALS = (
    ("C02", 105, (132, 134, 182, 0)),
    ("C04", 75, (84, 85, 109, 18)),
    ("C06", 75, (84, 85, 109, 18)),
)
INPUT = (("A", b"A"), ("B", b"B"), ("Z", b"Z"), ("EOF", None))
PROVED_TOOL = {"version": "GNU objdump (GNU Binutils for Ubuntu) 2.42",
               "sha256": "d7b5d43b2cf4578dfbadf908379ed01ad62af37b3e10f9a73382ef16b8488057"}
FOCUS = ("C02", "C04", "C06")
PREVIOUS_RUN = "50629905320"
OLD_WORKER = (828232, "b9c1c33a1eda9424a7d70857cd15f61cac1444a92cb168be33aa17ddc0dd4b6c")
SCOPE = ("One Linux hosted worker. Frozen compiler and compile-only matrix replay; "
         "exact closed trace checks and twelve fixed benign arithmetic trials. "
         "Original offline app sandbox; no raw logs or artifact export.")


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
         "not one additive child of the frozen read-only inspection head")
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
            need(mode == "100644", "native addition is not ordinary text mode")
            dropped.add(path)
            continue
        here = nested
        for part in parts[:-1]:
            here = here.setdefault(part, {})
            need(isinstance(here, dict), "overlapping Git paths")
        need(parts[-1] not in here, "overlapping Git leaf")
        here[parts[-1]] = (mode, oid)
    need(dropped == ADD and len(seen - dropped) == 327, "wrong exact overlay inventory")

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
                result = {key: custody.inspect_case(COMPILE_BASE, key, work_fd, quota_fd, envelope.inspect_envelope)
                          for key in FOCUS}
        need(entry_id(os.fstat(fd)) == entry_id(os.stat(temp, follow_symlinks=False)),
             "runner temp directory changed")
        return result
    finally:
        os.close(fd)


def inspect_payloads(temp, work, quota, custody, metadata, held, operands, trace):
    need(work.parent == temp and quota == work / "quota" and
         re.fullmatch(r"laju-owned-mutation-metadata-[a-z0-9_]+", work.name), "unexpected held roots")
    fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        need(entry_id(os.fstat(fd)) == entry_id(os.stat(temp, follow_symlinks=False)),
             "runner temp directory changed")
        with custody._entry(fd, work.name, directory=True) as work_fd:
            with custody._entry(work_fd, "quota", directory=True) as quota_fd:
                readings = tuple(held.read_owned_case(key, work_fd, quota_fd) for key in FOCUS)
                semantic = {}
                tools = []
                counts = (105, 75, 75)
                for key, reading, count in zip(FOCUS, readings, counts):
                    need((reading.case, reading.entry_offset, reading.payload_start, reading.payload_end) ==
                         (key, metadata[key]["entry_offset"], metadata[key]["payload_start"],
                          metadata[key]["payload_end"]), "held trace and observed metadata differ")
                    value = operands.audit_reading(reading, held, trace)
                    expected = {"semantic_rows": count, "direct_calls": 1, "syscall_sites": 6,
                                "input_sites": 1, "exit_sites": 5}
                    need(value == expected, "semantic receipt not in exact allowlist")
                    semantic[key] = expected
                    tools.append((reading.tool_version, reading.tool_sha256))
                need(len(set(tools)) == 1, "different installed decoder identities")
                version, tool_sha = tools[0]
                need(type(version) is str and re.fullmatch(r"GNU objdump[ -~]{1,69}", version)
                     and type(tool_sha) is str and re.fullmatch(r"[0-9a-f]{64}", tool_sha),
                     "metadata tool receipt changed")
                safe_tool = {"version": version, "sha256": tool_sha}
                captured = held.aggregate_coverage(readings)
                coverage = {key: {"payload_bytes": metadata[key]["payload_end"] - 120,
                                  "covered_rows": n} for key, n in zip(FOCUS, counts)}
                need(captured == {"phase": "static-byte-coverage-only", "coverage": coverage,
                                  "application_runs": 0, "artifact_exports": 0},
                     "coverage receipt not in exact allowlist")
        need(entry_id(os.fstat(fd)) == entry_id(os.stat(temp, follow_symlinks=False)),
             "runner temp directory changed")
        return coverage, semantic, safe_tool
    finally:
        os.close(fd)


def custody_root_id(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid)


def verify_now(key, count, temp, work, quota, custody, envelope, metadata, held, operands, trace):
    # This read-only scope has no app capability, even after an attested match.
    need(work.parent == temp and quota == work / "quota", "unexpected compile roots")
    root = os.open(temp, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        need(custody_root_id(os.fstat(root)) == custody_root_id(os.stat(temp, follow_symlinks=False)),
             "trusted runner parent changed")
        with custody._entry(root, work.name, directory=True) as w:
            with custody._entry(w, "quota", directory=True) as q:
                reading = held.read_owned_case(key, w, q)
                meta = metadata[key]
                need((reading.case, reading.entry_offset, reading.payload_start, reading.payload_end) ==
                     (key, meta["entry_offset"], meta["payload_start"], meta["payload_end"]),
                     "current exact payload geometry changed")
                need({"version": reading.tool_version, "sha256": reading.tool_sha256} == PROVED_TOOL,
                     "current tool identity changed")
                expected = {"semantic_rows": count, "direct_calls": 1, "syscall_sites": 6,
                            "input_sites": 1, "exit_sites": 5}
                need(operands.audit_reading(reading, held, trace) == expected, "current decoded trace refused")
                def copy_read(held_case, fd, blob):
                    need(held_case == key and envelope.inspect_envelope(held_case, fd, blob) == meta,
                         "copy envelope changed")
                    return blob
                blob = custody.inspect_case(COMPILE_BASE, key, w, q, copy_read)
        need(custody_root_id(os.fstat(root)) == custody_root_id(os.stat(temp, follow_symlinks=False)),
             "trusted runner parent changed")
        return blob
    finally:
        os.close(root)


def run_native(base, docker, app_image, temp, work, quota, custody, envelope, metadata,
               held, operands, trace):
    # Docker resolves bind names on the local daemon. The exclusive runner
    # directory has no other host writers; never pass a procfs fd to Docker.
    # No output tree or working directory is mounted into application containers.
    need(work.resolve(strict=True) == work and temp.resolve(strict=True) == temp and
         work.parent == temp and docker.d == work and docker.uid == os.getuid() and
         re.fullmatch(r"sha256:[0-9a-f]{64}", app_image), "unexpected native runner scope")
    original = os.stat(work, follow_symlinks=False)
    need(stat.S_ISDIR(original.st_mode) and original.st_uid == os.getuid()
         and stat.S_IMODE(original.st_mode) == 0o700, "runner directory not private")
    work_id = custody_root_id(original)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    work_fd = os.open(work, flags | os.O_DIRECTORY)
    result = []
    try:
        for key, count, exits in TRIALS:
            length, digest = custody.CASES[key]
            for (label, data), want in zip(INPUT, exits):
                blob = verify_now(key, count, temp, work, quota, custody, envelope,
                                  metadata, held, operands, trace)
                need((len(blob), sha256(blob).hexdigest()) == (length, digest),
                     "unapproved native image bytes")
                base.check_static_x64(blob, base.MAX_SOURCE)
                need(custody_root_id(os.fstat(work_fd)) == custody_root_id(os.stat(work, follow_symlinks=False))
                     == work_id, "runner bind parent changed")
                with tempfile.TemporaryDirectory(prefix="owned-native-app-", dir=work) as ad:
                    leaf = Path(ad)
                    need(leaf.parent == work and leaf.resolve(strict=True) == leaf, "unexpected private app path")
                    app = leaf / "app"
                    base.fresh(app, blob, 0o500)
                    with custody._entry(work_fd, leaf.name, directory=True) as ld:
                        leaf_info = os.fstat(ld)
                        need(leaf_info.st_uid == os.getuid() and stat.S_IMODE(leaf_info.st_mode) == 0o700
                             and set(os.listdir(ld)) == {"app"}, "unexpected app leaf")
                        with custody._pinned(ld, "app", (length, digest), 0o500) as mounted:
                            fd, owned = mounted
                            initial = os.fstat(fd)
                            def binds():
                                need(app.resolve(strict=True) == app and initial.st_uid == os.getuid()
                                     and entry_id(os.stat(app, follow_symlinks=False)) ==
                                     entry_id(os.fstat(fd)) == entry_id(initial)
                                     and owned == blob and set(os.listdir(ld)) == {"app"}
                                     and custody_root_id(os.fstat(work_fd)) ==
                                     custody_root_id(os.stat(work, follow_symlinks=False)) == work_id,
                                     "native bind no longer identifies the held output")
                            binds()
                            trial = docker.run(app_image, "/bin/app", [(app, "/bin/app", True)], input_data=data)
                            binds()
                            need(type(trial[0]) is int and trial[0] == want and
                                 trial[1] == b"" and trial[2] == b"" and
                                 type(trial[3]) is float and 0 <= trial[3] <= 16,
                                 "native trial differs from exact quiet exit contract")
                    result.append({"case": key, "input": label, "status": want,
                                   "output_sha256": digest, "read_only_rows": count,
                                   "stdout_bytes": 0, "stderr_bytes": 0,
                                   "supervisor_app_wall_seconds": trial[3]})
        return result
    finally:
        os.close(work_fd)


def main():
    need(len(sys.argv) == 1 and os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push", "not the exact hosted native branch")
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
    need(custody.COMPILE_BASE == COMPILE_BASE and set(custody.CASES) == set(FOCUS), "incorrect custody pins")
    held = proof.load(repo / READER, READER_SHA, "inspection_held")
    operands = proof.load(repo / OPERANDS, OPERANDS_SHA, "inspection_operands")
    trace = proof.load(repo / TRACE, TRACE_SHA, "inspection_trace")
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-owned-mutation-metadata-", dir=temp) as path:
        work = Path(path)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
             and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid owned workspace")
        docker = base.Docker(work)
        base.stage("owned-mutation-native/runner", {"run_id": run, "event_commit": rev,
                   "parent": PARENT, "parent_tree": PARENT_TREE, "compile_reference_run": PREVIOUS_RUN, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                images = prior.setup(base, repo, work, quota, docker)
                need(set(images) == {"build", "compiler", "application"}
                     and all(re.fullmatch(r"sha256:[0-9a-f]{64}", image) for image in images.values()),
                     "unexpected existing sandbox image scope")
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
                coverage, semantic, audit_tool = inspect_payloads(
                    temp, work, quota, custody, metadata, held, operands, trace)
                need(audit_tool == PROVED_TOOL, "read-only decoder differs from observed inspection")
                runs = run_native(base, docker, images["application"], temp, work, quota, custody,
                                  envelope, metadata, held, operands, trace)
            finally:
                docker.cleanup()
    need(len(runs) == 12, "wrong trial count")
    result.update(phase="bounded-native-arithmetic", run_id=run, lab_commit=rev, workers=records, scope=SCOPE,
                  metadata=metadata, compile_reference_run=PREVIOUS_RUN, inspection_reference_run="50639901597",
                  coverage=coverage, semantic=semantic, tool=audit_tool, disassembly_runs=15,
                  native_trials=runs, application_runs=len(runs), isolation_app_probes=1, artifact_exports=0)
    base.stage("OWNED-MUTATION-NATIVE-EVIDENCE", result)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never render an exception referring to an operand, private row, or child stderr.
        print("OWNED MUTATION NATIVE LAB BLOCKED", flush=True)
        sys.exit(1)
