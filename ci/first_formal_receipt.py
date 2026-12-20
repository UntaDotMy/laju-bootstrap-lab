"""Test-only first shared byte-formal scanner, non-executable result only."""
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
BRANCH = "refs/heads/experiment/stage0-first-shared-u8-formal-receipt-v1"
PARENT = "98a29ebe04d212c8f9ab62eeb4ca49d8b0849f43"
PARENT_TREE = "681067e7beac0d16b93663731a983ef796f79a25"
BASE_LAUNCHER = "ci/owned_mutation_compile.py"
BASE_LAUNCHER_SHA = "54c81c65dc2744d403a2974df95d7b714690e6f1ca91c885848058a0a69619d7"
CUSTODY = "ci/owned_artifact_custody.py"
CUSTODY_SHA = "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"
RELAY = "54c4fd88f6c7ae45c458542c905a7e59cc6512c4a1b7fee2f9054100a71c6787"
WORKER = {"path":"upstream/first-shared-u8-formal/receipt-worker.laju","bytes":14755,"sha256":"4058672fd65a62cde851c9631e9dcac8c0a9571f72c95597f7a9ca92a98ca6de"}
INPUTS = {
    "canonical-prefix.laju": {
        "path": "upstream/first-shared-u8-formal/canonical-prefix.laju",
        "bytes": 806,
        "sha256": "723d02a1c72b48a4e386e0ad07fd95ff5a71246f4d83398ca3bec809c3009c10"
    },
    "space-before-slice.laju": {
        "path": "upstream/first-shared-u8-formal/space-before-slice.laju",
        "bytes": 808,
        "sha256": "e17bf0ffaaf3a125c05e9023f223f0f46273713e815204196b87762efec2bec4"
    },
    "exclusive-slice-refused.laju": {
        "path": "upstream/first-shared-u8-formal/exclusive-slice-refused.laju",
        "bytes": 810,
        "sha256": "b0f0f4fef41501be0b95f52c67246b8bb026a3de90d27b1f18d1da0c9d383ce4"
    },
    "non-u8-slice-refused.laju": {
        "path": "upstream/first-shared-u8-formal/non-u8-slice-refused.laju",
        "bytes": 807,
        "sha256": "541adfe56aef56172a2e537dcfa94735188c0542ae715a779f953f196ee567c5"
    },
    "missing-comma-refused.laju": {
        "path": "upstream/first-shared-u8-formal/missing-comma-refused.laju",
        "bytes": 806,
        "sha256": "843067892b954e92ce08600389bb18b895bd74f0ba5c33f5648794c7136a748c"
    }
}
CASES = {
    "P01": ({"role":"receipt","key":"canonical-prefix.laju","status":0, "prior": False}, (696, 701, 701, 696)),
    "P02": ({"role":"receipt","key":"space-before-slice.laju","status":0, "prior": False}, (698, 703, 703, 698)),
    "N03": ({"role":"receipt","key":"exclusive-slice-refused.laju","status":65, "prior": False}, None),
    "N04": ({"role":"receipt","key":"non-u8-slice-refused.laju","status":65, "prior": False}, None),
    "N05": ({"role":"receipt","key":"missing-comma-refused.laju","status":65, "prior": False}, None),
    "X06": ({"role":"receipt","key":"canonical-prefix.laju","status":73, "prior": True}, None),
    "X07": ({"role":"receipt","key":"non-u8-slice-refused.laju","status":65, "prior": True}, None),
}
ADD = frozenset({".github/workflows/first-formal-receipt.yml", "ci/first_formal_receipt.py", WORKER["path"]}
                | {note["path"] for note in INPUTS.values()})
SCOPE = ("Seven exact scanner experiments in the original worker-only Linux sandbox. "
         "Only two possible pinned non-executable ASCII receipts. No application, decode, or export.")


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
         "not one additive child of the frozen metadata-only head")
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
            need(mode == "100644", "inspection addition is not ordinary text mode")
            dropped.add(path)
            continue
        here = nested
        for part in parts[:-1]:
            here = here.setdefault(part, {})
            need(isinstance(here, dict), "overlapping Git paths")
        need(parts[-1] not in here, "overlapping Git leaf")
        here[parts[-1]] = (mode, oid)
    need(dropped == ADD and len(seen - dropped) == 329, "wrong exact overlay inventory")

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


def check_receipt(out, raw, stamp):
    need(len(out) == 28 and re.fullmatch(rb"LF1:[0-9]{5}:[0-9]{5}:[0-9]{5}:[0-9]{5}\n", out),
         "unexpected non-executable receipt format")
    got = tuple(map(int, out[4:-1].split(b":")))
    need(got == stamp, "formal scanner positions changed")
    start, end, comma, legacy = got
    need(0 <= start < end == comma < len(raw) and legacy == start
         and raw[start:end] == b"&[u8]" and raw[comma:comma + 1] == b",",
         "receipt is not pinned to exact original bytes")
    return {"type_start": start, "type_end": end, "comma_pending": comma, "legacy_refusal_at": legacy}


def verify_receipts(repo, work, quota, capture, rowset, digest, base, proof, custody):
    need(proof.names(capture) == set(rowset), "receipt inventory changed")
    result = {}
    for key, (case, stamp) in rowset.items():
        prior, status = case["prior"], case["status"]
        before = ["program.elf"] if prior else []
        after = ["program.elf"] if prior or status == 0 else []
        rec = capture / key
        live = quota / ("helper75-out-" + key)
        names = {"fact.json", "input.laju", "compiler.rc", "compiler.stdout", "compiler.stderr"}
        if prior: names.add("before.bin")
        if after: names.add("output.elf")
        need(proof.names(rec) == names and proof.names(live) == set(after), "wrong receipt paths")
        fact = json.loads(proof.read(rec / "fact.json", 4096))
        raw = proof.exact_source(repo, INPUTS[case["key"]])
        need(set(fact) == {"worker_sha256", "before_names", "after_names", "before_id", "after_id",
                           "output_mode", "output_sha256"}
             and fact["worker_sha256"] == digest and fact["before_names"] == before
             and fact["after_names"] == after and proof.read(rec / "input.laju", 2048) == raw
             and proof.read(rec / "compiler.rc", 8) == (str(status) + "\n").encode("ascii")
             and proof.read(rec / "compiler.stdout", 32) == proof.read(rec / "compiler.stderr", 32) == b"",
             "changed compiler, exact input, or status")
        result[key] = {"status": status, "input_sha256": sha256(raw).hexdigest()}
        if not after:
            need(all(fact[k] is None for k in ("before_id", "after_id", "output_mode", "output_sha256")),
                 "unexpected output facts")
            continue
        if prior:
            wanted = base.SENTINEL
        else:
            wanted = ("LF1:" + ":".join(str(i).zfill(5) for i in stamp) + "\n").encode("ascii")
        fixed = (len(wanted), sha256(wanted).hexdigest())
        need(fact["output_mode"] == 0o600 and fact["output_sha256"] == fixed[1], "changed receipt pin")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        qfd = os.open(quota, flags)
        cfd = None
        try:
            cfd = os.open(capture, flags)
            with custody._entry(qfd, live.name, directory=True) as q:
                with custody._entry(cfd, key, directory=True) as c:
                    with custody._pinned(q, "program.elf", fixed, 0o600) as observed:
                        with custody._pinned(c, "output.elf", fixed, 0o600) as copied:
                            live_fd, observed_bytes = observed
                            need(observed_bytes == copied[1] == wanted, "raw receipt copy mismatch")
                            if prior:
                                with custody._pinned(c, "before.bin", fixed, 0o600) as old:
                                    need(old[1] == observed_bytes and fact["before_id"] == fact["after_id"]
                                         == base.identity(os.fstat(live_fd)), "existing sentinel changed")
                                result[key]["sentinel_unchanged"] = True
                            else:
                                need(fact["before_id"] is None and fact["after_id"] is None,
                                     "fresh receipt claimed old metadata")
                                result[key].update(check_receipt(observed_bytes, raw, stamp))
                                result[key]["receipt_bytes"] = 28
                                result[key]["receipt_sha256"] = fixed[1]
        finally:
            if cfd is not None: os.close(cfd)
            os.close(qfd)
    need(set(result) == set(rowset), "incomplete classifier receipts")
    return result


def main():
    need(len(sys.argv) == 1 and os.environ.get("GITHUB_ACTIONS") == "true"
         and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
         and os.environ.get("GITHUB_REPOSITORY") == REPO and os.environ.get("GITHUB_REF") == BRANCH
         and os.environ.get("GITHUB_EVENT_NAME") == "push", "not the exact hosted receipt branch")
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
    prior = proof.launcher(repo)
    custody = proof.load(repo / CUSTODY, CUSTODY_SHA, "formal_receipt_custody")
    need(set(INPUTS) == {case["key"] for case, _ in CASES.values()} and len(CASES) == 7, "wrong fixture census")
    for fixed in list(INPUTS.values()) + [WORKER]:
        proof.exact_source(repo, fixed)
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="laju-first-formal-receipt-", dir=temp) as path:
        work = Path(path)
        need(base.safe_docker_path(work) == str(work) and work.stat().st_uid == os.getuid()
             and stat.S_IMODE(work.stat().st_mode) == 0o700, "invalid owned workspace")
        docker = base.Docker(work)
        base.stage("first-shared-u8-formal/runner", {"run_id": run, "event_commit": rev,
                   "parent": PARENT, "parent_tree": PARENT_TREE, "scope": SCOPE})
        with base.quota(work, docker.uid, docker.gid) as quota:
            try:
                images = launcher.setup_compile_only(base, repo, work, quota, docker)
                need(set(images) == {"build", "compiler"}, "invalid worker-only images")
                worker, record = prior.build_worker(base, repo, work, quota, docker, images["build"],
                                                    "receipt", WORKER)
                need(record["source_sha256"] == WORKER["sha256"] and record["source_bytes"] == WORKER["bytes"]
                     and record["single_pin_translator_sha256"] == RELAY, "receipt worker source provenance changed")
                digest = record["worker_sha256"]
                need(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest), "missing worker provenance")
                capture = work / "formal-receipt-capture"
                capture.mkdir(mode=0o700)
                for key, (case, _) in CASES.items():
                    prior.compile_case(base, repo, work, quota, docker, images["compiler"],
                                       capture, {"inputs": INPUTS}, key, case, worker, digest)
                result = verify_receipts(repo, work, quota, capture, CASES, digest, base, proof, custody)
            finally:
                docker.cleanup()
    base.stage("FIRST-SHARED-U8-FORMAL-RECEIPT",
               {"phase": "non-executable-compile-receipt", "run_id": run, "lab_commit": rev,
                "fixture_receipts": result, "worker": record, "application_runs": 0,
                "disassembly_runs": 0, "artifact_exports": 0, "scope": SCOPE})


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never log worker-controlled receipt bytes or exception objects.
        print("FIRST FORMAL RECEIPT BLOCKED", flush=True)
        sys.exit(1)
