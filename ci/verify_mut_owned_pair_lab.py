"""Offline verifier. Reads exact captures; never builds, generates, or runs a program."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import types

BASE_SHA = "d4e395ddfa94467d696bea4ae6a4d8fc88e3ab39be0907148a4c862e4090d006"
MATRIX_SHA = "0d7cded53062a1752c47ab1aa0362faaf9e6f632e6eea5df2360aa7b8fdc5a75"
LEGACY = {
    "exit42": "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179",
    "return41": "7912cfc9405cb1a1167bff0ba9c1166457576ac395421a779165a687f56a8c52",
}
CASE_LIMIT = 65536
HOST_LIMIT = 8 * 1024 * 1024
LABEL = re.compile(r"[a-z][a-z0-9-]{1,59}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
SOURCE = re.compile(r"upstream/(?:(?:owned-pair|mut-owned-pair)/[a-z][a-z0-9-]+|leading-records/header-pair-helper|stage0(?:-owned-pair-opt-in|-mut-owned-pair-(?:prior|immutable|mutable))?|exit42|return41|missing-semicolon)\.laju\Z")


FIXED_APPLICATIONS = {
    "immutable-legacy-lab-immutable-one-byte": [
        [
            "a",
            "41",
            85
        ],
        [
            "b",
            "42",
            88
        ],
        [
            "z",
            "5a",
            160
        ],
        [
            "eof",
            "",
            101
        ]
    ],
    "mutable-accept-helper-scope": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-accept-loop-and-neighbors": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-accept-max-cells": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-accept-one-byte-mutation": [
        [
            "a",
            "41",
            42
        ],
        [
            "b",
            "42",
            44
        ],
        [
            "z",
            "5a",
            92
        ],
        [
            "eof",
            "",
            101
        ]
    ],
    "mutable-accept-rhs-overflow-distinguishes-fallthrough": [
        [
            "a",
            "41",
            42
        ],
        [
            "b",
            "42",
            43
        ],
        [
            "z",
            "5a",
            101
        ],
        [
            "eof",
            "",
            77
        ]
    ],
    "mutable-accept-write-first": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-accept-write-second": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-accept-write-signed-width": [
        [
            "eof",
            "",
            42
        ]
    ],
    "mutable-immutable-reject-mutable-pair": [
        [
            "eof",
            "",
            42
        ]
    ],
    "prior-control-one-byte-scalars": [
        [
            "a",
            "41",
            42
        ],
        [
            "b",
            "42",
            44
        ],
        [
            "z",
            "5a",
            92
        ],
        [
            "eof",
            "",
            101
        ]
    ],
    "prior-exit42": [
        [
            "eof",
            "",
            42
        ]
    ],
    "prior-return41": [
        [
            "eof",
            "",
            41
        ]
    ]
}


def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        a = os.fstat(f.fileno())
        need(stat.S_ISREG(a.st_mode) and 0 <= a.st_size <= limit, "invalid capture file")
        raw = f.read(limit + 1)
        b = os.fstat(f.fileno())
        need(len(raw) == a.st_size and (a.st_dev, a.st_ino, a.st_mtime_ns, a.st_ctime_ns, a.st_size) ==
             (b.st_dev, b.st_ino, b.st_mtime_ns, b.st_ctime_ns, b.st_size), "unstable capture")
    return raw


def sealed(path, pin, limit=CASE_LIMIT):
    value = read(path, limit)
    need(sha(value) == pin, "exact reviewed input changed")
    return value


def load_base(repo):
    p = repo / "ci/supervise.py"
    source = sealed(p, BASE_SHA)
    module = types.ModuleType("exact_mut_pair_parent_supervisor")
    module.__file__ = str(p)
    exec(compile(source, str(p), "exec"), module.__dict__)
    return module


def matrix(repo):
    m = json.loads(sealed(repo / "upstream/mut-owned-pair/cases.json", MATRIX_SHA))
    need(m["schema"] == "mutable-owned-i32-pair-ci-v1" and set(m["workers"]) == {"prior", "immutable", "mutable"}
         and len(m["inputs"]) == 87 and len(m["cases"]) == 267 and len(m["parity"]) == 19 and len(m["anchors"]) == 15
         and m["run"] == FIXED_APPLICATIONS and len(m["run"]) == 13
         and sum(map(len, m["run"].values())) == 25, "unexpected fixed matrix")
    for item in [*m["workers"].values(), *m["inputs"].values()]:
        need(SOURCE.fullmatch(item["path"]) and DIGEST.fullmatch(item["sha256"])
             and 0 < item["bytes"] <= CASE_LIMIT, "unsafe source pin")
    for key, case in m["cases"].items():
        need(LABEL.fullmatch(key) and case["role"] in m["workers"] and case["key"] in m["inputs"]
             and type(case["prior"]) is bool and case["status"] in (0, 65, 73)
             and (case["status"] != 73 or case["prior"]), "unsafe case specification")
    for group in m["parity"]:
        need(len(group) in (2, 3) and len(set(group)) == len(group)
             and all(k in m["cases"] and m["cases"][k]["status"] == 0
                     and not m["cases"][k]["prior"] for k in group)
             and len({m["cases"][k]["key"] for k in group}) == 1, "invalid identical-input parity group")
    need(set(m["anchors"]).issubset({m["cases"][g[0]]["key"] for g in m["parity"]})
         and all(DIGEST.fullmatch(a["sha256"]) and (a["bytes"] is None or 0 < a["bytes"] <= CASE_LIMIT)
                 for a in m["anchors"].values()), "invalid pinned previous native receipts")
    for k, trials in m["run"].items():
        need(k in m["cases"] and m["cases"][k]["status"] == 0 and not m["cases"][k]["prior"]
             and m["cases"][k]["key"] not in ("immutable-accept-two-live-values", "immutable-control-two-reads")
             and all(LABEL.fullmatch(k + "-" + label) and h in ("", "41", "42", "5a")
                     and isinstance(expected, int) and 0 <= expected <= 255
                     for label, h, expected in trials), "unexpected or oversized application stdin")
    return m


def dir_names(d):
    need(not d.is_symlink() and stat.S_ISDIR(d.lstat().st_mode), "wrong private proof directory")
    return {f.name for f in d.iterdir()}


def verified(repo, capture, phase):
    m = matrix(repo)
    base = load_base(repo)
    expect_capture = {"workers.json", *m["cases"]}
    if phase == "after":
        expect_capture.add("native")
    need(dir_names(capture) == expect_capture, "unexpected proof directory entries")
    worker_table = json.loads(read(capture / "workers.json", 4096))
    need(set(worker_table) == set(m["workers"]), "wrong hosted compiler roles")
    for role, item in m["workers"].items():
        record = worker_table[role]
        binary = read(capture.parent / ("mut-pair-worker-" + role), HOST_LIMIT)
        base.check_static_x64(binary, HOST_LIMIT)
        need(sha(binary) == record["worker_sha256"] and len(binary) == record["worker_bytes"]
             and record["source_sha256"] == item["sha256"] and record["source_bytes"] == item["bytes"],
             "worker identity not backed by captured file")
    outputs, status_totals, sentinels = {}, {"0": 0, "65": 0, "73": 0}, 0
    for key, case in sorted(m["cases"].items()):
        first_name = {"program.elf"} if case["prior"] else set()
        after_name = {"program.elf"} if case["prior"] or case["status"] == 0 else set()
        required = {"fact.json", "input.laju", "compiler.rc", "compiler.stdout", "compiler.stderr"}
        if after_name:
            required.add("output.elf")
        if case["prior"]:
            required.add("before.bin")
        d = capture / key
        need(dir_names(d) == required, "unexpected per-input proof inventory")
        record = json.loads(read(d / "fact.json", 4096))
        note = m["inputs"][case["key"]]
        s = sealed(repo / note["path"], note["sha256"])
        need(s == read(d / "input.laju", CASE_LIMIT) and len(s) == note["bytes"]
             and record["worker_sha256"] == worker_table[case["role"]]["worker_sha256"]
             and record["before_names"] == sorted(first_name) and record["after_names"] == sorted(after_name)
             and read(d / "compiler.rc", 12) == ("%s\n" % case["status"]).encode("ascii")
             and read(d / "compiler.stdout", 1024) == read(d / "compiler.stderr", 1024) == b"",
             "scope, exit status or source proof mismatch")
        if after_name:
            output = read(d / "output.elf", CASE_LIMIT)
            need(record["output_mode"] == 0o600 and record["output_sha256"] == sha(output),
                 "unexpected output mode or digest")
            if case["prior"]:
                need(record["before_id"] == record["after_id"] and record["before_id"] is not None
                     and output == read(d / "before.bin", 256) == base.SENTINEL
                     and case["status"] in (65, 73), "sentinel bytes or file identity changed")
                sentinels += 1
            else:
                base.check_static_x64(output, CASE_LIMIT)
                outputs[key] = output
        else:
            need(record["output_sha256"] is None and record["output_mode"] is None, "unexpected output receipt")
        status_totals[str(case["status"])] += 1
    need(status_totals == {"0": 53, "65": 211, "73": 3} and sentinels == 12, "compile matrix counts changed")
    anchored = set()
    for group in m["parity"]:
        first = outputs[group[0]]
        need(all(first == outputs[k] for k in group), "same-input compile byte parity failure")
        key = m["cases"][group[0]]["key"]
        if key in LEGACY:
            need(len(first) == 132 and sha(first) == LEGACY[key], "legacy public output differs")
        if key in m["anchors"]:
            old = m["anchors"][key]
            need(sha(first) == old["sha256"] and (old["bytes"] is None or len(first) == old["bytes"]),
                 "previous native receipt differs from same source")
            anchored.add(key)
    need(anchored == set(m["anchors"]), "old native artifact evidence incomplete")
    approved = {key: {"sha256": sha(outputs[key]), "bytes": len(outputs[key])} for key in m["run"]}
    runtime = {}
    if phase == "after":
        native = capture / "native"
        need(dir_names(native) == {k + "-" + label for k, trials in m["run"].items()
                                   for label, _, _ in trials}, "unexpected app-run inventory")
        for key, trials in m["run"].items():
            for label, data, status in trials:
                r = native / (key + "-" + label)
                need(dir_names(r) == {"app.sha256", "runtime.rc", "stdin", "stdout", "stderr"}, "unknown app evidence")
                pin = approved[key]["sha256"]
                need(read(r / "app.sha256", 65) == (pin + "\n").encode("ascii")
                     and read(r / "runtime.rc", 12) == ("%s\n" % status).encode("ascii")
                     and read(r / "stdin", 1).hex() == data
                     and read(r / "stdout", 1024) == read(r / "stderr", 1024) == b"",
                     "benign input-dependent app contract failed")
                runtime[key + "-" + label] = {"input_hex": data, "status": status, "artifact_sha256": pin}
        need(len(runtime) == 25, "app-run coverage incomplete")
    return {"phase": phase, "compile_statuses": status_totals, "sentinels": sentinels,
            "byte_parity_groups": len(m["parity"]), "anchored_previous_native": len(anchored), "workers": worker_table, "approved": approved, "runtime": runtime}


def main():
    need(len(sys.argv) == 4 and sys.argv[1] in ("before", "after"), "invalid proof phase")
    print(json.dumps(verified(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[1]), sort_keys=True))


if __name__ == "__main__":
    main()
