"""Read-only checker for exact compile-only captures, not an app admission."""

import hashlib
import json
import stat


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def verify_capture(repo, work, quota, table, records, proof, base):
    capture = work / "owned-mutation-compile-capture"
    need(proof.names(capture) == set(table["cases"]), "unexpected capture inventory")
    parity, outputs = {}, {}
    for key, cs in table["cases"].items():
        case = capture / key
        live = quota / ("helper75-out-" + key)
        status, prior = cs["status"], cs["prior"]
        before = ["program.elf"] if prior else []
        after = ["program.elf"] if prior or status == 0 else []
        names = {"fact.json", "input.laju", "compiler.rc", "compiler.stdout", "compiler.stderr"}
        if prior:
            names.add("before.bin")
        if after:
            names.add("output.elf")
        need(proof.names(case) == names and proof.names(live) == set(after), "wrong files for " + key)
        meta = json.loads(proof.read(case / "fact.json", 4096))
        need(set(meta) == {"worker_sha256", "before_names", "after_names", "before_id", "after_id", "output_mode", "output_sha256"}
             and meta["worker_sha256"] == records[cs["role"]]["worker_sha256"] and
             meta["before_names"] == before and meta["after_names"] == after and
             proof.read(case / "compiler.rc", 8) == (str(status) + "\n").encode("ascii") and
             proof.read(case / "compiler.stdout", 1024) == proof.read(case / "compiler.stderr", 1024) == b"" and
             proof.read(case / "input.laju", 65536) == proof.exact_source(repo, table["inputs"][cs["key"]]),
             "wrong compiler, source or status for " + key)
        if after:
            out = proof.read(case / "output.elf", 65536)
            live_out, live_stat = base.small_read(live / "program.elf", 65536)
            sha = hashlib.sha256(out).hexdigest()
            need(out == live_out and sha == meta["output_sha256"] and
                 stat.S_IMODE(live_stat.st_mode) == meta["output_mode"] == 0o600, "output facts changed for " + key)
            if prior:
                need(out == proof.read(case / "before.bin", 256) == base.SENTINEL and
                     meta["before_id"] == meta["after_id"] == base.identity(live_stat), "existing sentinel changed")
            else:
                need(meta["before_id"] is None and meta["after_id"] is None, "unexpected prior file")
                base.check_static_x64(out, 65536)
                outputs[key] = {"bytes": len(out), "sha256": sha}
                if cs["key"] in table["historical_parity"]:
                    need(outputs[key] == table["historical_parity"][cs["key"]], "historical parity fingerprint changed")
                    parity.setdefault(cs["key"], {})[cs["role"]] = out
        else:
            need(all(meta[k] is None for k in ("before_id", "after_id", "output_mode", "output_sha256")), "unwanted output facts")
    need(set(parity) == set(table["historical_parity"]) and len(outputs) == 9, "incomplete parity")
    need(all(set(g) == {"old", "candidate"} and g["old"] == g["candidate"] for g in parity.values()), "raw byte parity differs")
    return {"compile_statuses": {"0": 9, "65": 9, "73": 1}, "sentinels": 2,
            "byte_parity_groups": 3, "outputs": outputs, "application_runs": 0}

