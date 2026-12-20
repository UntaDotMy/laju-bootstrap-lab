"""Independent read-only capture and physical verification of the fixed first-leaf lab."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import sys
import types

PARENT = "9face91de610ab915013b470f5d1939f49407b55"
PARENT_TREE = "10524fa399e09e2162cb6e8383ec7d9263ab981d"
MATRIX_SHA = "c682df88e0d7851e5b67cd921163555a715a4b796d0bafd8ed32b39f3db8a22e"
PRIOR_VERIFY = "0818c225e76eb768d0ba7324209003d89123a7569c8430cd14d122c98ed352bd"
PRIOR_DRIVER = "9ef6e94dcb46aa6fcf173704b864b53f1f6820efa8ecb2a9bbc9bb97740a0394"
SLICE_VERIFY = "1ffef6a5789a44e373e7a8e6549e2c96b992ccd09562766ee1b372322788ee6f"
MATRIX = "upstream/literal-leaf75/cases.json"
CANDIDATE = "upstream/stage0-helper75-checked-literal-leaf.laju"
WORKER_SHA = "e7060d7b37e715bfbfd5542c027c1cb069636abfbd3bdb2bd426a47e203b65fb"
CASE_LIMIT, HOST_LIMIT, PHYSICAL_LIMIT = 65536, 8 * 1024 * 1024, 8192
LABEL = re.compile(r"[a-z][a-z0-9-]{1,59}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
SOURCE = re.compile(r"upstream/(?:helper(?:65|75)/[a-z][a-z0-9-]+|"
                    r"(?:checked-slice|literal-leaf75)/[a-z][a-z0-9-]+|leading-records/header-pair-helper|"
                    r"stage0(?:-helper65-extra|-helper75-prior|-helper75-extra|-helper75-checked-literal-leaf)?|"
                    r"exit42|return41)\.laju\Z")
TOTALS = {"0": 32, "65": 51, "73": 3}
TRIALS = (
    ("a", "41"), ("b", "42"), ("z", "5a"), ("eof", ""),
)
PHYSICAL = {
    "decoded-payload": (0, 0, "direct", ("eof",)),
    "empty-payload": (0, 0, "direct", ("eof",)),
    "one-byte-index": (65, 0, "direct", ("a", "b", "z", "eof")),
    "one-byte-nested-index": (65, 1, "nested", ("a", "b", "z", "eof")),
    "accept-literal-leaf-64-scalar-75": (65, 0, "buffered-75", ("a", "b", "z", "eof")),
}
# Verified hosted run 50597881763, normalized scalar output receipts.
ARCHIVED = {
    "exit42": "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179",
    "return41": "7912cfc9405cb1a1167bff0ba9c1166457576ac395421a779165a687f56a8c52",
    "leading-records": "237f4ee97aefaf612b4c647591971ba96ab3b42e102b0ae5f9f20735221dca68",
    "accept-sixty-four-buffered": "a34a7013de84f30ab81968ea9d3456bf303f184a17a80a90bb1fb1418bf9143c",
    "accept-sixty-five-legacy-and-extra-lookups": "0e36222d02255795bef2790c780d87cc67c676b589c9b3e9fdc62e7da914f60c",
    "accept-seventy-five-buffered": "992db846050b463ac5b6e8c5ea918bfd137b6cc1268c8f2dda1aa3af9967835a",
    "accept-seventy-five-mixed-one-byte": "8b3a9787543e1ebd71799014933f1029d8ca0bfc77dc5320633c7fa63353bf09",
    "accept-seventy-five-record-and-main-locals": "4ef87364442041a5b08dd9f27572ae564e57e9afd7aeff3fd2f84ba52ba5c9db",
}
ARCHIVED_SLICE = {
    "decoded-payload": (284, "a31272f50270518656934e189ae6844a5abce740b4c2f46b96a4e2011569b71c"),
    "empty-payload": (281, "cb3da957ad9a8ce6b3f58f8a3f576f3d93cc50cf81798962c4192505c1fe09f1"),
}


def need(ok, why):
    if not ok:
        raise RuntimeError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum, "invalid capture file")
        data = f.read(maximum + 1)
        after = os.fstat(f.fileno())
        fields = ("st_dev", "st_ino", "st_mtime_ns", "st_ctime_ns", "st_size", "st_mode")
        need(len(data) == before.st_size and all(getattr(before, a) == getattr(after, a) for a in fields),
             "unstable capture file")
        return data


def sealed(path, digest, limit=CASE_LIMIT):
    data = read(path, limit)
    need(sha(data) == digest, "exact reviewed input changed: " + path.name)
    return data


def load(path, digest, name):
    text = sealed(path, digest)
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(text, str(path), "exec"), module.__dict__)
    return module


def inherited(repo):
    old = load(repo / "ci/verify_helper75_lab.py", PRIOR_VERIFY, "leaf75_previous_verifier")
    return old, old.load_base(repo)


def launcher(repo):
    return load(repo / "ci/helper75_lab.py", PRIOR_DRIVER, "leaf75_previous_driver")


def exact_source(repo, spec):
    data = sealed(repo / spec["path"], spec["sha256"])
    need(len(data) == spec["bytes"], "wrong pinned source length")
    return data


def matrix(repo, old, scope):
    m = json.loads(sealed(repo / MATRIX, MATRIX_SHA))
    prior = old.matrix(repo)
    roles = m["workers"]
    need(m["schema"] == "stage0-literal-leaf75-lab-v1" and set(roles) == {"prior", "reference", "extra", "literal"}
         and all(roles[k] == v for k, v in prior["workers"].items())
         and roles["literal"] == {"path": CANDIDATE, "bytes": 63881, "sha256": WORKER_SHA}
         and len(m["cases"]) == 86 and len(m["inputs"]) == 37 and len(m["parity"]) == 10,
         "fixed matrix or exact prior-worker custody changed")
    for i in [*roles.values(), *m["inputs"].values()]:
        need(SOURCE.fullmatch(i["path"]) and SHA.fullmatch(i["sha256"])
             and 0 < i["bytes"] <= CASE_LIMIT, "unsafe source pin")
    for k, c in m["cases"].items():
        need(LABEL.fullmatch(k) and c["key"] in m["inputs"] and c["role"] in roles and type(c["prior"]) is bool
             and type(c["status"]) is int and c["status"] in (0, 65, 73) and (c["status"] != 73 or c["prior"]),
             "bad compile case")
    for group in m["parity"]:
        need(2 <= len(group) <= 4 and len(set(group)) == len(group)
             and all(m["cases"][k]["status"] == 0 and not m["cases"][k]["prior"] for k in group)
             and len({m["cases"][k]["key"] for k in group}) == 1, "bad byte-parity group")
    want = {}
    for k, (subtract, add, _, tags) in PHYSICAL.items():
        key = "literal-" + k
        need(m["cases"][key] == {"role": "literal", "key": k, "status": 0, "prior": False}, "unapproved app candidate")
        literal = scope.literal(exact_source(repo, m["inputs"][k]))
        expected = []
        for trial, h in TRIALS:
            if trial not in tags:
                continue
            index = (int(h, 16) if h else -1) - subtract
            value = literal[index] + add if 0 <= index < len(literal) else 101
            expected.append([trial, h, value])
        want[key] = expected
    need(want == m["run"] and sum(map(len, want.values())) == 14, "changed independent input/output census")
    return m


def add_inventory(m):
    names = {".github/workflows/literal-leaf75-lab.yml", "ci/literal_leaf75_lab.py",
             "ci/verify_literal_leaf75_lab.py", MATRIX, CANDIDATE, "upstream/literal-leaf75/README.md"}
    names.update(i["path"] for i in m["inputs"].values() if i["path"].startswith("upstream/literal-leaf75/"))
    need(len(names) == 16, "wrong additive path census")
    return names


def checked_base_tree(repo, rev, base, m):
    commit = base.demand(["/usr/bin/git", "-C", str(repo), "cat-file", "commit", rev], repo)
    lines = commit.split(b"\n\n", 1)[0].splitlines()
    need([x for x in lines if x.startswith(b"parent ")] == [("parent " + PARENT).encode("ascii")],
         "experiment event is not one additive child of the verified baseline")
    data = base.demand(["/usr/bin/git", "-C", str(repo), "ls-tree", "-rz", "--full-tree", rev], repo,
                       caps=131072, seconds=15)
    fixed = add_inventory(m)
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


def text_geometry(raw, buffered):
    need(120 < len(raw) <= PHYSICAL_LIMIT, "physical app outside fixed scope")
    kind, mach, version = struct.unpack_from("<HHI", raw, 16)
    entry, phoff, shoff = struct.unpack_from("<QQQ", raw, 24)
    eh, ents, num, shents, shnum, shstr = struct.unpack_from("<HHHHHH", raw, 52)
    end = len(raw) - 112 if buffered else len(raw)
    need((kind, mach, version, shoff, eh, ents, num, shents, shnum, shstr)
         == (2, 62, 1, 0, 64, 56, 2 if buffered else 1, 0, 0, 0)
         and phoff == (end if buffered else 64)
         and 120 <= entry - 0x400000 < end, "malformed scoped executable layout")
    rx = struct.unpack_from("<IIQQQQQQ", raw, phoff)
    need(rx == (1, 5, 0, 0x400000, 0x400000, len(raw), len(raw), 4096), "not the fixed immutable RX load")
    if buffered:
        rw = struct.unpack_from("<IIQQQQQQ", raw, phoff + 56)
        need(raw[64:120] == bytes(56) and rw == (1, 6, 0, 0x800000, 0x800000, 0, 16384, 4096),
             "not the fixed non-executable buffered range")
    return entry - 0x400000, end


def disassemble(v, tool, directory, raw, scope, end):
    _, start, stop, _ = scope
    need(120 < start <= stop < end, "inline data outside physical text")
    with v.directory(directory) as item:
        fd = os.open("output.elf", v.F, dir_fd=item)
        try:
            need(v.bytes_fd(fd, PHYSICAL_LIMIT) == raw, "wrong physical input")
            result = []
            for first, last in ((120, start), (stop, end)):
                r = subprocess.run([tool, "-D", "-w", "-z", "-b", "binary", "-m", "i386:x86-64",
                                    "--start-address="+str(first), "--stop-address="+str(last),
                                    "--", f"/proc/self/fd/{fd}"], cwd="/", env=v.TCENV, pass_fds=(fd,),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   timeout=9, check=True)
                need(not r.stderr and len(r.stdout) <= 1048576, "unbounded disassembly evidence")
                next_offset = first
                for line in r.stdout.decode("ascii").splitlines():
                    if not re.match(r"^\s+[0-9a-f]+:", line):
                        continue
                    row = re.fullmatch(r"\s*([0-9a-f]+):[ \t]+((?:[0-9a-f]{2} *)+)\t+(.+?)\s*", line)
                    need(row is not None, "malformed instruction receipt")
                    pos, octets = int(row[1], 16), bytes.fromhex(row[2])
                    need(pos == next_offset and 1 <= len(octets) <= 15 and pos + len(octets) <= last
                         and octets == raw[pos:pos + len(octets)] and "(bad)" not in row[3] and ".byte" not in row[3],
                         "undecoded or overlapping instruction")
                    result.append((pos, octets))
                    next_offset += len(octets)
                need(next_offset == last, "unchecked text bytes")
            need(v.bytes_fd(fd, PHYSICAL_LIMIT) == raw, "physical evidence changed")
            return result
        finally:
            os.close(fd)


def physical(scope, v, objdump, source, raw, directory, name):
    subtract, _, kind, _ = PHYSICAL[name]
    entry, end = text_geometry(raw, kind == "buffered-75")
    literal = scope.literal(source)
    sites = scope.inline(raw[:end], 120, literal)
    skip, start, stop, lea = sites
    code = disassemble(v, objdump, directory, raw, sites, end)
    index = {p: i for i, (p, _) in enumerate(code)}
    need(len(code) == len(index) and all(p in index for p in (entry, skip, stop, lea))
         and all(not start <= p < stop for p in index), "text overlaps verified literal")
    def at(i):
        need(0 <= i < len(code), "missing expected instruction")
        return code[i][1]
    def pos(i):
        need(0 <= i < len(code), "missing expected instruction offset")
        return code[i][0]
    def target(i):
        op = at(i)
        need(len(op) == 5 and op[:1] == b"\xe8", "missing actual direct call")
        x = pos(i) + 5 + scope.signed(op[1:])
        need(x in index, "direct call does not name a decoded boundary")
        return x
    def real_read(first, last):
        ops = tuple(op for p, op in code if first <= p < last)
        want = (b"\x31\xc0", b"\x31\xff", b"\xbe\0\x10\x80\0", b"\xba\0\x10\0\0", b"\x0f\x05") if kind == "buffered-75" else (
            b"\xb8\0\0\0\0", b"\xbf\0\0\0\0", b"\x48\x89\xe6", b"\xba\x01\0\0\0", b"\x0f\x05")
        need(sum(ops[j:j+5] == want for j in range(len(ops))) == 1, "no actual scoped fd-0 read")
    def has_sub65(first, last):
        ops = tuple(op for p, op in code if first <= p < last)
        want = (b"\xb8\x41\0\0\0", b"\x59", b"\x29\xc1", b"\x89\xc8")
        need(sum(ops[i:i+4] == want for i in range(len(ops))) == 1, "no exact i32 index difference")
    # Same scoped ABI as the older checked-slice verifier, with physical
    # ownership retained for additional normal helpers and buffered main.
    s, i = index[skip], index[lea]
    n = len(literal)
    need(at(s) == b"\xe9" + n.to_bytes(4, "little") and pos(s+1) == stop
         and at(i-1) == b"\x89\xc2" and at(i)[:3] == b"\x48\x8d\x3d" and len(at(i)) == 7
         and pos(i)+7+scope.signed(at(i)[3:]) == start and at(i+1) == b"\xbe" + n.to_bytes(4, "little"),
         "actual caller did not pass the decoded owner, count and signed index")
    typed = i + 2
    if kind == "nested":
        need(at(s-1) == b"\x50" and at(i+2) == scope.DOWN and at(i+4) == scope.UP,
             "missing stack alignment around typed call with live outer operand")
        typed += 1
    leaf = target(typed)
    need(120 <= leaf < entry, "typed call did not target a prior helper")
    k = index[leaf]
    want = (b"\x85\xd2", None, b"\x48\x63\xd2", b"\x48\x39\xf2", None, b"\x48\x01\xd7",
            None, b"\x0f\xb6\x07", b"\xc3", b"\xb8\x3c\0\0\0", b"\xbf\x65\0\0\0", b"\x0f\x05")
    for q, op in enumerate(want):
        if op is not None:
            need(at(k+q) == op, "wrong checked load or common trap")
    trap = pos(k+9)
    for q, op in ((1, 0x78), (4, 0x73), (6, 0x72)):
        j = at(k+q)
        need(len(j) == 2 and j[0] == op and pos(k+q)+2+scope.signed(j[1:]) == trap,
             "signed/extent/carry guard does not reach the common trap before the byte load")
    leaf_end = pos(k+11) + len(at(k+11))
    calls = [i for i, (_, op) in enumerate(code) if len(op) == 5 and op[:1] == b"\xe8"]
    if kind == "direct":
        need(leaf == 120 and leaf_end == entry == skip and calls == [typed], "wrong direct entry or call graph")
        real_read(stop, pos(i-1))
        if subtract:
            has_sub65(stop, pos(i-1))
    elif kind == "nested":
        need(120 < leaf < leaf_end == entry <= skip and len(calls) == 2 and calls[1] == typed,
             "wrong nested scalar-to-typed call graph")
        inner = calls[0]
        need(stop <= pos(inner-1) < pos(inner) < pos(i-1) and target(inner) == 120
             and at(inner-1) == scope.DOWN and at(inner+1) == scope.UP and inner+2 == i-1,
             "index is not returned by the real prior scalar helper")
        real_read(stop, pos(inner))
        has_sub65(120, leaf)
    else:
        # Recover the ordinary source-shaped helper boundaries without
        # treating arbitrary byte matches as code or executing the artifacts.
        def scalar_literal(p, value):
            need(p in index, "missing scalar helper boundary")
            j = index[p]
            want_row = (b"\x55", b"\x48\x89\xe5", b"\xb8"+value.to_bytes(4,"little"), b"\x5d", b"\xc3")
            need(tuple(at(j+t) for t in range(5)) == want_row, "wrong fixed ordinary helper")
            return pos(j+4) + 1
        p = 120
        for n in range(1, 64):
            p = scalar_literal(p, n)
        need(p == leaf and leaf_end <= skip < pos(typed) < entry, "true low row #64 not used")
        h65 = leaf_end
        need(h65 in index and at(index[h65]) == b"\x55" and at(index[h65]+1) == b"\x48\x89\xe5"
             and at(index[h65]+3) == b"\x89\x7d\xfc" and at(i-2) == b"\x8b\x45\xfc"
             and at(typed+1) == b"\xc9" and at(typed+2) == b"\xc3", "wrong #65 typed caller or index home")
        p = pos(typed+2) + 1
        h69 = None
        for n in range(66, 75):
            if n == 69:
                h69 = p
            p = scalar_literal(p, n)
        h75 = p
        need(h75 in index and h69 is not None and at(index[h75]) == b"\x55"
             and [target(j) for j in calls] == [leaf, h65, h69, h75]
             and pos(calls[0]) < h75 <= pos(calls[1]) < pos(calls[2]) < entry <= pos(calls[3]),
             "wrong full-width mapped calls between #64/#65/#69/#75 and main")
        real_read(entry, pos(calls[3]))
        has_sub65(entry, pos(calls[3]))
    return {"entry": entry, "text_end": end, "leaf": leaf, "literal_start": start, "literal_end": stop,
            "literal_hex": literal.hex(), "typed_call": pos(typed), "guard_offsets": [pos(k+x) for x in (1,4,6)],
            "byte_read": pos(k+7), "trap": trap, "buffered": kind == "buffered-75",
            "direct_edges": [[pos(j), target(j)] for j in calls]}


def names(path):
    need(not path.is_symlink() and stat.S_ISDIR(path.lstat().st_mode), "not a private capture directory")
    return {x.name for x in path.iterdir()}


def verify(repo, capture, phase):
    old, base = inherited(repo)
    scope = load(repo / "ci/verify_checked_slice_lab.py", SLICE_VERIFY, "leaf75_previous_slice")
    m = matrix(repo, old, scope)
    required = {"workers.json", *m["cases"]}
    if phase == "after":
        required.add("native")
    need(names(capture) == required, "unexpected capture contents")
    workers = json.loads(read(capture / "workers.json", 8192))
    need(set(workers) == set(m["workers"]), "wrong worker inventory")
    olddriver = launcher(repo)
    fixed_tool = base.known(repo / "bridge/translate.py", base.PINS["bridge/translate.py"])
    for role, spec in m["workers"].items():
        exact_source(repo, spec)
        fact = workers[role]
        binary = read(capture.parent / ("helper75-worker-" + role), HOST_LIMIT)
        base.check_static_x64(binary, HOST_LIMIT)
        translation = read(capture.parent / "quota" / ("helper75-build-out-" + role) / "stage0.c", HOST_LIMIT)
        need(sha(binary) == fact["worker_sha256"] and len(binary) == fact["worker_bytes"]
             and bool(translation) and sha(translation) == fact["translation_sha256"]
             and len(translation) == fact["translation_bytes"] and spec["sha256"] == fact["source_sha256"]
             and spec["bytes"] == fact["source_bytes"]
             and sha(olddriver.relay(base, fixed_tool, spec)) == fact["single_pin_translator_sha256"],
             "worker, bounds or exact gate identity not backed by capture")
    need(len({v["worker_sha256"] for v in workers.values()}) == 4
         and len({v["translation_sha256"] for v in workers.values()}) == 4 and len(
             {v["single_pin_translator_sha256"] for v in workers.values()}) == 4, "worker identities not distinct")
    outputs, sentinels = {}, 0
    totals = {"0": 0, "65": 0, "73": 0}
    for key, spec in sorted(m["cases"].items()):
        d = capture / key
        had, rc = spec["prior"], spec["status"]
        before, after = (["program.elf"] if had else []), (["program.elf"] if had or rc == 0 else [])
        inventory = {"fact.json", "input.laju", "compiler.rc", "compiler.stdout", "compiler.stderr"}
        if had:
            inventory.add("before.bin")
        if after:
            inventory.add("output.elf")
        live = capture.parent / "quota" / ("helper75-out-" + key)
        need(names(d) == inventory and names(live) == set(after), "unexpected compiler capture or live output inventory")
        fact = json.loads(read(d / "fact.json", 4096))
        x = exact_source(repo, m["inputs"][spec["key"]])
        need(read(d / "input.laju", CASE_LIMIT) == x and fact["worker_sha256"] == workers[spec["role"]]["worker_sha256"]
             and fact["before_names"] == before and fact["after_names"] == after
             and read(d / "compiler.rc", 8) == (str(rc) + "\n").encode()
             and read(d / "compiler.stdout", 1024) == read(d / "compiler.stderr", 1024) == b"",
             "source, compiler status, stream or mount custody mismatch")
        if after:
            out = read(d / "output.elf", CASE_LIMIT)
            living, state = base.small_read(live / "program.elf", CASE_LIMIT)
            need(living == out and fact["output_sha256"] == sha(out)
                 and stat.S_IMODE(state.st_mode) == fact["output_mode"] == 0o600, "wrong exclusive output digest/mode")
            if had:
                need(rc in (65, 73) and out == read(d / "before.bin", 256) == base.SENTINEL
                     and fact["before_id"] == fact["after_id"] == base.identity(state),
                     "existing sentinel overwritten, replaced or touched")
                sentinels += 1
            else:
                need(fact["before_id"] is None and fact["after_id"] is None, "unexpected prior identity")
                base.check_static_x64(out, CASE_LIMIT)
                outputs[key] = out
        else:
            need(all(fact[f] is None for f in ("before_id", "after_id", "output_mode", "output_sha256")),
                 "refusal has an unexpected output receipt")
        totals[str(rc)] += 1
    need(totals == TOTALS and sentinels == 5, "fixed compile outcome census changed")
    archives = {}
    for group in m["parity"]:
        first = outputs[group[0]]
        need(all(first == outputs[k] for k in group), "same-input binary parity failure")
        k = m["cases"][group[0]]["key"]
        if k in ARCHIVED:
            need(sha(first) == ARCHIVED[k], "archived scalar image changed: " + k)
            archives[k] = sha(first)
    need(archives == ARCHIVED, "missing archived scalar parity proof")
    _, primitives = scope.helpers(repo)
    objdump, tool = primitives.trusted_objdump()
    approved = {}
    for key in m["run"]:
        name = m["cases"][key]["key"]
        out = outputs[key]
        if name in ARCHIVED_SLICE:
            need((len(out), sha(out)) == ARCHIVED_SLICE[name], "archived literal-slice canary changed")
        source = exact_source(repo, m["inputs"][name])
        geometry = physical(scope, primitives, objdump, source, out, capture / key, name)
        approved[key] = {"sha256": sha(out), "bytes": len(out), "physical": geometry}
    need(len(approved) == len({r["sha256"] for r in approved.values()}) == 5, "non-specific app approvals")
    runtime = {}
    if phase == "after":
        root = capture / "native"
        need(names(root) == {key + "-" + trial for key, rows in m["run"].items() for trial, _, _ in rows},
             "run set expanded or incomplete")
        for key, rows in m["run"].items():
            pin = approved[key]["sha256"]
            for tag, h, wanted in rows:
                n = key + "-" + tag
                r = root / n
                need(names(r) == {"app.sha256", "runtime.rc", "stdin", "stdout", "stderr"}
                     and read(r / "app.sha256", 65) == (pin + "\n").encode()
                     and read(r / "runtime.rc", 8) == (str(wanted) + "\n").encode()
                     and read(r / "stdin", 1).hex() == h
                     and read(r / "stdout", 1024) == read(r / "stderr", 1024) == b"",
                     "actual one-byte/EOF outcome or image identity changed")
                runtime[n] = {"input_hex": h, "status": wanted, "artifact_sha256": pin}
        need(len(runtime) == 14, "incorrect native census")
    return {"phase": phase, "workers": workers, "compile_statuses": totals, "sentinels": sentinels,
            "archived_scalar_hashes": archives, "byte_parity_groups": len(m["parity"]), "approved": approved,
            "runtime": runtime, "disassembler": tool, "actual_peek": False, "stage1": "not tested"}


def main():
    need(len(sys.argv) == 4 and sys.argv[1] in ("before", "after"), "invalid verification phase")
    print(json.dumps(verify(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[1]), sort_keys=True))


if __name__ == "__main__":
    main()
