"""Read-only case and physical ABI verifier for the immutable shared-record lab."""
import argparse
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

PRIOR_VERIFIER = "3dbc9f6d79deee40f467476fb0d8d47b4a9aa3dd892f8ae8bc8438db13522077"
MATRIX = "018449e29748b730905add18d43f15ee8689b4e486acecac4468413eb9a960bd"
BUILD_PREFIX = "d35f738e4b2a54973a8634ccebe09250e184db8a649b160a167d984b8ef55836"
INPUTS = (("a", b"A", 66), ("b", b"B", 67), ("z", b"Z", 91))
GROUPS = ("direct", "reordered", "build")
SCOPE = "immutable owner-to-one-shared-formal i32 read only; one Linux sandbox worker; not Seed A, Stage 1, release, or benchmark"
BASELINE = {
    "owned-preserve-exit42": (132, "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179"),
    "owned-preserve-return41": (132, "7912cfc9405cb1a1167bff0ba9c1166457576ac395421a779165a687f56a8c52"),
    "owned-preserve-header-pair-helper": (205, "237f4ee97aefaf612b4c647591971ba96ab3b42e102b0ae5f9f20735221dca68"),
    "owned-preserve-scalar-control": (461, "044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844"),
    "owned-preserve-build-comparison-scalar": (461, "044f3bd75dc92d0c39b0bbff50cf2c3507457d2ebe6621a0998c26af810bf844"),
    "owned-nested": (543, "222fc0f6c2c8be1a082eb98635b0e9f7c73f3096a1ba82b2f900463ec7dbc94c"),
    "owned-build": (514, "e5b4ec92611c0a2af30810d20776040cdb13b7c80a05a1ddc33549111bd7faa3"),
}
SAVE = b"\x48\x89\x7d\xf8"     # mov [rbp-8], rdi; not the EDI scalar slot
RELOAD = b"\x48\x8b\x45\xf8"   # mov rax, [rbp-8]
FRAMED = (b"\x55", b"\x48\x89\xe5")
PAD_DOWN = b"\x48\x83\xec\x08"
PAD_UP = b"\x48\x83\xc4\x08"


def need(condition, why):
    if not condition:
        raise ValueError(why)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def previous_verifier(repo):
    in_path = repo / "ci/verify_owned_record_lab.py"
    fd = os.open(in_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        before = os.fstat(f.fileno())
        need(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= 65536, "unapproved verifier file")
        raw = f.read(65537)
        need(len(raw) == before.st_size and sha(raw) == PRIOR_VERIFIER, "reviewed owned verifier drift")
    mod = types.ModuleType("pinned_owned_receipt_primitives")
    exec(compile(raw, str(in_path), "exec"), mod.__dict__)
    return mod


def trusted_file(v, repo, rel):
    if rel == "upstream/stage0-shared-records.laju":
        return v.trusted(repo, rel)
    if re.fullmatch(r"upstream/shared-records/[a-z][a-z0-9-]{1,58}\.(?:laju|json)", rel):
        with v.directory(repo) as root, v.directory("upstream", root) as up, v.directory("shared-records", up) as group:
            return v.read(group, rel.split("/")[-1])
    return v.trusted(repo, rel)


def signed32(raw):
    return int.from_bytes(raw, "little", signed=True)


def frame_bytes(size):
    return b"\x48\x83\xec" + bytes([size])


def raws(segment):
    return tuple(raw for _, raw, _ in segment)


def icode(prog, i):
    need(0 <= i < len(prog), "missing physical adjacent instruction")
    return prog[i][1]


def shape(v, prog, entry, group, source):
    starts = [pc for pc, raw, _ in prog if raw == b"\x55"]
    need(group in GROUPS and len(starts) == 2 and starts[0] == 120
         and starts[0] < starts[1] < entry and entry in {pc for pc, _, _ in prog},
         "borrowed fixture helper/function boundaries changed")
    h0, h1 = starts
    ranges = {start: [p for p in prog if start <= p[0] < end]
              for start, end in ((h0, h1), (h1, entry), (entry, prog[-1][0]+len(prog[-1][1])))}
    main_head = (b"\x48\x89\xe5", frame_bytes(80))
    need(raws(ranges[entry])[:2] == main_head, "application entry lost its aligned owned prologue")
    for h in starts:
        need(raws(ranges[h])[-2:] == (b"\xc9", b"\xc3"), "scoped frame must end with leave and return")
    if group == "build":
        size, fields = v.layout(source, b"Build")
        name = "known_value"
        need(size == 128 and len(fields) == 19 and fields[name] == (68, 4), "authentic Build layout changed")
        owner, borrower = h1, h0
        need(raws(ranges[owner])[:4] == FRAMED+(frame_bytes(80), b"\x89\x7d\xfc"),
             "real Build owner did not spill its scalar separately from its local record")
        expected_calls = [(owner, borrower, False), (entry, owner, False)]
        count = 1
    else:
        size, fields = v.layout(source, b"Pair")
        name = "value"
        offset = 16 if group == "direct" else 0
        need(size == 24 and len(fields) == 4 and fields.get(name) == (offset, 4)
             and fields["other"][1] == 4 and fields["other"][0] != offset,
             "Pair reorder failed to move the selected dynamic field relative to its decoy")
        owner, borrower = entry, h1
        need(raws(ranges[h0])[:4] == FRAMED+(frame_bytes(16), b"\x89\x7d\xfc"),
             "old scalar helper did not use EDI unchanged")
        expected_calls = [(borrower, h0, False), (owner, borrower, True)]
        count = 2
    need(raws(ranges[borrower])[:4] == FRAMED+(frame_bytes(16 if count == 1 else 80), SAVE),
         "full borrowed pointer absent from the callee spill slot")
    width, wanted_field = 4, fields[name][0]
    reserve = -(-size//16)*16
    extent = 80+reserve
    lea = b"\x48\x8d\xbd" + (-extent).to_bytes(4, "little", signed=True)
    load = b"\x8b\x80" + wanted_field.to_bytes(4, "little", signed=True)
    stack_sub = b"\x48\x81\xec" + reserve.to_bytes(4, "little")
    lease = [i for i, p in enumerate(prog) if p[1].startswith(b"\x48\x8d\xbd")]
    reloads = [i for i, p in enumerate(prog) if p[1] == RELOAD]
    saves = [i for i, p in enumerate(prog) if p[1] == SAVE]
    reads = [i for i, p in enumerate(prog) if p[1].startswith(b"\x8b\x80")]
    allocs = [i for i, p in enumerate(prog) if p[1].startswith(b"\x48\x81\xec")]
    located = {pc: f for f, region in ranges.items() for pc, _, _ in region}
    need(len(lease) == len(allocs) == len(saves) == 1
         and len(reloads) == len(reads) == count, "borrow/record instruction multiplicity changed")
    pos, alloc, spill = lease[0], allocs[0], saves[0]
    need(located[prog[pos][0]] == located[prog[alloc][0]] == owner
         and located[prog[spill][0]] == borrower
         and icode(prog, alloc) == stack_sub and icode(prog, pos) == lea and alloc < pos,
         "LEA did not form the installed owner record's full signed RBP address")
    for r, m in zip(reloads, reads):
        need(m == r+1 and located[prog[r][0]] == located[prog[m][0]] == borrower
             and spill < r and icode(prog, m) == load,
             "typed i32 load was not immediately based on the same full incoming pointer")
    writes = v.stores_asm(prog, fields, extent)
    slots = [i for i, p in enumerate(prog) if p[1].startswith((b"\x48\x89\x85",b"\x89\x85",b"\x88\x85"))]
    owner_key = b"= Build {" if group == "build" else b"= Pair {"
    need(source.count(owner_key)==1, "expected one real literal owner")
    owner_order = re.findall(rb"\b([a-z_][a-z_0-9]*):", source.split(owner_key,1)[1].split(b"}",1)[0])
    need([x[0] for x in writes] == ["store"]*len(fields) and len(slots) == len(fields)
         and [x[1] for x in writes] == [x.decode("ascii") for x in owner_order]
         and all(alloc < i < pos and located[prog[i][0]] == owner for i in slots),
         "nominal width-correct stores must all commit in the owner's frame before LEA")
    calls = []
    physical = []
    for i,(pc, raw, _) in enumerate(prog):
        if raw[:1] != b"\xe8":
            continue
        need(len(raw) == 5, "not a signed direct rel32 call")
        dest = pc+5+signed32(raw[1:])
        pad_after = i+1<len(prog) and icode(prog,i+1) == PAD_UP
        pad_before = i>0 and icode(prog,i-1) == PAD_DOWN
        need(pad_after == pad_before, "unbalanced transient call stack alignment")
        calls.append((located[pc],dest,pad_before))
        physical.append((i,pc,dest,pad_before))
    need(calls == expected_calls, "scoped shared/legacy call graph changed")
    reaching = next((p for p in physical if p[2] == borrower),None)
    need(reaching is not None and reaching[0] == pos+1+reaching[3],
         "full-width argument was not consumed by the identified call")
    if count == 2:
        scalar_call = physical[0][0]
        need(reads[0] < scalar_call < reloads[1], "the spill/reload did not survive the nested scalar helper")
        ix = physical[1][0]
        # The armed caller holds an actual saved operand, with a pad and
        # restoration around the call; neither touches the RBP-based owner.
        need(icode(prog, pos-1) == b"\x50" and icode(prog, ix-1) == PAD_DOWN
             and icode(prog,ix+1) == PAD_UP, "caller did not exercise a live operand across the borrowing call")
        locals_in_callee = [raw for _,raw,_ in ranges[borrower] if raw.startswith(b"\x89\x45")]
        need(locals_in_callee == [b"\x89\x45\xf4"], "callee scalar local touched pointer storage")
    return {"record_bytes":size, "field_count":len(fields), "field":name, "offset":wanted_field,
            "width":width, "record_reserve":reserve, "owner_rbp_displacement":-extent,
            "owner_store_count":len(slots), "owner_lea_at":prog[pos][0], "owner_entry":owner,
            "borrower_entry":borrower, "spill_at":prog[spill][0], "spill_rbp_displacement":-8,
            "reloads_at":[prog[i][0] for i in reloads], "loads_at":[prog[i][0] for i in reads],
            "calls":[{"location":pc,"target":dst,"transient_pad":pad} for _,pc,dst,pad in physical],
            "entry":entry, "instruction_count":len(prog)}


def verify(phase, repo, captures, owned_captures):
    v = previous_verifier(repo)
    matrix = trusted_file(v, repo, "upstream/shared-records/cases.json")
    need(sha(matrix)==MATRIX, "exact shared case table changed")
    cases = json.loads(matrix)
    need(len(cases)==39, "shared matrix size changed")
    tool, tool_record = v.trusted_objdump()
    with v.directory(captures) as root, v.directory(owned_captures) as prior:
        workers=json.loads(v.read(root,"workers.json",512))
        prev_workers=json.loads(v.read(prior,"workers.json",512))
        need(set(workers)=={"owned","shared"} and workers["owned"]==prev_workers["owned"]
             and workers["owned"]!=workers["shared"]
             and all(re.fullmatch(r"[0-9a-f]{64}",i) for i in workers.values()),"workers differ from pinned roles")
        need(set(os.listdir(root))==set(cases)|{"workers.json"}|({"native"} if phase=="after" else set()),
             "capture paths differ from the reviewed set")
        summary, same, approved, runtime = {}, {}, {}, {}
        for key, case in cases.items():
            expect = trusted_file(v,repo,case["file"])
            need(len(expect)==case["bytes"] and sha(expect)==case["sha256"],"input bytes changed: "+key)
            status, had = case["status"], case["prior"]
            with v.directory(key,root) as item:
                keys = {"input.laju","compiler.rc","compiler.stdout","compiler.stderr","compiler.sha256",
                        "before-names.json","after-names.json"}
                if had:
                    keys|={"before.bin","before-id.json","after-id.json"}
                if had or status==0:
                    keys.add("output.elf")
                need(set(os.listdir(item))==keys,"unexpected case artifacts: "+key)
                pin=(workers[case["worker"]]+"\n").encode("ascii")
                need(v.read(item,"input.laju")==expect and v.rc(item,"compiler.rc")==status
                     and v.read(item,"compiler.sha256",65)==pin,"wrong compiler/input/status: "+key)
                need(v.read(item,"compiler.stdout",8192)==v.read(item,"compiler.stderr",8192)==b"",
                     "compiler streams were not empty: "+key)
                need(json.loads(v.read(item,"before-names.json",256))==(["program.elf"] if had else [])
                     and json.loads(v.read(item,"after-names.json",256))==(["program.elf"] if had or status==0 else []),
                     "wrong output inventory: "+key)
                if had:
                    need(v.read(item,"before.bin",256)==v.read(item,"output.elf",256)==v.SENTINEL
                         and v.ident(item,"before-id.json")==v.ident(item,"after-id.json"),"sentinel file changed: "+key)
                if status==0:
                    blob = v.read(item,"output.elf",8192)
                    previous_name = case.get("previous_capture")
                    if previous_name:
                        with v.directory(previous_name,prior) as old:
                            need(v.read(old,"input.laju")==expect and v.rc(old,"compiler.rc")==0
                                 and v.read(old,"compiler.sha256",65)==(workers["owned"]+"\n").encode("ascii")
                                 and v.read(old,"output.elf",8192)==blob,"not a byte-identical replay of actual c015 output: "+key)
                        need((len(blob),sha(blob))==BASELINE[previous_name],"match to prior verified actual evidence missing: "+key)
                        same[key]={"old_case":previous_name,"bytes":len(blob),"sha256":sha(blob)}
                    else:
                        group=key.removeprefix("shared-")
                        need(group in GROUPS and key=="shared-"+group,"unapproved program attempted to join native allowlist")
                        if group=="build":
                            prefix=v.trusted(repo,"upstream/stage0.laju")[:606]
                            tail=trusted_file(v,repo,"upstream/shared-records/build-known-value-tail.laju")
                            need(sha(prefix)==BUILD_PREFIX and expect==prefix+tail,"historical Build declaration differs")
                        ip = v.text_entry(blob)
                        witness = shape(v,v.disassemble(tool,item,blob),ip,group,expect)
                        approved[group]={"elf_sha256":sha(blob),"elf_bytes":len(blob),"physical":witness}
            summary[key]={"source_sha256":sha(expect),"source_bytes":len(expect),"status":status,
                          "worker":case["worker"],"prior_file_unchanged":had}
        need(set(approved)==set(GROUPS) and len({v["elf_sha256"] for v in approved.values()})==3,
             "only the three distinct physical ABI fixtures may run")
        need({v["old_case"] for v in same.values()}==set(BASELINE) and len(same)==7,
             "prior baseline coverage incomplete")
        if phase=="after":
            with v.directory("native",root) as runs:
                wanted={g+"-"+n for g in GROUPS for n,_,_ in INPUTS}
                need(set(os.listdir(runs))==wanted,"runtime file inventory mismatch")
                for group in GROUPS:
                    for label,expected,status in INPUTS:
                        key=group+"-"+label
                        with v.directory(key,runs) as item:
                            need(set(os.listdir(item))=={"input","app.sha256","runtime.rc","stdout","stderr"},
                                 "unexpected runtime artifacts")
                            need(v.read(item,"input",2)==expected and v.rc(item,"runtime.rc")==status
                                 and v.read(item,"stdout",8192)==v.read(item,"stderr",8192)==b""
                                 and v.read(item,"app.sha256",65)==(approved[group]["elf_sha256"]+"\n").encode("ascii"),
                                 "wrong actual runtime result: "+key)
                        runtime[key]={"input_hex":expected.hex(),"status":status,"stdout_hex":"","stderr_hex":""}
    return {"phase":phase,"workers":workers,"cases":summary,"legacy":same,"approved":approved,"runtime":runtime,
            "trusted_disassembler":tool_record,"full_source_products_eligible":False,"stage1_gate":"not tested","scope":SCOPE}


def main():
    a=argparse.ArgumentParser()
    a.add_argument("phase",choices=("before","after"))
    for path in ("repo","captures","owned_captures"):
        a.add_argument(path,type=Path)
    x=a.parse_args()
    print(json.dumps(verify(x.phase,x.repo,x.captures,x.owned_captures),sort_keys=True,separators=(",",":")))


if __name__=="__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, struct.error, subprocess.SubprocessError) as ex:
        print("shared-record verifier refused: "+str(ex),file=sys.stderr)
        sys.exit(1)
