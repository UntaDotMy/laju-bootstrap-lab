"""Exact symbolic trace gate for the three owned-record mutation fixtures.

Future input must come from a reviewed, operand-exact classifier of every
coverage-checked row from the same held, pinned file. No JSON input, image
reader, decoder, or execution interface is provided here. Model-derived
rows are tests only: a pass over them is not physical or native evidence.
"""
from typing import NamedTuple
from types import MappingProxyType


class SemanticRow(NamedTuple):
    start: int
    end: int
    op: str
    args: tuple[int, ...]


# ELF geometry observed in lab run 50637576022. Row counts modeled from
# e28d666ff2993f7279891d2c56feb0fea08372f1; not measured by that run.
_GEOMETRY = MappingProxyType({
    "C02": (458, 582, 105), "C04": (283, 407, 75), "C06": (283, 407, 75),
})
_FIRST = 120
_BUILD = (
    ("cursor", 8), ("word_start", 8), ("word_size", 8), ("next", 8),
    ("limit", 8), ("functions", 8), ("stack", 8), ("depth", 8),
    ("bad", 1), ("known_i32", 1), ("known_value", 4), ("parameters", 8),
    ("first_parameter_start", 8), ("first_parameter_size", 8),
    ("second_parameter_start", 8), ("second_parameter_size", 8),
    ("locals", 8), ("mutable_locals", 4), ("buffered_stdio", 1),
)
_BUILD_INIT = (
    ("cursor", 0), ("word_start", 13), ("word_size", 7), ("next", 888),
    ("limit", 900), ("functions", 0), ("stack", 0), ("depth", 0),
    ("bad", 0), ("known_i32", 1), ("parameters", 0),
    ("first_parameter_start", 0), ("first_parameter_size", 0),
    ("second_parameter_start", 0), ("second_parameter_size", 0),
    ("locals", 0), ("mutable_locals", 0), ("buffered_stdio", 0),
)
_PROBE = (("before", 4), ("tag", 1), ("result", 4), ("after", 4))
_REORDER = (("result", 4), ("after", 4), ("tag", 1), ("before", 4))
_CONDITIONAL = frozenset({"if_eq", "if_ne", "if_no_overflow", "if_unsigned_le"})


def _need(ok, why):
    if not ok:
        raise ValueError(why)


def _align(n, alignment):
    return (n + alignment - 1) // alignment * alignment


def _layout(declaration):
    n = 0
    offsets = {}
    for name, width in declaration:
        n = _align(n, width)
        offsets[name] = (n, width)
        n += width
    size = _align(n, max(width for _, width in declaration))
    reserve = _align(size, 16)
    return reserve, {name: (at - 80 - reserve, width)
                     for name, (at, width) in offsets.items()}


class _Model:
    def __init__(self):
        self.pc = _FIRST
        self.rows = []

    def op(self, extent, tag, *args):
        self.rows.append(SemanticRow(self.pc, self.pc + extent, tag, args))
        self.pc += extent

    def set_eax(self, value):
        # Signed canonical i32 for the normalized immediate bit-pattern.
        self.op(5, "eax_imm32", value)

    def exit101(self):
        self.set_eax(60)
        self.op(5, "edi_imm32", 101)
        self.op(2, "syscall")

    def rbp_load(self, disp, width, long):
        self.op(6 if long else 3, "eax_load_rbp", disp, width)

    def rbp_store(self, disp, width, long):
        self.op((7 if width == 8 else 6) if long else 3,
                "acc_store_rbp", disp, width)

    def add(self, rhs):
        self.op(1, "push_rax")
        if rhs[0] == "imm":
            self.set_eax(rhs[1])
        else:
            self.rbp_load(rhs[1], 4, rhs[0] == "field")
        self.op(1, "pop_rcx")
        self.op(2, "eax_add_ecx")
        self.op(2, "if_no_overflow", self.pc + 2 + 12)
        self.exit101()


def _model(case):
    entry, end, total = _GEOMETRY[case]
    p = _Model()
    p.op(1, "push_rbp")
    p.op(3, "rbp_from_rsp")
    p.op(4, "rsp_sub", 80)
    p.op(3, "edi_store_rbp", -4, 4)
    declaration = _BUILD if case == "C02" else _PROBE if case == "C04" else _REORDER
    reserve, f = _layout(declaration)
    p.op(7, "rsp_sub", reserve)

    def load(name):
        p.rbp_load(*f[name], long=True)

    def save(name):
        p.rbp_store(*f[name], long=True)

    if case == "C02":
        active = "known_value"
        p.rbp_load(-4, 4, long=False)
        p.add(("imm", 1))
        save(active)
        for name, value in _BUILD_INIT:
            p.set_eax(value)
            save(name)
        load(active)
        p.add(("arg", -4))
        save(active)
        load(active)
        p.add(("imm", 1))
        save(active)
        load(active)
    else:
        active = "result"
        p.rbp_load(-4, 4, long=False)
        save(active)
        for name, value in (("after", 9), ("tag", 17), ("before", 3)):
            p.set_eax(value)
            save(name)
        load(active)
        p.add(("imm", 7))
        save(active)
        load(active)
        p.add(("field", f["before"][0]))
        save(active)
        load(active)
        p.add(("field", f["after"][0]))
    p.op(1, "leave")
    p.op(1, "ret")
    _need(p.pc == entry, "source model helper extent changed")

    p.op(3, "rbp_from_rsp")
    p.op(4, "rsp_sub", 80)
    p.op(4, "rsp_sub", 16)
    p.set_eax(0)
    p.op(5, "edi_imm32", 0)
    p.op(3, "rsi_from_rsp")
    p.op(5, "edx_imm32", 1)
    p.op(2, "syscall")
    p.op(4, "rax_cmp_imm", -4)
    p.op(6, "if_eq", entry + 11)
    p.op(4, "rax_cmp_imm", 1)
    p.op(6, "if_ne", entry + 60)
    p.op(4, "eax_load_u8_rsp")
    p.op(5, "jump", entry + 79)
    p.op(3, "rax_test_self")
    p.set_eax(-2)
    p.op(6, "if_ne", entry + 79)
    p.set_eax(-1)
    p.op(4, "rsp_add", 16)
    p.rbp_store(-12, 4, long=False)
    p.rbp_load(-12, 4, long=False)
    p.op(2, "edi_from_eax")
    p.op(5, "call", _FIRST)
    p.op(5, "eax_cmp_imm", 255)
    p.op(2, "if_unsigned_le", entry + 115)
    p.exit101()
    p.op(2, "edi_from_eax")
    p.set_eax(60)
    p.op(2, "syscall")
    _need(p.pc == end and len(p.rows) == total, "source model program extent changed")
    return tuple(p.rows)


def _closed_graph(rows, entry):
    by = {r.start: r for r in rows}
    calls = [r for r in rows if r.op == "call"]
    returns = [r for r in rows if r.op == "ret"]
    syscalls = {r.start for r in rows if r.op == "syscall"}
    _need(len(calls) == len(returns) == 1 and calls[0].start == entry + 91
          and calls[0].args == (_FIRST,) and returns[0].end == entry,
          "source model call/return ownership changed")
    _need(len(syscalls) == 6 and
          {pc for pc in syscalls if pc >= entry} == {entry + 29, entry + 113, entry + 122},
          "source model external effect sites changed")
    # Keep the continuation on the single reviewed call; the helper has no
    # private entry or jumps across the boundary. Explore both branch edges,
    # not just the edges taken by a typical byte or a non-overflowing sum.
    seen, back, pending = set(), set(), [entry]
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        row = by[pc]
        if row.op in _CONDITIONAL:
            targets = (row.end, row.args[0])
        elif row.op in ("jump", "call"):
            targets = row.args
        elif row.op == "ret":
            targets = (calls[0].end,)
        elif row.op == "syscall" and row.start != entry + 29:
            targets = ()
        else:
            targets = (row.end,)
        for target in targets:
            _need(target in by, "source model edge misses an instruction boundary")
            if row.op not in ("call", "ret"):
                _need((pc < entry) == (target < entry), "source model edge escapes its routine")
                if target <= pc:
                    back.add((pc, target))
            pending.append(target)
    _need(seen == set(by) and back == {(entry + 35, entry + 11)},
          "source model graph has an orphan or new loop")
    return len(syscalls)


def audit(case, geometry, rows):
    """Check all rows; do not call with self-authored rows as CI evidence.

    Operation tags name exact normalized register roles, width/signedness,
    stack effects and branch conditions; no generic or unknown operation is
    accepted. The external classifier must reject extra prefixes/operand
    effects and establish each tag using the raw coverage-checked row,
    never replay this module's expected sequence. This gate on its own
    neither authenticates the held capture nor licenses any app run.
    """
    _need(type(case) is str and case in _GEOMETRY, "unknown semantic scope")
    entry, end, total = _GEOMETRY[case]
    _need(type(geometry) is dict and set(geometry) == {
              "entry_offset", "payload_start", "payload_end"}
          and all(type(n) is int for n in geometry.values())
          and (geometry["entry_offset"], geometry["payload_start"],
               geometry["payload_end"]) == (entry, _FIRST, end), "wrong exact envelope")
    _need(type(rows) is tuple and len(rows) == total, "wrong semantic row census")
    expected = _model(case)
    for actual, wanted in zip(rows, expected):
        _need(type(actual) is SemanticRow and type(actual.start) is int
              and type(actual.end) is int and type(actual.op) is str
              and type(actual.args) is tuple and len(actual.args) <= 2
              and all(type(x) is int for x in actual.args) and actual == wanted,
              "semantic row mismatch at file offset " + str(wanted.start))
    sites = _closed_graph(rows, entry)
    return {"semantic_rows": total, "direct_calls": 1, "syscall_sites": sites,
            "input_sites": 1, "exit_sites": sites - 1}
