"""Private operand grammar; only for the pinned owned-mutation lab reading.

The launcher must authenticate both module objects and acquire Reading from
the exact same held-file reader in-process. This module never opens a file,
starts a process, accepts row JSON, or permits execution. Syntax below is
based on GNU Binutils 2.42 sources, not observed rows from these artifacts.
If the installed trusted decoder prints a different form, reject it.
"""
import re
from types import MappingProxyType, ModuleType


_CASES = MappingProxyType({"C02": (458, 582, 105), "C04": (283, 407, 75),
                           "C06": (283, 407, 75)})
_TOOL = re.compile(r"GNU objdump \(GNU Binutils(?: for Ubuntu)?\) 2\.42")
_SHA = re.compile(r"[0-9a-f]{64}")
_LINE = re.compile(r"([a-z][a-z0-9]{0,7})(?:[ \t]{1,12}([!-~]{1,54}))?")
_HEX = r"(?:0|[1-9a-f][0-9a-f]{0,15})"
_MOVE_IMM = re.compile(r"\$0x(" + _HEX + r"),%(eax|edi|edx)")
_ARITH_IMM = re.compile(r"\$0x(" + _HEX + r"),%(rsp|rax|eax)")
_RBP = r"-0x([1-9a-f][0-9a-f]?)\(%rbp\)"
_STORE = re.compile(r"%(al|eax|rax|edi)," + _RBP)
_LOAD = re.compile(_RBP + r",%eax")
_DEST = re.compile(r"0x([1-9a-f][0-9a-f]{0,2})")
_CONTROL = MappingProxyType({
    "je": (6, "if_eq"), "jne": (6, "if_ne"),
    "jno": (2, "if_no_overflow"), "jbe": (2, "if_unsigned_le"),
    "jmp": (5, "jump"), "call": (5, "call"),
})
# Every entry gives the required physical width, not a re-encoding.
_DIRECT = MappingProxyType({
    ("push", "%rbp"): (1, "push_rbp"), ("push", "%rax"): (1, "push_rax"),
    ("pop", "%rcx"): (1, "pop_rcx"), ("mov", "%rsp,%rbp"): (3, "rbp_from_rsp"),
    ("mov", "%rsp,%rsi"): (3, "rsi_from_rsp"), ("mov", "%eax,%edi"): (2, "edi_from_eax"),
    ("add", "%ecx,%eax"): (2, "eax_add_ecx"), ("test", "%rax,%rax"): (3, "rax_test_self"),
    ("movzbl", "(%rsp),%eax"): (4, "eax_load_u8_rsp"), ("leave", None): (1, "leave"),
    ("ret", None): (1, "ret"), ("syscall", None): (2, "syscall"),
})
_ACC_WIDTH = MappingProxyType({"al": 1, "eax": 4, "rax": 8})


class OperandScopeError(ValueError):
    """Fixed error text; never includes disassembler output."""


def _need(ok, why):
    if not ok:
        raise OperandScopeError(why)


def _signed(u, width):
    _need(0 <= u < (1 << width), "immediate exceeds operand width")
    return u - (1 << width) if u >= (1 << (width - 1)) else u


def _field(disp, width):
    # Overlap with saved RBP, return address, scalar locals and arguments is
    # refused here. The trace checker additionally requires the exact field
    # and width of its owning case and the actual frame at that location.
    return -208 <= disp <= -80 - width and disp % width == 0


def _op(row, entry, first, stop, starts):
    _need(type(row.text) is str and 0 < len(row.text) <= 80, "unknown operand text")
    m = _LINE.fullmatch(row.text)
    _need(m is not None, "unknown lexical form")
    name, operand = m.groups()
    n = row.end - row.start
    exact = _DIRECT.get((name, operand))
    if exact is not None:
        require_width, tag = exact
        _need(n == require_width, "wrong width for fixed operand form")
        return tag, ()
    _need(operand is not None, "missing or unknown operand form")

    if name in _CONTROL:
        require_width, tag = _CONTROL[name]
        target = _DEST.fullmatch(operand)
        _need(n == require_width and target is not None,
              "not a direct numeric branch of the reviewed width")
        dst = int(target[1], 16)  # Raw BFD section starts at file offset zero.
        _need(first <= dst < stop and dst in starts, "branch is not a covered row target")
        if name == "call":
            _need(row.start >= entry and dst == first,
                  "direct call escapes the reviewed helper entry")
        else:
            _need((row.start < entry) == (dst < entry), "branch crosses a function boundary")
            _need(n != 2 or -128 <= dst - row.end <= 127, "short branch exceeds its range")
        return tag, (dst,)

    if name == "mov":
        m = _MOVE_IMM.fullmatch(operand)
        if m is not None:
            u, reg = int(m[1], 16), m[2]
            _need(n == 5, "wrong immediate transfer width")
            v = _signed(u, 32)
            _need(reg == "eax" or (reg == "edi" and v in (0, 101)) or
                  (reg == "edx" and v == 1), "unreviewed immediate register role")
            return reg + "_imm32", (v,)
        m = _STORE.fullmatch(operand)
        if m is not None:
            reg, disp = m[1], -int(m[2], 16)
            if reg == "edi":
                _need(n == 3 and disp == -4, "not the scalar argument spill")
                return "edi_store_rbp", (disp, 4)
            width = _ACC_WIDTH[reg]
            _need((n == 3 and width == 4 and disp == -12) or
                  (n == (7 if width == 8 else 6) and _field(disp, width)),
                  "store escapes the reviewed frame operand forms")
            return "acc_store_rbp", (disp, width)
        m = _LOAD.fullmatch(operand)
        if m is not None:
            disp = -int(m[1], 16)
            _need((n == 3 and disp in (-4, -12)) or (n == 6 and _field(disp, 4)),
                  "load escapes the reviewed frame operand forms")
            return "eax_load_rbp", (disp, 4)

    if name in ("sub", "add", "cmp"):
        m = _ARITH_IMM.fullmatch(operand)
        if m is not None:
            u, reg = int(m[1], 16), m[2]
            if name == "sub" and reg == "rsp":
                _need((n, u) in ((4, 16), (4, 80), (7, 16), (7, 128)),
                      "unreviewed stack reservation")
                return "rsp_sub", (u,)
            if name == "add" and reg == "rsp":
                _need(n == 4 and u == 16, "unreviewed stack release")
                return "rsp_add", (u,)
            if name == "cmp" and reg == "rax":
                v = _signed(u, 64)
                _need(n == 4 and v in (-4, 1), "unreviewed read-result comparator")
                return "rax_cmp_imm", (v,)
            if name == "cmp" and reg == "eax":
                _need(n == 5 and u == 255, "unreviewed terminal status comparator")
                return "eax_cmp_imm", (u,)

    raise OperandScopeError("unsupported mnemonic or operand form")


def audit_reading(reading, held, trace):
    """Return only the trace auditor's summary, never text or normalized rows.

    held and trace are fixed authenticated modules selected by the caller,
    not an authority provided by this function. Even a complete matching
    trace is a read-only finding, not an execution decision.
    """
    _need(type(held) is ModuleType and type(trace) is ModuleType and
          type(reading) is held.Reading, "not the exact in-process reading type")
    _need(type(reading.case) is str and reading.case in _CASES,
          "unknown owned mutation scope")
    entry, end, count = _CASES[reading.case]
    geometry = {"entry_offset": reading.entry_offset, "payload_start": reading.payload_start,
                "payload_end": reading.payload_end}
    _need(all(type(v) is int for v in geometry.values()) and
          (reading.entry_offset, reading.payload_start, reading.payload_end) == (entry, 120, end),
          "wrong held payload geometry")
    _need(type(reading.tool_version) is str and len(reading.tool_version) <= 80 and
          _TOOL.fullmatch(reading.tool_version) and type(reading.tool_sha256) is str and
          len(reading.tool_sha256) == 64 and _SHA.fullmatch(reading.tool_sha256),
          "unsupported GNU operand grammar profile")
    rows = reading.rows
    _need(type(rows) is tuple and len(rows) == count, "wrong held row census")
    pc, starts = 120, set()
    for row in rows:
        _need(type(row) is held.Row and type(row.start) is int and type(row.end) is int and
              row.start == pc and 1 <= row.end - pc <= 15 and row.end <= end,
              "rows do not cover the held payload once")
        starts.add(pc)
        pc = row.end
    _need(pc == end and entry in starts, "incomplete held payload coverage")
    normalized = []
    for row in rows:
        tag, args = _op(row, entry, 120, end, starts)
        normalized.append(trace.SemanticRow(row.start, row.end, tag, args))
    return trace.audit(reading.case, geometry, tuple(normalized))
