"""Exact read-only ELF metadata contract for the three owned-mutation cases.

Use as a pure callback of owned_artifact_custody.inspect_case, not as a
standalone admission check. Only the exact lengths were observed in the
compile-only CI; the header contract and entry offsets remain predictions
until checked against the pinned bytes.
"""

import struct
from types import MappingProxyType


# ELF gABI header and program header field ordering:
# https://gabi.xinuos.com/elf/02-eheader.html
# https://gabi.xinuos.com/elf/07-pheader.html
# Exact non-buffered, non-literal format comes from the pinned
# upstream/stage0-owned-i32-mutation.laju elf()/compile_standalone() functions
# at lab 0dd182d912a52f15028564ee416e7e7276270a88, rather than a generic ELF policy.
_EHEADER = struct.Struct("<16sHHIQQQIHHHHHH")
_PHEADER = struct.Struct("<IIQQQQQQ")
_IDENT = b"\x7fELF\x02\x01\x01" + bytes(9)
_LOAD_BASE = 0x400000
_PAYLOAD_START = 120

# (Observed bytes in run 50629905320, independent source-modeled entry offset).
_CASES = MappingProxyType({
    "C02": (582, 458),
    "C04": (407, 283),
    "C06": (407, 283),
})


def inspect_envelope(case, _held_fd, data):
    """Check metadata in the immutable copy supplied with the held descriptor.

    A pass establishes one RX segment mapping the entire file, no separate
    data/interpreter/dynamic segments, no section table, no trailing bytes
    outside that segment, and an exact entry within the payload. It does
    not prove that bytes in the mapped payload are instructions or safe to run.
    """
    if type(case) is not str or case not in _CASES:
        raise ValueError("no ELF metadata scope for this case")
    size, entry_offset = _CASES[case]
    if type(data) is not bytes or len(data) != size:
        raise ValueError("ELF size differs from the pinned capture")

    header = _EHEADER.unpack_from(data, 0)
    # e_ident, ET_EXEC, EM_X86_64, EV_CURRENT, e_entry, e_phoff, e_shoff,
    # e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx.
    if header != (_IDENT, 2, 62, 1, _LOAD_BASE + entry_offset, 64, 0,
                  0, 64, 56, 1, 0, 0, 0):
        raise ValueError("ELF header differs from the pinned layout")
    if not (64 + 56 == _PAYLOAD_START <= entry_offset < size):
        raise ValueError("ELF entry lies outside the payload")

    # Fixed offset only, never the input's claimed table offset. PT_LOAD,
    # PF_R|PF_X, p_offset=0, flat virtual/physical base, no BSS or overlay.
    segment = _PHEADER.unpack_from(data, 64)
    if segment != (1, 5, 0, _LOAD_BASE, _LOAD_BASE, size, size, 4096):
        raise ValueError("ELF segment differs from the pinned layout")
    return {"entry_offset": entry_offset, "payload_start": _PAYLOAD_START,
            "payload_end": size}
