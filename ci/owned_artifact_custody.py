"""Linux lab: attest fixed compile captures across a trusted read-only callback.

The caller authenticates the compile baseline, verifies all compile receipts,
and supplies held, trusted work/quota directory fds after sandbox writers
have exited. This is not a disassembler, runtime admission, or an atomic
snapshot guarantee against concurrent privileged writers.
"""

from contextlib import contextmanager
from hashlib import sha256
import os
import stat
from types import MappingProxyType


COMPILE_BASE = "0dd182d912a52f15028564ee416e7e7276270a88"
WORKER = (828232, "71359c47ab62045dd7791875d9257ccdc70661626c290eaab594b69f5ae854ad")
CASES = MappingProxyType({
    "C02": (582, "dde3838b0184db2636227032d5e99df1d06ece7931ff352e4ac5d521c0535ae1"),
    "C04": (407, "52770d24c1f252743cd6d9fe0791a1b3f0a0c1043db32a3975d51740f9cdc1d4"),
    "C06": (407, "e53161bb4eaddb7421ffbeba769b3fe46ce4aecc732da2f4f76c64f005c479c2"),
})


def _require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _identity(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns,
            s.st_ctime_ns, s.st_nlink)


@contextmanager
def _entry(parent_fd, name, *, directory=False, perm=None):
    # Every component is a fixed single basename (or a key in CASES).
    before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    valid_kind = stat.S_ISDIR if directory else stat.S_ISREG
    _require(valid_kind(before.st_mode), "unexpected entry kind")
    if not directory:
        _require(before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == perm,
                 "unexpected file links or permissions")
    identity = _identity(before)
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags | (os.O_DIRECTORY if directory else os.O_NOCTTY), dir_fd=parent_fd)
    try:
        def stable():
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            _require(_identity(os.fstat(fd)) == identity == _identity(named),
                     "held descriptor or named entry changed")
        stable()
        try:
            yield fd
        finally:
            stable()
    finally:
        os.close(fd)


def _bytes(fd, pin):
    length, digest = pin
    _require(os.fstat(fd).st_size == length, "unexpected file length")
    data = bytearray()
    while len(data) < length:
        chunk = os.pread(fd, min(65536, length - len(data)), len(data))
        _require(bool(chunk), "short file")
        data.extend(chunk)
    _require(not os.pread(fd, 1, length) and sha256(data).hexdigest() == digest,
             "file fingerprint differs")
    return bytes(data)


@contextmanager
def _pinned(parent_fd, name, pin, perm):
    with _entry(parent_fd, name, perm=perm) as fd:
        data = _bytes(fd, pin)
        try:
            yield fd, data
        finally:
            _require(_bytes(fd, pin) == data, "file content changed during inspection")


def inspect_case(compile_base, case, work_fd, quota_fd, inspect):
    """Return the callback result only after content and name checks pass.

    inspect(case, captured_fd, immutable_bytes) must use the supplied fd or
    bytes, not reopen a pathname, close the fd, mutate files, or execute them.
    The live output, its capture and mounted worker remain held throughout.
    """
    _require(compile_base == COMPILE_BASE and case in CASES, "unapproved baseline or case")
    pin = CASES[case]
    for fd in (work_fd, quota_fd):
        _require(stat.S_ISDIR(os.fstat(fd).st_mode), "expected trusted directory descriptor")
    with (
        _pinned(work_fd, "helper75-worker-candidate", WORKER, 0o500),
        _entry(work_fd, "owned-mutation-compile-capture", directory=True) as capture,
        _entry(capture, case, directory=True) as per_case,
        _entry(quota_fd, "helper75-out-" + case, directory=True) as live,
        _pinned(live, "program.elf", pin, 0o600) as live_file,
        _pinned(per_case, "output.elf", pin, 0o600) as captured_file,
    ):
        _require(captured_file[1] == live_file[1], "capture differs from live output")
        return inspect(case, captured_file[0], captured_file[1])
