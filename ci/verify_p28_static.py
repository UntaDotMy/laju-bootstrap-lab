"""Read-only verifier for one 264-byte lab ELF. This module never launches an app.

The caller must pin this module and the prior held-reader/custody modules,
check compiler provenance, and keep the live output, its immutable capture
and their names held and pinned throughout audit_held_observation(). No CLI.
"""
import hashlib
import os
import stat
import signal
import subprocess
import time
import struct

SHA256 = "c2b0466e290c0a4862a3253224c6bc669f62e972951686ee9aeb99fa4f578079"
SIZE = 264
ENTRY = 136
START = 120
DECODER = "/usr/bin/x86_64-linux-gnu-objdump"
TOOL_RECORD = ("GNU objdump (GNU Binutils for Ubuntu) 2.42",
               "d7b5d43b2cf4578dfbadf908379ed01ad62af37b3e10f9a73382ef16b8488057")
# Source-derived AT&T oracle, raw BFD file offsets. These are expected
# observations, not synthetic observations to pass to inspect_held().
_SPEC = """
78 xor %eax,%eax
7a cmp $0x30,%dil
7e jb 0x87
80 cmp $0x39,%dil
84 setbe %al
87 ret
88 sub $0x10,%rsp
8c mov $0x0,%eax
91 mov $0x0,%edi
96 mov %rsp,%rsi
99 mov $0x1,%edx
9e syscall
a0 cmp $0xfffffffffffffffc,%rax
a4 je 0x8c
aa cmp $0x1,%rax
ae jne 0xbd
b4 movzbl (%rsp),%eax
b8 jmp 0xd0
bd test %rax,%rax
c0 mov $0xfffffffe,%eax
c5 jne 0xd0
cb mov $0xffffffff,%eax
d0 add $0x10,%rsp
d4 cmp $0x30,%eax
d7 jne 0xe7
dd mov $0x2a,%eax
e2 jmp 0xec
e7 mov $0x7,%eax
ec cmp $0xff,%eax
f1 jbe 0xff
f3 mov $0x3c,%eax
f8 mov $0x65,%edi
fd syscall
ff mov %eax,%edi
101 mov $0x3c,%eax
106 syscall
""".strip()
_FORM = tuple((int(off, 16), desc) for off, desc in
              (line.split(" ", 1) for line in _SPEC.splitlines()))
_NEVER_REACH = frozenset({0x78, 0x7a, 0x7e, 0x80, 0x84, 0x87})
_BRANCHES = frozenset(("jb", "je", "jne", "jmp", "jbe"))
_TERMINAL = frozenset({0xfd, 0x106})

def _need(ok, why):
    if not ok:
        raise ValueError(why)

def _envelope(data):
    _need(type(data) is bytes and len(data) == SIZE, "wrong image size")
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    hdr = struct.unpack_from("<16sHHIQQQIHHHHHH", data)
    _need(hdr == (ident, 2, 62, 1, 0x400000 + ENTRY, 64, 0, 0,
                  64, 56, 1, 0, 0, 0), "not the fixed x86-64 executable header")
    _need(struct.unpack_from("<IIQQQQQQ", data, 64) ==
          (1, 5, 0, 0x400000, 0x400000, SIZE, SIZE, 4096),
          "not the one expected read/execute segment")
    _need(hashlib.sha256(data).hexdigest() == SHA256, "image fingerprint differs")

def _check_rows(rows):
    """In the acceptance path rows must be authenticated physical observations."""
    _need(type(rows) is tuple and len(rows) == len(_FORM) == 36, "unexpected row census")
    got = {}
    for i, item in enumerate(rows):
        begin, want = _FORM[i]
        end = _FORM[i + 1][0] if i + 1 < len(_FORM) else SIZE
        _need(type(item) is tuple and len(item) == 3, "unexpected physical row")
        at, stop, txt = item
        _need(type(at) is int and type(stop) is int and type(txt) is str and
              at == begin and stop == end and 0 < stop - at <= 15,
              "row boundaries changed")
        actual = " ".join(txt.split())
        _need(actual == want, "opcode or operands changed")
        got[at] = (stop, actual)
    # State labels are absolute file offsets. No implicit fallthrough from
    # exit syscalls or the dead helper's ret. read returns to its next row.
    succ = {}
    for at, (end, desc) in got.items():
        op = desc.split(" ")[0]
        if op in _BRANCHES:
            dst = int(desc.split(" ")[1], 16)
            succ[at] = (dst,) if op == "jmp" else (end, dst)
        elif at in _TERMINAL or op == "ret":
            succ[at] = ()
        else:
            succ[at] = (end,)
        _need(all(n in got for n in succ[at]), "transfer leaves the closed instruction graph")
    seen = set()
    pending = [ENTRY]
    while pending:
        at = pending.pop()
        if at not in seen:
            seen.add(at)
            pending.extend(succ[at])
    _need(set(got) - seen == _NEVER_REACH and len(seen) == 30,
          "reachable instruction set changed")
    _need(all(n in _NEVER_REACH for at in _NEVER_REACH for n in succ[at]),
          "dead helper is not a separate component")
    _need({(at,n) for at in seen for n in succ[at] if n <= at} == {(0xa4,0x8c)},
          "loop differs from the single interrupted read retry")
    _need({at for at in seen if not succ[at]} == _TERMINAL and
          {at for at,(_,d) in got.items() if d == "syscall"} == {0x9e,0xfd,0x106},
          "syscall or terminal changed")
    # Only one byte of stack-backed memory is addressed: the bound read
    # writes into rsp with count=1, movzbl reads it on return==1 only.
    # Read prelude resets syscall=0, fd=0, RSI=RSP, count=1 on every retry.
    # A negative read != EINTR and EOF select sentinels -2 and -1. No
    # arithmetic on stack pointers except a balanced 16-byte reservation.
    # Propagate the stack reservation even along the not-taken range guard.
    todo = [(ENTRY, 0)]
    depths = {}
    while todo:
        at, depth = todo.pop()
        if at in depths:
            _need(depths[at] == depth, "inconsistent stack state")
            continue
        depths[at] = depth
        if at == 0x88:
            _need(depth == 0, "bad frame reservation")
            depth = 16
        elif at == 0xd0:
            _need(depth == 16, "bad frame release")
            depth = 0
        if at in (0x96, 0x9e, 0xb4):
            _need(depth == 16, "byte access lacks a reserved frame")
        if at in _TERMINAL:
            _need(depth == 0, "unbalanced exit frame")
        todo.extend((n, depth) for n in succ[at])
    _need(set(depths) == seen, "missing stack-state proof")
    return (36, 30, 6, 1, 2)

def _id(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)

def audit_held_observation(fd, data, decoder_rows, decoder_identity):
    """Pure verifier AFTER trusted capture/decoder custody, not a run permit.

    Call only inside a supervisor-pinned, held live-and-captured read scope.
    Rows and identity must come directly from the separately reviewed fixed
    P28 reader, never a fixture, JSON file or program-controlled stdout.
    This function cannot attest provenance of those Python values on its own.
    The historical C02/C04/C06 reader explicitly refuses P28 and must not
    be used as if it supported new inputs. Only inspect_p28() may supply live rows.
    """
    _need(type(fd) is int and fd >= 3, "not a held capture")
    before = os.fstat(fd)
    _need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
          and before.st_nlink == 1 and before.st_uid == os.getuid()
          and before.st_size == SIZE, "incorrect capture metadata")
    _need(type(decoder_identity) is tuple and decoder_identity == TOOL_RECORD,
          "not the previously observed pinned offline decoder")
    _envelope(data)
    _need(os.pread(fd, SIZE + 1, 0) == data, "held file differs from captured copy")
    result = _check_rows(decoder_rows)
    _need(os.pread(fd, SIZE + 1, 0) == data and _id(before) == _id(os.fstat(fd)),
          "held capture changed during verification")
    return result

def inspect_p28(fd, data, reader):
    """Fixed read-only disassembly of P28; not a launcher for the file in fd.
    Only an explicit future approval may enable this P28-specific decoder
    in CI. The old reader's three-case allowlist and launcher are untouched.
    Caller must anchor BOTH captures and this module plus reader by digest.
    """
    from hashlib import md5, sha256
    _need(type(fd) is int and fd >= 3, "expected held input descriptor")
    before = os.fstat(fd)
    _need(stat.S_ISREG(before.st_mode) and stat.S_IMODE(before.st_mode) == 0o600
          and before.st_nlink == 1 and before.st_uid == os.getuid()
          and before.st_size == SIZE, "unapproved decoder operand shape")
    _envelope(data)
    _need(os.pread(fd, SIZE+1, 0) == data, "unapproved held operand")
    with reader._trusted_tool() as (td, record):
        _need(td != fd and set(record) == {"version","sha256"} and
              (record["version"],record["sha256"]) == TOOL_RECORD,
              "unexpected installed decoder")
        ident = reader._identity(os.fstat(td))
        reader._stable_tool(td, ident)
        expected_pkg = reader._installed_package_checksum()
        actual_sha, actual_pkg = reader._held_hashes(td, os.fstat(td).st_size,
                                                    sha256(), md5(usedforsecurity=False))
        _need(actual_sha == TOOL_RECORD[1] and actual_pkg == expected_pkg,
              "decoder package mismatch")
        _need(_id(os.fstat(fd)) == _id(before) and os.pread(fd, SIZE+1,0) == data,
              "capture changed before decoding")
        reader._stable_tool(td, ident)
        deadline = time.monotonic() + 9
        # Constant arguments and one exact digest; no caller-chosen tool,
        # command, file path, arguments, environment or unbounded output.
        p = subprocess.Popen([DECODER, "-D", "-w", "-z", "-b", "binary", "-m",
                              "i386:x86-64", "--start-address=120", "--stop-address=264",
                              "--", f"/proc/self/fd/{fd}"], executable=f"/proc/self/fd/{td}",
                             pass_fds=(td,fd), close_fds=True, shell=False, cwd="/",
                             env={"PATH":"/usr/bin:/bin","LC_ALL":"C","HOME":"/nonexistent"},
                             start_new_session=True, stdin=subprocess.DEVNULL, bufsize=0,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            raw = reader._drain(p, 65536, deadline)
            _need(p.wait(timeout=reader._remaining(deadline)) == 0, "decoder refused")
            reader._remaining(deadline)
        finally:
            try:
                if p.returncode is None:
                    group_ok = True
                    try:
                        os.killpg(p.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    except OSError:
                        group_ok = False
                        try:
                            p.kill()
                        except OSError:
                            pass
                    try:
                        p.wait(timeout=2)
                    except (OSError,subprocess.TimeoutExpired):
                        raise ValueError("decoder cleanup not confirmed; quarantine worker") from None
                    _need(group_ok, "decoder group cleanup uncertain; quarantine worker")
            finally:
                try:
                    p.stdout.close()
                finally:
                    p.stderr.close()
        reader._stable_tool(td, ident)
        physical = reader._rows(raw, fd, data, START, SIZE)
        _need(all(type(r) is reader.Row for r in physical), "not physical rows")
        result = audit_held_observation(fd, data, tuple(
            (r.start,r.end,r.text) for r in physical), (record["version"],record["sha256"]))
    _need(_id(before) == _id(os.fstat(fd)) and os.pread(fd, SIZE+1, 0) == data,
          "capture changed after decoding")
    return result
