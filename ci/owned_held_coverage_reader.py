"""Private Linux lab coverage reader. No CLI, printing, data export or admission.

Call only from the authenticated, post-compile CI trust boundary with already
held work and quota directories. Reads exactly three owned compiler products.
A returned Reading is private evidence of coverage, NOT proof of semantics.
Only aggregate_coverage() is for a launcher receipt; never persist the evidence.

Trust boundary: a clean hosted runner owns the package database, executable,
loader/libraries, procfs and Python. No privileged writer may alter them during
verification or exec. Package MD5 records are inherited installation checks,
not cryptographic provenance for an untrusted host.
"""
from contextlib import ExitStack, contextmanager
from hashlib import md5, sha256
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import time
import types

_CASES = frozenset(("C02", "C04", "C06"))
_BASE = "0dd182d912a52f15028564ee416e7e7276270a88"
_TOOL = "/usr/bin/x86_64-linux-gnu-objdump"
_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
_MODULES = (
    ("owned_artifact_custody.py", 4167, "3c60074338c5f85a9fb559ec7f182a805de174940d4144fe219b4c5873bf8088"),
    ("owned_elf_envelope.py", 2781, "3f722e6368dc8445277b7d18e81125f9cbeefd2d3992be6f110f050d958808c6"),
    ("verify_owned_record_lab.py", 16625, "3dbc9f6d79deee40f467476fb0d8d47b4a9aa3dd892f8ae8bc8438db13522077"),
)
_READ = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
_CAP = 65536
_TOOL_LIMIT = 32 * 1024 * 1024
_PACKAGE_ROOT = ("var", "lib", "dpkg", "info")
_PACKAGE_NAMES = ("binutils-x86-64-linux-gnu.md5sums",
                  "binutils-x86-64-linux-gnu:amd64.md5sums")
_PACKAGE_CAP = 128 * 1024
_TOOL_PACKAGE_ENTRY = b"usr/bin/x86_64-linux-gnu-objdump"
_COVERAGE_SIZES = (("C02", 582), ("C04", 407), ("C06", 407))


class HeldReadError(ValueError):
    """Fixed descriptions only; never include artifact data or decoder text."""


def _require(ok, message):
    if not ok:
        raise HeldReadError(message)


class _PrivateEvidence:
    __slots__ = ()

    def __setattr__(self, name, value):
        raise AttributeError("private evidence is read-only")

    def __delattr__(self, name):
        raise AttributeError("private evidence is read-only")

    def __getstate__(self):
        raise TypeError("private evidence cannot be serialized")

    __reduce__ = __getstate__

    def __reduce_ex__(self, protocol):
        return self.__getstate__()


class Row(_PrivateEvidence):
    __slots__ = ("start", "end", "text")

    def __init__(self, start, end, text):
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)
        object.__setattr__(self, "text", text)


class Reading(_PrivateEvidence):
    __slots__ = ("case", "entry_offset", "payload_start", "payload_end",
                 "tool_version", "tool_sha256", "rows")

    def __init__(self, case, entry_offset, payload_start, payload_end, tool_version, tool_sha256, rows):
        for field, value in zip(Reading.__slots__, (case, entry_offset, payload_start,
                                                   payload_end, tool_version, tool_sha256, rows)):
            object.__setattr__(self, field, value)


def aggregate_coverage(readings):
    """Build a closed receipt from completed private readings, not new proof."""
    _require(type(readings) is tuple and len(readings) == len(_COVERAGE_SIZES),
             "coverage receipt requires all cases")
    info = {}
    for (case, size), reading in zip(_COVERAGE_SIZES, readings):
        _require(type(reading) is Reading and type(reading.case) is str and reading.case == case and
                 type(reading.payload_start) is int and reading.payload_start == 120 and
                 type(reading.payload_end) is int and reading.payload_end == size and
                 type(reading.rows) is tuple and 0 < len(reading.rows) <= size - 120,
                 "coverage receipt case differs")
        _require(type(reading.entry_offset) is int, "invalid private entry")
        cursor, entry_seen = 120, False
        for row in reading.rows:
            _require(type(row) is Row and type(row.start) is int and type(row.end) is int and
                     row.start == cursor and 1 <= row.end - cursor <= 15 and row.end <= size,
                     "invalid private row bounds")
            entry_seen |= row.start == reading.entry_offset
            cursor = row.end
        _require(entry_seen and cursor == size, "private row coverage differs")
        info[case] = {"payload_bytes": size - 120, "covered_rows": len(reading.rows)}
    return {"phase": "static-byte-coverage-only", "coverage": info,
            "application_runs": 0, "artifact_exports": 0}


def _identity(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_ctime_ns, st.st_mtime_ns)


def _module(spec):
    name, size, digest = spec
    path = Path(__file__).resolve(strict=True).parent / name
    with os.fdopen(os.open(path, _READ), "rb") as stream:
        st = os.fstat(stream.fileno())
        _require(stat.S_ISREG(st.st_mode) and st.st_size == size, "wrong helper shape")
        raw = stream.read(size + 1)
        _require(len(raw) == size and sha256(raw).hexdigest() == digest and
                 _identity(st) == _identity(os.fstat(stream.fileno())) ==
                 _identity(os.stat(path, follow_symlinks=False)), "helper seal mismatch")
    m = types.ModuleType("_laju_frozen_" + name[:-3])
    m.__file__ = str(path)
    exec(compile(raw, str(path), "exec"), m.__dict__)
    return m


def _remaining(deadline):
    left = deadline - time.monotonic()
    _require(left > 0, "decoder deadline exceeded")
    return left


def _drain(proc, cap, deadline):
    """Never store more than cap bytes. Any stderr, even one byte, is failure."""
    out = bytearray()
    with selectors.DefaultSelector() as sel:
        for stream, kind in ((proc.stdout, "out"), (proc.stderr, "err")):
            os.set_blocking(stream.fileno(), False)
            sel.register(stream, selectors.EVENT_READ, kind)
        while sel.get_map():
            events = sel.select(_remaining(deadline))
            for key, _ in events:
                _remaining(deadline)
                room = cap - len(out) if key.data == "out" else 0
                try:
                    part = os.read(key.fd, min(4096, room + 1))
                except (BlockingIOError, InterruptedError):
                    continue
                if not part:
                    sel.unregister(key.fileobj)
                    continue
                _require(key.data == "out", "unexpected decoder diagnostic")
                _require(len(part) <= room, "decoder output cap exceeded")
                out.extend(part)
    return bytes(out)


def _request(argv, tool_fd, inherited, cap, seconds, tool_sha256):
    # No generic child launcher, including if the private helper is called by
    # mistake. The executable must be the installed inode and the operand can
    # only be one of the exact three descriptor-held, pinned captures.
    _require(type(tool_fd) is int and tool_fd >= 3 and type(inherited) is tuple and
             type(tool_sha256) is str and re.fullmatch(r"[0-9a-f]{64}", tool_sha256),
             "invalid decoder descriptor or fingerprint")
    tool = os.fstat(tool_fd)
    _require(stat.S_ISREG(tool.st_mode) and tool.st_uid == 0 and not tool.st_mode & 0o6022 and
             0 < tool.st_size <= _TOOL_LIMIT, "invalid decoder file")
    identity = _identity(tool)
    _stable_tool(tool_fd, identity)
    if inherited == ():
        _require(argv == [_TOOL, "--version"] and (cap, seconds) == (4096, 5),
                 "unapproved version request")
    else:
        _require(len(inherited) == 1 and type(inherited[0]) is int and
                 inherited[0] >= 3 and inherited[0] != tool_fd, "invalid held operand")
        fd = inherited[0]
        st = os.fstat(fd)
        _require(stat.S_ISREG(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o600 and
                 st.st_nlink == 1 and st.st_size in (407, 582), "unexpected operand shape")
        exact = [_TOOL, "-D", "-w", "-z", "-b", "binary", "-m", "i386:x86-64",
                 "--start-address=120", "--stop-address=" + str(st.st_size), "--", f"/proc/self/fd/{fd}"]
        _require(argv == exact and (cap, seconds) == (_CAP, 9), "unapproved decoder request")
        pins = _module(_MODULES[0]).CASES
        _require(frozenset(pins) == _CASES and (st.st_size, _held_digest(fd, st.st_size)) in pins.values()
                 and _identity(os.fstat(fd)) == _identity(st), "unapproved held operand")
    # Do not trust the pathname-open check inside the inherited helper to
    # authenticate this descriptor. Gate every Popen, including --version.
    package_md5 = _installed_package_checksum()
    actual_sha, actual_md5 = _held_hashes(tool_fd, tool.st_size, sha256(), md5(usedforsecurity=False))
    _require(actual_md5 == package_md5 and actual_sha == tool_sha256,
             "held decoder does not match installed package and session fingerprint")
    _stable_tool(tool_fd, identity)


def _bounded(argv, tool_fd, inherited, cap, seconds, tool_sha256):
    # The fixed trusted binary is exec'd by the verified, still-held fd; argv[0]
    # stays the distro path. Only this owned process group is signalled.
    _request(argv, tool_fd, inherited, cap, seconds, tool_sha256)
    deadline = time.monotonic() + seconds
    proc = subprocess.Popen(argv, executable=f"/proc/self/fd/{tool_fd}",
                            pass_fds=(tool_fd,) + inherited, close_fds=True,
                            shell=False, cwd="/", env=_ENV, start_new_session=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)
    try:
        data = _drain(proc, cap, deadline)
        try:
            rc = proc.wait(timeout=_remaining(deadline))
        except subprocess.TimeoutExpired:
            raise HeldReadError("decoder deadline exceeded") from None
        _remaining(deadline)
        _require(rc == 0, "decoder failed")
        return data
    finally:
        try:
            if proc.returncode is None:
                # No poll/reap before signalling a timed-out, unreaped leader.
                group_ok = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    group_ok = False
                    try:
                        proc.kill()  # best effort for the directly owned child
                    except OSError:
                        pass
                try:
                    proc.wait(timeout=2)
                except (OSError, subprocess.TimeoutExpired):
                    raise HeldReadError("decoder cleanup failed; quarantine worker") from None
                _require(group_ok, "decoder group cleanup uncertain; quarantine worker")
        finally:
            try:
                proc.stdout.close()
            finally:
                proc.stderr.close()


def _stable_tool(fd, initial):
    _require(_identity(os.fstat(fd)) == initial ==
             _identity(os.stat(_TOOL, follow_symlinks=False)), "installed tool changed")


def _held_hashes(fd, size, *digests):
    for pos in range(0, size, 65536):
        n = min(size - pos, 65536)
        part = os.pread(fd, n, pos)
        _require(len(part) == n, "short held file read")
        for digest in digests:
            digest.update(part)
    _require(not os.pread(fd, 1, size), "held file size changed")
    return tuple(digest.hexdigest() for digest in digests)


def _held_digest(fd, size):
    return _held_hashes(fd, size, sha256())[0]


def _directory_id(st):
    _require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
             "untrusted package path")
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid)


def _installed_package_checksum():
    """Find one record for the already-approved distro path, without a child."""
    with ExitStack() as stack:
        dir_fd, chain = None, []
        for name in ("/",) + _PACKAGE_ROOT:
            fd = os.open(name, _READ | os.O_DIRECTORY, dir_fd=dir_fd)
            stack.callback(os.close, fd)
            chain.append((dir_fd, name, fd, _directory_id(os.fstat(fd))))
            dir_fd = fd

        entries, records = [], []
        for name in _PACKAGE_NAMES:
            try:
                fd = os.open(name, _READ, dir_fd=dir_fd)
            except FileNotFoundError:
                entries.append((name, None, None))
                continue
            stack.callback(os.close, fd)
            st = os.fstat(fd)
            _require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and
                     not st.st_mode & 0o6022 and st.st_nlink == 1 and
                     0 < st.st_size <= _PACKAGE_CAP, "untrusted installed checksum file")
            entries.append((name, fd, _identity(st)))
            data = os.pread(fd, st.st_size + 1, 0)
            _require(len(data) == st.st_size and data.endswith(b"\n") and
                     all(c in (9, 10) or 32 <= c <= 126 for c in data),
                     "invalid installed checksum text")
            for line in data.splitlines():
                cols = line.split(None, 1)
                if len(cols) != 2 or cols[1].strip() != _TOOL_PACKAGE_ENTRY:
                    continue
                match = re.fullmatch(rb"([0-9a-f]{32})[ \t]{1,8}" + re.escape(_TOOL_PACKAGE_ENTRY), line)
                _require(match is not None, "malformed decoder checksum record")
                records.append(match[1].decode("ascii"))
                _require(len(records) == 1, "ambiguous installed decoder checksum")

        for name, fd, identity in entries:
            try:
                named = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                _require(fd is None, "installed checksum disappeared")
                continue
            _require(fd is not None and _identity(named) == identity ==
                     _identity(os.fstat(fd)), "installed checksum changed")
        for parent, name, fd, identity in reversed(chain):
            _require(_directory_id(os.fstat(fd)) == identity ==
                     _directory_id(os.stat(name, dir_fd=parent, follow_symlinks=False)),
                     "installed package path changed")
        _require(len(records) == 1, "missing installed decoder checksum")
        return records[0]


@contextmanager
def _trusted_tool():
    helper = _module(_MODULES[2])  # fresh module, unchanged package/version logic
    _require(helper.TCENV == _ENV, "unexpected frozen tool environment")
    fd = os.open(_TOOL, _READ)
    try:
        st = os.fstat(fd)
        identity = _identity(st)
        _require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o6022
                 and 0 < st.st_size <= _TOOL_LIMIT, "untrusted tool file")
        _stable_tool(fd, identity)
        digest = _held_digest(fd, st.st_size)
        # Only replace this fresh module's subprocess namespace. The inherited
        # tool locator still checks the distro manifest before its version probe.
        # Keep even that fixed probe bounded, unlike unbounded capture_output.
        def version_only(argv, **kw):
            _require(argv == [_TOOL, "--version"] and kw == dict(env=_ENV, cwd="/",
                     stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     check=True, timeout=5), "unexpected tool probe")
            _stable_tool(fd, identity)
            return types.SimpleNamespace(stdout=_bounded(argv, fd, (), 4096, 5, digest))
        helper.subprocess = types.SimpleNamespace(run=version_only, PIPE=subprocess.PIPE,
                                                 DEVNULL=subprocess.DEVNULL)
        path, record = helper.trusted_objdump()
        _stable_tool(fd, identity)
        _require(path == _TOOL and set(record) == {"sha256", "version"} and
                 digest == record["sha256"] and
                 re.fullmatch(r"GNU objdump[ -~]{1,190}", record["version"]),
                 "installed tool fingerprint differs")
        try:
            yield fd, record
        finally:
            _stable_tool(fd, identity)
    finally:
        os.close(fd)


_ROW = re.compile(r"[ \t]{0,12}([0-9a-f]{1,4}):[ \t]{1,12}((?:[0-9a-f]{2} ){0,14}[0-9a-f]{2})[ ]{0,64}\t{1,3}([!-~][ -~\t]{0,159})")
_ASM = re.compile(r"([a-z][a-z0-9]{0,23})(?:[ \t]+[a-zA-Z0-9%$,+*():.\-]+(?:[ \t]+[a-zA-Z0-9%$,+*():.\-]+)*)?")
_PREFIX = frozenset("cs ds es fs gs ss lock rep repe repz repne repnz bnd notrack xacquire xrelease".split())


def _rows(raw, held_fd, data, start, end):
    """Lexical/physical coverage only. Unsupported GNU spellings fail closed."""
    _require(type(raw) is bytes and 0 < len(raw) <= _CAP and raw.endswith(b"\n") and
             type(data) is bytes and 0 <= start < end == len(data) <= 582 and
             type(held_fd) is int and held_fd >= 3, "bad reader bounds")
    _require(all(c in (9, 10) or 32 <= c <= 126 for c in raw), "unknown decoder text encoding")
    lines = raw.decode("ascii").split("\n")
    i = 0
    def nonempty():
        nonlocal i
        while i < len(lines) and lines[i] == "":
            i += 1
        _require(i < len(lines), "incomplete tool prologue")
        line = lines[i]
        i += 1
        return line
    _require(re.fullmatch(re.escape(f"/proc/self/fd/{held_fd}") + r":[ ]{1,12}file format binary",
                          nonempty()) and nonempty() == "Disassembly of section .data:",
             "unexpected tool prologue")
    label = nonempty()
    _require(label in (f"{start:016x} <.data+0x{start:x}>:", f"{start:08x} <.data+0x{start:x}>:"),
             "wrong payload origin")
    cursor = start
    rows = []
    for line in lines[i:]:
        if line == "" and cursor == end:
            continue
        m = _ROW.fullmatch(line)
        _require(m is not None, "unknown coverage row")
        spelling, rawfield, description = m.groups()
        groups = rawfield.split(" ")
        stop = cursor + len(groups)
        _require(spelling == format(cursor, "x") and stop <= end and
                 data[cursor:stop].hex(" ") == rawfield, "row does not cover held bytes")
        desc = description.rstrip(" \t")
        token = _ASM.fullmatch(desc)
        _require(token is not None and token[1] not in _PREFIX and
                 not token[1].startswith(("rex", "addr", "data")) and "(bad)" not in desc,
                 "pseudo-instruction or unsupported spelling")
        rows.append(Row(cursor, stop, desc))
        cursor = stop
    _require(cursor == end and rows, "payload coverage incomplete")
    return tuple(rows)


def read_owned_case(case, work_fd, quota_fd):
    """Trusted caller only. Returns after all custody postchecks; no files written."""
    _require(type(case) is str and case in _CASES, "unapproved owned case")
    custody, envelope = (_module(item) for item in _MODULES[:2])
    _require(custody.COMPILE_BASE == _BASE and frozenset(custody.CASES) == _CASES,
             "unexpected custody baseline")
    def inspect(key, held, data):
        meta = envelope.inspect_envelope(key, held, data)
        lo, hi, entry = (meta[k] for k in ("payload_start", "payload_end", "entry_offset"))
        _require(key == case and type(held) is int and held >= 3 and type(data) is bytes and
                 lo == 120 and hi == len(data) and lo <= entry < hi, "unexpected held envelope")
        with _trusted_tool() as (tool_fd, record):
            _require(held != tool_fd, "overlapping held descriptors")
            argv = [_TOOL, "-D", "-w", "-z", "-b", "binary", "-m", "i386:x86-64",
                    "--start-address=120", "--stop-address=" + str(hi), "--", f"/proc/self/fd/{held}"]
            raw = _bounded(argv, tool_fd, (held,), _CAP, 9, record["sha256"])
            rows = _rows(raw, held, data, lo, hi)
            _require(any(row.start == entry for row in rows), "entry is not a row boundary")
            return Reading(case, entry, lo, hi, record["version"], record["sha256"], rows)
    return custody.inspect_case(_BASE, case, work_fd, quota_fd, inspect)
