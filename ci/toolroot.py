"""Build an experiment-only tool root from the trusted CI image's installed tools.
No package manager, networking, Docker image pull or unfiltered host mount.
Only this reviewed supervisor module runs on the hosted VM, never in a candidate.
"""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess

ROOTS = ("/usr/bin/", "/usr/include/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/")
ELF = b"\x7fELF"
TOOLS = ("sh", "python3", "gcc", "as", "ld", "readelf", "grep", "cat", "chmod", "sha256sum")
REQUIRED_C = ("libgcc.a", "libgcc_eh.a", "libc.a", "libc_nonshared.a", "crt1.o", "crti.o", "crtn.o", "crtbeginT.o", "crtend.o", "liblto_plugin.so")
ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}

def need(ok, why):
    if not ok:
        raise RuntimeError(why)

def run_tool(argv, allow_failure=False):
    result = subprocess.run(argv, env=ENV, cwd="/", stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25)
    if not allow_failure:
        need(result.returncode == 0, f"trusted host tool failed: {argv[0]}")
    return result

def canonical_name(x):
    out = os.path.normpath(str(x))
    if out.startswith(("/bin/", "/lib/", "/lib64/")):
        out = "/usr" + out
    need(out.startswith(ROOTS) and all(t not in out for t in ("\n", ",", "\x00")), "tool outside declared distributor roots")
    return out

def registry():
    owners = {}
    info = Path("/var/lib/dpkg/info")
    for f in sorted(info.glob("*.list")):
        if not f.is_file() or f.stat().st_size > 20_000_000:
            continue
        for x in f.read_text(encoding="utf-8").splitlines():
            if x.startswith(("/usr/", "/bin/", "/lib/", "/lib64/")):
                owners.setdefault(x, []).append(f.stem)
    need(bool(owners), "installed distribution package inventory unavailable")
    return owners

class Closure:
    def __init__(self, root):
        self.root = root
        self.owners = registry()
        self.pkg_data = {}
        self.sha = {}
        self.dynamic_done = set()
        self.path_map = {}
        for name, target in (("bin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")):
            (root / target).mkdir(parents=True)
            (root / name).symlink_to(target)

    def package_file(self, p):
        orig = str(p)
        alt = orig[4:] if orig.startswith(("/usr/bin/", "/usr/lib/", "/usr/lib64/")) else orig
        for key in dict.fromkeys((orig, alt)):
            for pkg in self.owners.get(key, ()):
                if pkg not in self.pkg_data:
                    md = Path("/var/lib/dpkg/info") / (pkg + ".md5sums")
                    if not md.is_file():
                        self.pkg_data[pkg] = None
                    else:
                        comp = {f: h for h, f in (ln.split(maxsplit=1) for ln in md.read_text().splitlines())
                                if re.fullmatch("[a-f0-9]{32}", h)}
                        self.pkg_data[pkg] = comp
                m = self.pkg_data[pkg]
                if m and key[1:] in m:
                    return pkg, m[key[1:]]
        raise RuntimeError(f"missing installed-package identity/checksum for {p}")

    def put(self, name, elfdeps=False):
        dest_name = canonical_name(name)
        real = Path(name).resolve(strict=True)
        raw = canonical_name(real)
        real = Path(raw)
        meta = real.stat()
        need(stat.S_ISREG(meta.st_mode) and meta.st_uid == 0 and not meta.st_mode & 0o6022,
             f"unexpected ownership or mode in system file {real}")
        if raw not in self.sha:
            pkg, expected = self.package_file(real)
            # Installed Ubuntu package-file checksums identify the exact host package materials;
            # complete captured files also get SHA-256. This is not a runner attestation.
            with real.open("rb") as f:
                md5 = hashlib.file_digest(f, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()
                f.seek(0)
                sha = hashlib.file_digest(f, "sha256").hexdigest()
            after = real.stat(); key = lambda st: (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            need(md5 == expected and key(meta) == key(after), f"system file checksum or metadata changed: {real}")
            to = self.root / raw.lstrip("/")
            to.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(real, to)
            to.chmod(0o755 if meta.st_mode & 0o111 else 0o644)
            self.sha[raw] = {"sha256": sha, "bytes": meta.st_size, "package": pkg, "mode": stat.S_IMODE(to.stat().st_mode)}
        if dest_name != raw:
            dst = self.root / dest_name.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            if dst.is_symlink():
                need(os.readlink(dst) == raw, f"conflicting tool alias: {dest_name}")
            else:
                need(not dst.exists(), f"conflicting tool pathname: {dest_name}")
                dst.symlink_to(raw)
            self.path_map[dest_name] = raw
        if elfdeps:
            self.elfdeps(real)

    def elfdeps(self, real):
        raw = str(real)
        if raw in self.dynamic_done:
            return
        self.dynamic_done.add(raw)
        with real.open("rb") as f:
            need(f.read(4) == ELF, f"not a distribution ELF: {real}")
        # Never use ldd on generated or unverified files. It sees only known host
        # distribution files that passed owner/checksum validation above.
        r = run_tool(["/usr/bin/ldd", raw], allow_failure=True)
        data = r.stdout.decode("ascii", errors="strict")
        need(r.returncode == 0 and "not found" not in data, f"dependency closure failed: {real}")
        for line in data.splitlines():
            m = re.search(r"(?:(?:=>)\s+|^\s*)(/[A-Za-z0-9_./+-]+)\s+\(0x", line)
            if m:
                self.put(m.group(1))  # ldd enumerates the transitive runtime closure
            else:
                need(not line.strip() or line.strip().startswith("linux-vdso.so."), f"unrecognised loader entry for {real}")

    def installed_paths(self, pkg):
        p = Path("/var/lib/dpkg/info") / (pkg + ".list")
        if not p.is_file():
            p = p.with_name(pkg.split(":")[0] + ".list")
        need(p.is_file(), f"installed distribution package not found: {pkg}")
        return p.read_text().splitlines()

    def add_headers(self, pkg):
        for n in self.installed_paths(pkg):
            if n.startswith("/usr/include/") and self.package_regular(n):
                self.put(n)

    @staticmethod
    def package_regular(s):
        p = Path(s)
        return p.is_file() and not p.is_symlink()

    def content(self, flavor):
        for name in TOOLS:
            self.put("/usr/bin/" + name, elfdeps=True)
        if flavor == "clang":
            need(Path("/usr/bin/clang").is_file(), "pinned standard-runner /usr/bin/clang unavailable")
            self.put("/usr/bin/clang", elfdeps=True)
        py = run_tool(["/usr/bin/python3", "-I", "-B", "-S", "-c",
                       "import sys; print(str(sys.version_info.major)+'.'+str(sys.version_info.minor))"]).stdout.decode().strip()
        need(re.fullmatch(r"3\.(?:1[2-9]|[2-9][0-9])", py) is not None, "unsupported distribution Python")
        pyroot = "/usr/lib/python" + py
        for pkg in ("libpython" + py + "-minimal:amd64", "libpython" + py + "-stdlib:amd64"):
            for n in self.installed_paths(pkg):
                if n.startswith(pyroot + "/") and self.package_regular(n):
                    if n.endswith(".py"):
                        self.put(n)
                    elif re.search(r"/_(?:hashlib|blake2)\.[^.]+\.so$", n):
                        self.put(n, elfdeps=True)
        need(any(n.startswith(pyroot + "/lib-dynload/_hashlib.") for n in self.sha), "auditable hashlib module missing")
        self.add_headers("libc6-dev:amd64")
        self.add_headers("linux-libc-dev:amd64")
        c = "/usr/bin/gcc"
        need(run_tool([c, "-dumpmachine"]).stdout.strip() == b"x86_64-linux-gnu", "wrong installed GCC target")
        def lookup(flag, tag):
            p = run_tool([c, flag + "=" + tag]).stdout.decode().strip()
            need(p.startswith("/"), f"installed gcc cannot locate required {tag}")
            return os.path.normpath(p)
        for tag in REQUIRED_C:
            tool = lookup("-print-file-name", tag)
            self.put(tool, elfdeps=tag == "liblto_plugin.so")
        for tag in ("cc1", "collect2", "lto-wrapper", "lto1"):
            self.put(lookup("-print-prog-name", tag), elfdeps=True)
        d = lookup("-print-file-name", "include")
        need(d.startswith("/usr/lib/gcc/x86_64-linux-gnu/") and Path(d).is_dir(), "unverified GCC headers directory")
        for p in sorted(Path(d).rglob("*")):
            if p.is_file():
                self.put(p)
        # GCC installation markers used by Clang's auto-detection/linking.
        for tag in ("libgcc_s.so", "crtbegin.o", "crtbeginS.o", "crtendS.o", "crtoffloadbegin.o", "crtoffloadend.o"):
            p = run_tool([c, "-print-file-name=" + tag]).stdout.decode().strip()
            if p.startswith("/") and Path(p).is_file():
                self.put(os.path.normpath(p))
        if flavor == "clang":
            d = run_tool(["/usr/bin/clang", "-print-resource-dir"]).stdout.decode().strip()
            need(d.startswith(("/usr/lib/llvm-", "/usr/lib/clang/")) and Path(d, "include").is_dir(),
                 "unverified Clang resources directory")
            for p in sorted(Path(d, "include").rglob("*")):
                if p.is_file():
                    self.put(p)
        for rel in ("src", "tmp", "out", "in", "etc"):
            (self.root / rel).mkdir()
        versions = {}
        for name in ("gcc", "python3", "readelf", "ld") + (("clang",) if flavor == "clang" else ()):
            versions[name] = run_tool(["/usr/bin/" + name, "--version"]).stdout.decode("ascii", errors="strict").splitlines()[0]
        packages = {}
        for info in self.sha.values():
            n = info["package"]
            if n not in packages:
                got = run_tool(["/usr/bin/dpkg-query", "-W", "-f=${Version}", n]).stdout.decode().strip()
                need(re.fullmatch(r"[A-Za-z0-9_.+~:-]+", got) is not None, f"missing installed package version: {n}")
                packages[n] = got
        return {"entries": self.sha, "aliases": self.path_map, "versions": versions, "packages": packages}
