#!/bin/sh
# INTERNAL entry only. Execute ONLY under the independently admitted supervisor
# recipe; this script is not a sandbox. Run once per empty /tmp and /out.
set -euC
umask 077
test "$#" -eq 1
case "$1" in gcc) cc=/usr/bin/gcc ;; clang) cc=/usr/bin/clang ;; *) exit 64 ;; esac
test -x "$cc"
cd /tmp
/usr/bin/python3 -I -S -B /src/translate.py </src/stage0.laju >stage0.c
"$cc" -std=c17 -O2 -Wall -Wextra -Werror -Werror=return-type \
    -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fno-ident \
    -I/src -static -Wl,--build-id=none -Wl,-z,noexecstack \
    /tmp/stage0.c /src/adapter.c -o /tmp/stage0-host
/usr/bin/readelf -hW /tmp/stage0-host >ehdr
/bin/grep -Eq '^ *Class: *ELF64$' ehdr
/bin/grep -Eq '^ *Data: .*little endian$' ehdr
/bin/grep -Eq '^ *Machine: *Advanced Micro Devices X86-64$' ehdr
/usr/bin/readelf -lW /tmp/stage0-host >phdr
/usr/bin/readelf -dW /tmp/stage0-host >dyna
if /bin/grep -q INTERP phdr || /bin/grep -q '(NEEDED)' dyna; then exit 65; fi
# Files are never replaced, including in a repeated invocation with bad mounts.
# A failed build scratch /out is never used; the supervisor discards it.
# -C protects shell redirections; supervisor supplies an exclusive empty directory.
/bin/cat /tmp/stage0-host >/out/stage0-host
/bin/chmod 0500 /out/stage0-host
/bin/cat /tmp/stage0.c >/out/stage0.c
/usr/bin/sha256sum /src/stage0.laju /src/translate.py /src/bridge.h /src/checked.h \
  /src/adapter.c /src/build-only.sh /out/stage0.c /out/stage0-host
