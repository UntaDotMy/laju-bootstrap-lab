# Laju Bootstrap Lab

This lab is separate from [Laju](https://github.com/UntaDotMy/laju). It tests one possible, temporary way to build the original Linux x86-64 Stage 0 compiler from public source. It is not the Laju release, an accepted seed, a self-hosting proof, or a benchmark. The temporary tools do not belong in the Laju repository or in programs produced by Stage 0.

## What gets built

1. The lab translator reads the exact 50,622-byte public source at [UntaDotMy/laju revision 6af1e779](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/bootstrap/stage0.laju). It verifies the original source hash before parsing the whole source. It does not accept a rewritten snapshot, embed reference output, or consume an unpublished seed.
2. The builder translates the pinned Laju source into C and compiles a static host program with GCC. A separately available Clang lane can repeat the experiment; it is never silently replaced with GCC. The C adapter handles only file I/O and fixed backing buffers. The hosted Laju source, not a C target backend, produces each trial program's Linux ELF.
3. A new offline, unprivileged sandbox runs that compiler with exactly one public test input. A separate verifier compares the produced bytes outside the producer, then runs only checked benign outputs in another offline sandbox. It also checks malformed input and that an existing output is not overwritten.

Check the actual [Actions results](https://github.com/UntaDotMy/laju-bootstrap-lab/actions) before treating any test as passed. The [earlier Docker smoke test](https://github.com/UntaDotMy/laju/actions/runs/50574882067) tested a synthetic C probe only, not this bridge or Laju. A pass here is evidence for the reported runner and cases only. The [official seed manifest](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/docs/seed-manifest.md) requires more, including independent Linux workers, full provenance, acceptance and an eventual self-hosted path.

## Reproduce the experiment

Use a fresh, isolated Linux x86-64 worker. Prime the reviewed toolchain before execution and record the worker, image, tools, flags, input hashes and captured evidence. Use no network pulls or installs during the experiment. Do not attach a checkout, GitHub token, credentials, host daemon socket, golden file or verifier data to the builder or the compiler. Do not proceed if the worker cannot enforce the isolation checks.

Mount only the five files in the [bridge](bridge/) directory plus the pinned [upstream/stage0.laju](upstream/stage0.laju) together under read-only /src in the build sandbox. The entry point is /bin/sh /src/build-only.sh gcc (or clang on a separately verified lane), with fresh /tmp and /out. This script expects an admitted sandbox; it does not set up isolation on its own. It emits the generated C and the static compiler to the sandbox's private output. The optional [translator structure cases](tests/selftest.py) are for a separate isolated test process: run Python 3 with -I -S -B, mounting only that test and translate.py under /src/translate.py. They do not establish native correctness.

A compiler sandbox receives only the new static compiler, one regular read-only /in/input.laju and a fresh owned /out. The adapter's normal successful output is /out/program.elf, mode 0600. It never marks the output executable and uses an atomic no-replace publish. The verifier treats replies separately:

| Status | Meaning |
| --- | --- |
| 0 | Compiler succeeded and published a new complete file. Application execution is a separate test. |
| 65 | Original Stage 0 returned its normal source rejection (-1). |
| 70 | Internal checked arithmetic or bounds failure, or impossible compiler return. Not an acceptable malformed-program result. |
| 73 | A valid program was refused because the final file already exists; the adapter removed its own temporary file. |
| 74 | Other I/O, permission, publication or cleanup failure. |

Compare committed inputs and evidence by actual bytes, and do not expose expected results to the producer. Publications, benchmark claims, and changes to the Laju compiler are outside this lab.

## Upstream provenance

The source and tests under [upstream](upstream/) are copied without source edits from commit 6af1e779414de6a54149c7cb69110dce7666b388. Their MIT notice is preserved in [upstream/LICENSE](upstream/LICENSE). See [LICENSES.md](LICENSES.md) for scope. Canonical Stage 0 Git blob: 3c13f3116050baba34545a8312febc5cc4d2bb4f. SHA-256: 302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd.

Technical references: [Laju language reference](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/docs/language.md), [GCC overflow builtins](https://gcc.gnu.org/onlinedocs/gcc/Integer-Overflow-Builtins.html), [Clang overflow builtins](https://clang.llvm.org/docs/LanguageExtensions.html#checked-arithmetic-builtins), and [Docker run isolation options](https://docs.docker.com/engine/containers/run/).
