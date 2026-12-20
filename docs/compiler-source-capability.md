# Test Stage 0 against compiler source

This experimental branch tests a capability boundary. It does not produce
or qualify Stage 1. It first reruns the unmodified five-case prototype gate
using the reviewed host bridge, then uses the same isolated compiler in
fresh containers for four additional cases. The builder receives no
application fixture or golden. The compiler receives one read-only source
and a fresh owned output directory. The verifier and original references
remain outside both containers. There is no new tool installation, pull,
credential, artifact upload, production write, or benchmark claim.

## Inputs and decision

Upstream pin: [UntaDotMy/laju at 6af1e779](https://github.com/UntaDotMy/laju/tree/6af1e779414de6a54149c7cb69110dce7666b388).
The original file is [bootstrap/stage0.laju](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/bootstrap/stage0.laju),
Git blob 3c13f3116050baba34545a8312febc5cc4d2bb4f, 50,622 bytes,
SHA-256 302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd.
The compiler receives these complete unchanged bytes twice: once with an
empty output directory and once with an existing sentinel. The working
hypothesis is ordinary rejection (adapter 65, not trap, timeout or I/O
error), no file added, and no sentinel changed or replaced. Capture and
verify what happened; a surprising result stops the gate without ever
running an unverified full-source output.

The two differential inputs are exact byte joins: the original first
144 bytes (its comment preamble), then the new Laju scalar control; or the
original first 606 bytes (same preamble plus its entire first Build
record), then the *same* scalar control. These inputs separate the
declaration boundary from the supported scalar path. They are not
substitutes for the complete source or proof that typed record fields or
references work. The stock dispatcher expects fn after comments; the
first non-comment token of the compiler source is struct. This is a
source-level explanation, not a captured parser diagnostic.

The scalar control calls a two-argument i32 helper, updates a local in a
while loop, and reads/writes one runtime byte. The separately checked
output ELF is loaded as the exact same read-only disposable copy in three
fresh offline app containers. Only its controlled one-byte stdin differs.
Native results are checked against the simple loop, not a producer-supplied
reference and not an embedded expected ELF. This rules out a fixed exit or
fixed printed text as a passing result for this control; it is not proof
of general compiler correctness.

| Standard input | Expected output byte | Expected native exit |
| --- | --- | --- |
| A | C | 74 |
| B | D | 75 |
| Z | Z | 97 |

Check the actual Actions evidence for results. Numbers in this table are
expected semantics, not a recorded run or release benchmark.

## After this boundary

The next concrete compiler-source seam is the real Build declaration and
actual callers of peek and space, not ignoring leading declarations.
The [hosted-buffer draft](https://github.com/UntaDotMy/laju/blob/9026ebaaa076f2ef9d78a84b571dce8505685948/docs/stage0-hosted-buffer.md)
describes a pinned fixture with shared and mutable reference, live
caller-owned fields, comment and EOF handling. That is a useful next
capability check once a predecessor supports it, not Stage 1 itself.

The main [compiler entry](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/src/compiler/main.laju)
is a pipeline sketch without argument/file/compilation wiring. Existing
[bounded ELF profile](https://github.com/UntaDotMy/laju/blob/e04fb010f4bfbe41d87740d6fdf2a346a9a8a1f7/docs/stage0-recursive-elf.md)
and [compact emitter](https://github.com/UntaDotMy/laju/blob/ccb6a1d9e32ce4d737eebaa8b55d83cb00fd01f7/docs/linux-emitter-compact-experiment.md)
are narrow source compiler experiments, not a complete Stage 1 snapshot.
[Self-hosting](https://github.com/UntaDotMy/laju/blob/6af1e779414de6a54149c7cb69110dce7666b388/docs/seed-manifest.md)
still needs independently pinned provenance and repeated same-source
successor builds to a fixed point, including audited functional output.

Supervisor wall times measure these isolated invocations only. They are not
toolchain, target or Rust comparison results.

CI wall times include Docker and the supervisor. They are not a Laju/Rust performance benchmark. These runs do not make the temporary bootstrap an official seed.
