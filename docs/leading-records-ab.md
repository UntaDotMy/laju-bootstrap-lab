# Leading records: isolated old/new compiler comparison

This lab branch compares two exact Linux Stage 0 sources, not two release
toolchains. The original 50,622-byte public source at `6af1e779` and its
recipe, translator, compiler and five-case checks are unchanged. Only the
reviewed 57,335-byte pure-Laju candidate from `c9fb3c2` is added. The task
uses one hosted standard Ubuntu job and GCC, separate offline Docker
containers, no credentials inside a workload, and no downloads or install.

The candidate build uses the **same** admitted system toolchain image and
original host recipe as the baseline. A deterministic change to two exact
strings in a private copy of the translator admits only these two source
size/SHA-256 pairs; the original parser/lowerer and bridge source in the
repository are not edited:

- 50,622 bytes: `302be15f48df4662bcae473435897c08f62b5af1a774e5ded990eb9f8cf09bfd`
- 57,335 bytes: `06c8f962eeb008e12fa37d44c88dd617f4840b9e422feceb85a87914a884a532`

The derived translator is pinned to `c10e99ba857a4adcec6ad916524ce89cf65586a0444c7bcace174db688edc20a`.
No CLI override, alternate runtime or compiler blob is accepted. Each
compiler gets only one read-only input and one bounded output directory.
References, verifier, case manifest, baseline checkout and tool secrets are
not mounted into any candidate.

After five ordinary original cases, the independently pinned 31-case
comparison covers:

- Original and updated compilers on exact exit42, return41 and scalar-only
  inputs, with full emitted byte equality. The first two retain their
  132-byte reference files; the interactive scalar retains its independently
  recorded 461-byte digest from the previous lab experiment.
- Exact historical Build or Build+Comparison declaration prefixes (606
  or 680 canonical bytes) followed by the same scalar program. The old
  compiler must refuse; the new emitted bytes must match the unmodified
  scalar output, not just share one exit value.
- Header/Pair declarations versus exactly the same plain i32 helper body;
  the updated compiler's output must agree with the original's helper
  output before the executable can run.
- Ordinary rejection of duplicate field/record, helper-name collision,
  unsupported or qualified field type, unsupported record body, late and
  public declaration, and full compiler source. A pre-seeded sentinel
  must not be replaced on source rejection or a valid compile conflicting
  with an existing destination. Any surprising full-source output stops
  immediately and is never executed.

Separate read-only verification captures the actual inputs, output bytes,
process results, and original sentinel identity. It approves only the
known byte-compared scalar/application fixtures for a separate read-only
runtime. Identical scalar ELF receives A, B and Z independently; its
expected native outputs are C, D and Z with exits 74, 75 and 97. The
custom helper fixture must exit 42 with empty streams. A passing run does
not prove private scratch metadata bytes, record construction,
record-typed parameters, member operations, self-hosting, Stage 1, a
formal Seed A, production readiness, platform coverage, or any performance
claim. Timings in the evidence are supervisor wall times including Docker.

The original compiler and the record-declaration candidate are built from fresh sources in the same job. A successful fixture with declarations is not evidence that record fields can be read or written inside functions.
