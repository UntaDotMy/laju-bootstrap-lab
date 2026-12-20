# Native proof: an owned, immutable Stage 0 record

In this separate public test lab and standard GitHub Ubuntu GCC job,
the authentic original Stage 0 and earlier c9 declaration A/B gate run
unchanged first. The additional local source c01567b (64,149 pure-Laju
bytes) comes from the separately reviewed implementation. During its
sandbox build only, a two-line fixed change to the original temporary
translator admits exactly the original, c9 declaration and c01567b
owned-source length/hash pairs. It does not change the parser/lowerer
or existing build recipe, accept arbitrary sources, or supply an
executable or private seed.

The additional fixed 27 compiler invocations check both owned fixtures
with the old declaration compiler, full original/c9/owned compiler
source refusals, duplicate/missing/mismatched initializer and projected
member cases, immutable/multiple-local/type restrictions, matching raw
bytes with five earlier accepted c9 outputs, and ordinary no-clobber.
Failed compilation cannot be counted as success from status alone:
actual input and source provenance, output names, untouched sentinel
bytes/file identity, exact nonzero code and streams must match. A
surprising full-source executable is not run.

Two candidate applications, explicitly independent of prior literal
artifacts, are admitted to native execution separately:

- A primitive mixed-width Probe record is created independently in a
  helper and a caller, using reordered named fields and live values.
  For A/B/Z inputs, the expected silent exits are 178/181/253.
- A fixture uses the exact original Build declaration, with its real
  i32 known_value at byte offset 68 in the 128-byte record. The
  initializer takes an input-dependent value. For A/B/Z, expected
  silent exits are 66/67/91.

Before loading either ELF, the read-only verifier derives the field
offsets from the pinned declarations, decodes the full file-backed
x86-64 text as raw binary using installed package-checked GNU objdump,
and independently checks instruction boundaries, stack reserves,
actual 1/4/8-byte field stores and precise RBP displacements, typed i32
loads, and direct-call targets including the padded nested call. All
runtime cases use the exact prechecked artifact hashes and have no
writable mount, network or credential. No fixture artifacts are
published by the workflow. A matching silent exit alone is not treated
as proof of physical field stores or stack behavior.

Scope: one immutable record at a time per frame, bounded initializer,
i32 projection, no mutable/reference/slice ABI, general record support,
full compiler, Seed A, Stage 1, release or performance claim. Any
logged wall times include Docker and the supervisor.
