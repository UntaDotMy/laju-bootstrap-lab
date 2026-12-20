# Stage 0 mutable owned i32 pair: isolated CI inputs

Source-only prerequisite: 0710adde5d4627ac8cb9eb6b5a70b745ab94e7b2,
tree 8cd7ee3c28e0962a31048e82e326092cfaebf3d7, based on ba6885d.
The three test-only transport files remove the same redundant trailing
export wrappers (340 bytes). The sole canonical compile_standalone
wrappers differ at one decimal private-mode digit: 0 prior, 1 immutable,
2 mutable. The compiler implementation and all 34 reviewed new application
fixtures are copied verbatim. The 41 earlier fixtures and six inherited
controls are pinned from the previous lab checkout, without recopying.
The existing upstream license, translator grammar, adapter, build
recipe, Docker protections and one-byte application limit are unchanged.

The verifier-only table locks input hashes, result classes, output
parity and 15 previously observed exact output receipts from lab run
50592319757. Producer containers do not receive this table. App trials
require independent prior approval of exact output bytes and use only
empty stdin or one ASCII byte, A/B/Z. The two previous sources with
two stdin reads are compile-only and are never run.

For the real mutation and the separate scalar control, A/B/Z/EOF are
expected to yield 42/44/92/101. The separate discriminating overflow
source is an additional lab fixture, not part of 0710adde. It expects
42/43/101/77. Its fallback remains 77 if Z instead reaches the final
branch with a wrapped i32. Thus the expected Z result distinguishes
fallthrough on this test; it is not a direct observation of a memory
store or its timing.

Requirements only, not results. No general mutable array, slice,
allocator, owned Token/Vec, compiler self-build, Stage 1, Seed A,
release or performance follows from the isolated workload.
