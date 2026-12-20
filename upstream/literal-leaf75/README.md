# First checked literal byte leaf, retaining the verified 75-helper scalar lane

This is one separate experiment, not a descriptor for general slicing or
a verified self-hosting compiler. Its exact parent is
9face91de610ab915013b470f5d1939f49407b55, and the three prior worker
sources, workflow inputs, translator grammar/check, adapter, Docker
flags, build recipe, resource limits and tool root remain unchanged.
The new private build-only relay substitutes the reviewed input's SHA
and size by the exact two-constant procedure inherited from that parent.
It does not give any application verifier data or arbitrary compiler inputs.

An authorized run would require the independent preflight, all 86 fixed
compiles (32 success, 51 source refusals, three exclusive-path conflicts),
byte-for-byte parity in ten groups, all five unchanged destination sentinels,
and all eight archived scalar digests. The same existing checked-slice
decoded/empty fixtures also have archived executable digests. Five exact
near-leaf fixtures must pass the independent physical check before any of
them can run: a real skipped and immutable literal backing, actual call
with computed index and matching extent, and three checks before the one
byte load. The mixed fixture proves physical #64/#65/#69/#75 call targets
with a distinct non-executable buffered region. Verified outputs are
read-only, independently approved copies, never the caller's sentinel.

| Exact candidate application | Prospective input A / B / Z / EOF |
| --- | --- |
| one-byte-index | 65 / 9 / 101 / 101 |
| one-byte-nested-index | 66 / 67 / 101 / 101 |
| accept-literal-leaf-64-scalar-75 | 65 / 9 / 101 / 101 |
| decoded-payload, empty-payload | EOF only: 101 each |

The first three use a true input-dependent in-range read; the archived
sources' EOF cases are controls only. No other input bytes are allowed.
The appendix contains predictions and must pass exact independent review
before any authorization to start a run or publish this overlay. This does
not support the authentic mixed Peek, general borrows, compiler source
self-build, a formal seed, Stage 1, a release, or a benchmark.
