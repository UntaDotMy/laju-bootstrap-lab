# One future helper: sandbox-only lab gate

Reviewed parent: `76789db9862c0039c561853e7c38eb9b0a4a0885`, tree
`93421d76ebf6f219337f5d2ac67cad6877466c64`, in the dedicated
`UntaDotMy/laju-bootstrap-lab` repository. Use only
`experiment/stage0-one-forward-helper-v1` on a standard hosted Ubuntu
24.04 x86-64 worker. This overlay does not change the Laju repository.

The prior-only and forward test compiler sources are both the reviewed
`dc6cfde767c0c34e13ac39be1b0348f9f6a4e6dd` Stage 0 source with the
same unused second export removed. The only difference between these two
sources is the Boolean in the sole canonical wrapper. Their fixed lengths
and digests, the original c9 records source, and all input and output
expectations are in the exact committed matrix.

The reviewed original bridge grammar, host interface, adapter and shell
build recipe stay byte-identical to the parent. Each build receives a
private copy of the translator with only its two source-pin constants
replaced by that one approved length and digest. It receives exactly one
source and cannot see other roles, expected output, repo folders, host
configuration, passwords or verifier files. Standard parent Docker
preflights, tested installed tool closure, private bounded quota, network
none, read-only root, no capabilities and isolated build/compile/app images
remain in use. Nothing is downloaded or installed for the sandbox.

There are 41 fixed compiles across original c9, prior and forward: 16
successes, 22 ordinary refusals (65), and 3 valid no-clobber (73). Actual
traps are not ordinary refusals. Ten existing sentinels must retain both
bytes and file identity. Exact identical ordered source products match
across all three toolchains, including both known Linux reference digests.
Literal and input-dependent forward products are each independently
compiled twice with disjoint output folders and must be byte-equal before
they can be considered for the app lane. A valid later helper is not
assumed to be runnable just because compilation succeeded.

The separate trusted verifier checks actual captures, requires static
ordinary x86-64 program headers, fixed expected legacy digests, byte
parity and fresh identity, and does not generate, decode instructions,
modify or run any program. Only its exact allowed SHA-256 products can
enter separate app containers for 10 benign trials. The forward and
ordered input-dependent controls read one byte and return the next value
for A, B and Z. Results are specific to those trials. Full compiler
sources, wrong arity, a consumed later-forward allowance, malformed input
and a target with a helper call must refuse. No replacement executable is
constructed and no executable is put in the source overlay.

Latest tested Linux golden digests are inherited from the independently
verified checked-slice lab result (GitHub Actions run 50581714326); they
are kept in the verifier only. Upstream Stage 0 and earlier source
fixtures retain the upstream license already vendored in this lab. This
is a one-worker lab experiment, not an accepted seed, self-hosting,
recursion, imported module support, a release, or a performance benchmark.
