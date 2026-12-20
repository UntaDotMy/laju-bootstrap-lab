# Lab scope: one immutable shared record read

This public lab is separate from the Laju compiler release repository.
The workflow replays the original five cases, the 31 declaration-only
A/B cases, and the 27 owned-record cases (including the earlier six
sandboxed executions) before building anything new. Existing workflows,
the original translator, the adapter and the build recipe are unchanged.

The candidate is the exact pure-Laju Stage 0 source Git commit
`bc2f969f27592fa5ab454d948183fe2fbe6b40ff`, 65,019 bytes, SHA-256
`2078c91956fbb0cb74b38415bb6834847f8efb53c7f09d58ebd796575eeba06d`.
The disposable build-only translator differs from the immutable original
only in the length/hash check: exactly the original, declaration-only,
owned and shared sources. There is no new grammar, download, private
seed or product backend. The older source and its executable inputs
never get a verifier mount or expected receipts.

There are 39 additional compiler invocations: three prior-owned compiler
refusals of the new positives; three positive compilations; 18 specific
unsupported input cases; two prefilled refusal replays; four full
compiler-source refusals plus the prefilled shared source; seven raw-byte
comparisons against the live owned-baseline replay and prior verified
fixed artifact digests; and a valid input that must return EEXIST
without replacing the retained file. Ordinary refusal is status 65,
not an internal compiler trap, time limit, disk error or signal.
Unexpected compiler-source success stops the gate; its result is not
run or accepted as a complete compiler.

The immutable shared formal projects a real i32 at byte offset 16
(Pair), 0 (same logic and reordered Pair) or 68 (the exact historic
128-byte Build declaration). Named initializers store a real
input-derived i32; the Pair fixtures also store a different dynamic
decoy and read again after a nested scalar call. The verifier first
checks actual emitted x86-64 instruction boundaries, width-correct
owner stores, signed caller RBP displacement, full-width RDI LEA and its
real call target, call padding, the callee's full spill/reload, and the
actual i32 field read. It derives width and offsets from pinned Laju
definitions, not from an expected executable. It will only admit these
three verified exact file hashes to separate read-only offline run
sandboxes. A/B/Z inputs should have empty stdout and stderr and return
66/67/91 for each fixture. The workload is nine executions, not nine
independent compiler workers.

The verifier runs outside the compiler/app containers, does not publish
candidate binaries, and checks all captured names, streams, statuses and
sentinel bytes plus file identity. One standard Ubuntu 24.04 hosted
worker reuses the preceding reviewed quota and offline Docker safeguards.
Recorded wall times include the Docker invocation and supervisor. A
passing result is not general record references, slices, modules, a
native build of the complete compiler, Seed A, Stage 1, a release or a
performance comparison.
