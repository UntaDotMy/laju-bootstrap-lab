# Stage 0 immutable owned i32 pair: isolated CI inputs

Test proposal only. The compiler source under review is
ba6885df6ded1c96f07b729410837d5c0f8ebf8e (tree
0bcab487f16e79b07bb16ac1cc7c950ba3d2cf20), based on c9fb3c2.
The two test-only transport files remove the same redundant trailing
public wrapper; their sole compile_standalone wrappers differ only
in the private false/true opt-in. All 41 accept, control and
reject source fixtures from that commit are copied verbatim.
The existing lab bridge, adapter, build recipe, Docker runner and
one-byte app input limit are unchanged. Existing source fixtures and
license remain in upstream.

The pair-one-byte fixture reads stdin once, derives input - 60 and input + 10
as two i32 initializers, and returns twice slot zero plus slot one. The
separate control-one-byte performs the same operations on scalar
locals. From that source, A -> 85, B -> 88, Z -> 160 and no input -> 101;
the two slots are distinct for each approved byte. These are expected
results, not a result until the isolated CI and independent capture
both agree. The source examples with two stdin reads
(accept-two-live-values and control-two-reads) are compile-only.
AB/BA/BZ are not passed to the runner.

The exact verifier must approve the allowlisted artifacts based on
fixed source/worker pins, actual raw output parity and protected
refusals before any app invocation. Only the selected artifact is
mounted for its app case. Compiler, build and app isolation preflights
must all pass. No general array or slice support, Token/Vec, full
compiler bootstrap, Stage 1, Seed A, release or speed claim follows.
