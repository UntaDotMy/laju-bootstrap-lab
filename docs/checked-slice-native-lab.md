# Lab: byte-exact emitter compaction and an immutable literal slice

This is an experiment in the separate bootstrap lab for a single
standard hosted Ubuntu x86-64 GCC worker. The existing original,
declarations, owned fields and shared record jobs run unchanged first.
The original adapter, translator, build recipe, verifier and writer
safeguards remain unchanged. The additional temporary build-only
relay changes only the fixed six source length/hash pairs and the
read bound. It cannot translate arbitrary sources, uses no private seed
or downloaded binary, and never gets a verifier or reference mount.

Two independently built pure-Laju inputs are kept separate:

- Emitter compaction only: 86b265c71a4719e8707b35b3dc03b6bebe14f0f6,
  63,260 bytes. This does not implement a literal-slice language feature.
- Checked literal-slice read: e94a99320d5e7186ddf5891f3ab78b9fac60936b,
  65,498 bytes, still below the unchanged 65,536-byte cap. It accepts
  exactly the scoped pair of immutable literal bytes and signed index;
  the leaf widens one bounded byte into an i32 expression explicitly.

The 53 additional fixed compiles recheck current shared and older
outputs to the byte for both versions. A compile-only ordinary
buffered/literal I/O control also compares all three compilers for
the mechanically packed emitter code. Both new versions repeat the
earlier shared no-clobber and refusal inputs. The packed-only version
must refuse the four new positive fixture sources; the feature runs
those and the 15 specific refused cases. All six fully pinned compiler
source files still refuse normally, as does the unchanged historic
Build plus actual peek fixture. A full compiler result cannot be run
or count as a successful case. A malformed input, wrong output list,
internal failure, signal, or replacement sentinel fails the gate.

Four approved outputs only are independently checked before execution.
The verifier derives the expected ordinary decoded literal from the
reviewed input, locates the real branch skipping its RX span, verifies
the same full-width RIP pointer and byte count at the actual direct
call, and disassembles both code ranges around that span, never the
payload as machine code. It then verifies the signed index, full-width
bounds and carry branches before the only byte load and checks their
common exit path. The mixed fixture also uses the earlier shared
record helper with an active operand and verifies both aligned calls.
The approved exact hashes alone may run in new read-only offline
containers, with no writable application mount or credentials.

The 21 real stdin trials cover individual UTF-8 bytes, decoded tab,
empty extent, exact and exceeded lengths, a deliberately negative
computed index and EOF. Expected stdout and stderr are empty.
Exit 101 is the ordinary checked-bounds path of the declared fixtures,
not an accepted compiler error or generic output promise. Input byte
zero is not a raw zero in a literal backing. A pass here is not general
slices/references, native authentic peek, self-hosting, formal Seed A,
Stage 1, a release, a platform-support claim, or benchmark evidence.
Wall times include the Docker supervisor.
