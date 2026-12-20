# Seed manifest and exit42 gate

Status: contract only. No seed artifact is published, no seed has been
accepted for execution, and the exit42 gate remains unpassed.

## Bootstrap route

The temporary seed is a bootstrap bridge, not a runtime, backend, wrapper,
daily compiler, or permanent release component. The accepted route is:

1. Qualify and pin a temporary seed with complete provenance.
2. Use the seed only to build Stage0 from Laju compiler source.
3. Build Stage1 with Stage0 from a pinned compiler source snapshot.
4. Build Stage2 with Stage1 from the same snapshot, flags, and dependencies.
5. Require Stage1 and Stage2 to be byte-identical, repeat the chain in two
   independent clean workspaces, and prove the ordinary CI build path no
   longer needs the temporary seed.
6. Retire the temporary seed at that point or 90 days after formal
   acceptance, whichever occurs first.

Self-hosting is a separate claim. It requires the repeated chain, pinned
inputs and environment, byte comparison, matching output hashes, and
functional tests including exit42. Byte identity alone does not prove
semantic correctness for every program, absence of compromise, complete
language support, safety, performance, portability, or bootstrap from an
empty machine.

## Manifest schema

The manifest identifier is `laju.seed-manifest/v1`, with a machine-readable schema at `bootstrap/seed-manifest.schema.json`. A candidate manifest
with a required field missing or null is rejected before execution.

| Group | Required content |
| --- | --- |
| Identity | Schema, immutable seed identifier derived from artifact hash, role `temporary-bootstrap`, creation time in UTC |
| Artifact | File name, format, host and target, byte size, full SHA-256 |
| Source | Complete source revision, tree hash, licence, audit record |
| Contract | Bootstrap subset, LIR, and ABI versions |
| Build | Recipe, flags, environment, runner image hash, dependency hashes |
| Toolchain | Every tool name, version, source, and hash |
| Provenance | Builder identity, build invocation, materials, attestation reference and verification result |
| Verification | Schema, signature, hash, source, toolchain, recipe, and fixture checks with results |
| Gate | Exit42 and canary inputs, output hashes, byte diff, sandbox exit statuses, timing, CPU, peak memory, compiler size, output size, logs |
| Lifecycle | Scope, expiry, immutable status, superseded manifest hash when replaced |
| Claims | Explicit unpassed claims and permitted public wording |

Corrections create a new manifest version with a new hash and a
`supersedes` reference. Continuous integration pins the manifest hash, not
a mutable URL.

## Exit42 acceptance

The gate is fail-closed:

- Verify manifest schema, attestation, artifact hash, source hash,
  toolchain, recipe, fixture, and contract versions before the seed runs.
- Reject pending status, disable network access, and use a clean workspace.
- Run three clean builds on three independent Linux workers with pinned
  runner images.
- Do not make the golden bytes available to the compiler process. Compare
  the pinned digest and byte sequence in a separate verification job.
- Require three byte-identical 132-byte outputs with SHA-256
  `de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179`,
  an empty byte-for-byte diff, empty standard output and error, and sandbox
  exit status 42.
- Run the canary program `return 41;` in `tests/canary/return41.laju` through the same
  protocol and require exit status 41. The canary prevents a compiler that
  always emits the exit42 fixture from passing.
- Error programs produce no new executable and do not overwrite an existing
  sentinel output.
- Record wall time, CPU time, peak resident memory, compiler size, output
  size, logs, and exit status. These are baseline metadata, not performance
  evidence.
- A Linux gate does not support a cross-platform claim. Windows and macOS
  require separate target slices, outputs, and results.

## Compare captured bytes in the verification job

After three independently identified Linux build jobs have produced artifacts,
archive the **actual raw source passed to the compiler** as `exit42.laju` and
the **actual output** as `exit42.elf` from each job. Give each capture its own
directory on the verifier. Keep each directory paired with its build log and
provenance. Do not copy the verifier's fixtures into a build's output or
expose the golden to a compiler.

From a trusted checkout at the revision under test, run this read-only check
with Git, Python 3.9+ and a POSIX shell (replace the three paths). It reads
Git blobs rather than a text-mode checkout and never executes the captures.
This is verifier tooling, not a Laju bootstrap dependency.

```sh
python3 - /captures/worker-a /captures/worker-b /captures/worker-c <<'PY'
import hashlib
import re
import subprocess
import sys
from pathlib import Path

def reject(why):
    raise SystemExit("byte check failed: " + why)

def git(*args):
    return subprocess.check_output(["git", *args])

def compare(path, expected):
    if path.is_symlink() or not path.is_file():
        reject(f"expected a regular capture, not a link or missing file: {path}")
    with path.open("rb") as stream:
        actual = stream.read(len(expected) + 1)
    if len(actual) != len(expected):
        reject(f"{path}: expected exactly {len(expected)} bytes")
    if actual != expected:
        at = next(i for i, (a, b) in enumerate(zip(actual, expected)) if a != b)
        reject(f"{path}: first byte mismatch at offset {at}")

if len(sys.argv) != 4:
    reject("supply three capture directories")
revision = git("rev-parse", "--verify", "HEAD^{commit}").decode().strip()
source = git("cat-file", "blob", revision + ":tests/exit42.laju")
spec = git("cat-file", "blob", revision + ":docs/vertical-slice.md")
source_sha = "46da79b7d85c7b481854c4c58f3708ad2512fb89b7d6569d6fc4a10f780d10ad"
output_sha = "de7c40a2373b1f7e6c4a42113cea1a4c3d2f19aabd9ce559cb535c70e0453179"
if len(source) != 33 or hashlib.sha256(source).hexdigest() != source_sha:
    reject("pinned source changed")
fence = b"`" * 3
block = re.search(rb"(?m)^" + fence + rb"text\n([0-9a-f\n]+?)^" + fence + rb"$", spec)
if not block:
    reject("missing published golden block")
try:
    golden = bytes.fromhex(block.group(1).decode("ascii"))
except ValueError:
    reject("malformed golden hex")
if len(golden) != 132 or hashlib.sha256(golden).hexdigest() != output_sha:
    reject("pinned golden changed")

seen = []
try:
    for directory in map(Path, sys.argv[1:]):
        compare(directory / "exit42.laju", source)
        output = directory / "exit42.elf"
        compare(output, golden)
        if any(output.samefile(previous) for previous in seen):
            reject(f"{output}: repeated output file")
        seen.append(output)
except OSError as error:
    reject(str(error))

print(f"byte comparison only: revision={revision} captures=3"
      f" source_sha256={source_sha} output_bytes=132 output_sha256={output_sha}")
PY
```

Exit zero means only that all three captured inputs and outputs match their
pinned bytes. Distinct paths are not proof of independent workers or of what
ran. As in the [reproducible-builds definition](https://reproducible-builds.org/docs/definition/),
compare independently produced artifacts under the same declared inputs.
Keep the comparison output with the worker records. Do **not** set
`gate.exit42` to `pass` on this check alone: the provenance, sandboxed
exit status and empty streams, canary and sentinel checks above still apply.

## Permitted wording before acceptance

Continuous integration audits the pinned 132-byte exit42 fixture. It does
not yet compile or execute the Laju compiler, no seed or manifest is
available, the exit42 gate is unpassed, and self-hosting is not proven.
