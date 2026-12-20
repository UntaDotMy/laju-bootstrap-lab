# Reading owned-record CI evidence

This branch tests one bounded Stage 0 compiler experiment on hosted Ubuntu x86-64. The exactly reviewed source and workflow were first staged at `34421b6b6932b703a5488a119d60c3403d8b9e21`; this documentation commit adds no code or test changes.

Use the run's `OWNED-RECORDS-EVIDENCE` record for the exact commit. It must include 5 original and 31 leading-declaration checks, 27 owned-record compile checks, a physical check of both generated programs, and 6 native executions. Check the kernel, runner image, compiler identity, and supervisor wall times in the same run. Any partial record or green job with no receipt is not validation of this gate.

These are temporary bootstrap lab results, not results for a Linux or Windows release, Seed A acceptance, or a benchmark.
