# Reading shared-record CI evidence

Reviewed source and workflow are staged at `d7b1667337bd9a2474e3351fd1dc3b78e0465280`. This follow-up changes documentation only. A valid exact-head run first replays 5 original, 31 declaration, and 27 owned-record compiler cases, and 6 owned-record native cases. It then records 39 new compiler cases and independent physical verification of 3 executable files before 9 native runs using the approved hashes. The terminal `SHARED-RECORDS-EVIDENCE` joins the build, compile and runtime results. It is necessary in addition to job success.

The scoped experiment covers immutable record borrowing on one hosted Linux runner. Self-hosting, generic references, other platforms and release benchmarks remain separate.
