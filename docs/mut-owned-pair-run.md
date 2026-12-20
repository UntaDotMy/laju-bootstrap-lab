# Reading mutable owned i32 pair CI evidence

The exact source and workflow are at `b799cf65fbbbbf4ebd6d76cd6ac3d431ddbc4d86`. This follow-up adds documentation only. The terminal `MUT-OWNED-I32-PAIR-EVIDENCE` must confirm 267 compile cases (53 accepted, 211 ordinary refusals and three valid existing destinations), 19 byte-equivalence groups, 12 unchanged sentinels and 25 allowlisted native trials.

The separate ordinary, immutable and mutable compiler variants use the unchanged bridge interface and runner. Native input stays empty or one byte. Two-read source cases are compile-only. The overflow test distinguishes expected arithmetic termination from incorrect fallthrough, not the exact moment of a physical store. The experiment does not establish generic arrays, borrows, lexer support, compiler self-build, a release, or performance against Rust.
