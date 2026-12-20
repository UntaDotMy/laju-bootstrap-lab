# Reading owned i32 pair CI evidence

The exact isolated source and workflow are staged at `0f397c5710bd40645cced524fa72c95631b74ece`. This follow-up adds documentation only. Inspect the terminal owned-pair result from the exact workflow commit: 160 compile cases (29 accepted, 128 ordinary refusals, three valid existing destinations), eight raw-byte comparison groups and 11 sentinel checks. Only separately approved artifacts can enter the 19 native trials.

The one-byte application and its independent scalar control use only the existing runner input contract. The two-read sources are compile cases only; this run never supplies two bytes to an application. The experiment covers a small immutable owned i32 pair with literal selectors, not general arrays, borrowed slices, the compiler lexer, self-hosting, Seed A, a release, or a Rust benchmark.
