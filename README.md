# Laju Stage 0 bootstrap lab

Public, isolated Linux x86-64 experiments for bootstrapping [Laju](https://github.com/UntaDotMy/laju). This is not the Laju release repository and does not publish a compiler binary. The temporary bridge translates only pinned, reviewed Laju source to C during the experimental compiler build. The tested Stage 0 compiler itself emits the example Linux executables; those outputs are checked independently before native execution.

## Verified CI evidence

| Gate | Result | Exact CI run |
| --- | --- | --- |
| Initial reproducibility check | Three separate hosted Linux runners agreed on the compiled Stage 0 and byte-identical 132-byte outputs for exit 42 and exit 41. | [Runner matrix](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50576562000) |
| Leading record declarations | 31 compiler cases, including old/new controls. | [Declarations](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50578473918) |
| Owned immutable fields | 27 compiler cases and six native executions. | [Owned fields](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50579487946) |
| Shared immutable record read | 39 compiler cases, nine native executions and seven retained byte-identical outputs. | [Shared record](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50580929319) |
| Emitter compaction and checked literal slices | 53 compiler cases, 21 native executions and 14 byte-identical comparisons. | [Checked slices](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50581714326) |
| One forward leaf-helper call | Prior-only mode refuses the real forward examples; opt-in mode passes 41 compiler cases and 10 native executions. Six existing-output comparison groups match. | [Forward helper](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50590267908) |
| Small owned i32 array | 160 compiler cases and 19 native executions; one-byte dynamic array and scalar control agree. Eight byte-equivalence groups match. | [Owned i32 pair](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50592319757) |
| Mutable owned i32 pair | 267 compiler cases and 25 native executions. Mutable literal-index stores match scalar controls; immutable mode refuses the same writes. | [Mutable i32 pair](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50593539350) |
| 65th completed helper | 103 compiler cases and 16 native executions. The opt-in 65-helper cases run; the original 64-helper outputs stay byte-identical and helper 66 is refused. | [Helper 65](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50596302375) |
| Up to 75 completed helpers | 117 compiler cases, 13 native executions, 15 byte-parity groups and seven existing-output checks. Only the opt-in mode accepts the 75-helper cases; helper 76 is refused. Candidate build 1.007 s; supervised compiler and application test total 17.954 s. | [Helpers 66–75](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50597881763) |
| Checked literal byte slice with 75-helper controls | 86 compiler cases, 14 native executions, 10 byte-parity groups and five existing-output checks. One-byte input selects different bytes in the literal; invalid indices are rejected. Candidate build 0.930 s; supervised compile and application tests 14.486 s. The real `peek` compiler function was not tested. | [Literal byte slice](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50602662822) |
| Owned i32 field mutation (compile only) | 19 compiler cases, three byte-identical historical comparisons and two unchanged existing-file checks. The candidate worker built in 0.832 s; summed supervised compiler cases took 2.115 s. No generated application was run. | [Owned field mutation](https://github.com/UntaDotMy/laju-bootstrap-lab/actions/runs/50629905320) |

The exact CI runs link to the experiment commits and logs. Inspect the final structured evidence, not just a green check. A passing gate includes the expected refused inputs and proof that existing output files were not overwritten where that behavior is tested. Later runs replay their predecessors before accepting new outputs. See the [latest experiment scope](https://github.com/UntaDotMy/laju-bootstrap-lab/blob/76789db9862c0039c561853e7c38eb9b0a4a0885/docs/checked-slice-native-lab.md).

## What remains unverified

The original mixed-parameter `peek` function and the full compiler source remain uncompiled by the lab's Stage 0. This evidence does not establish Stage 1, self-hosting, a formal seed, Windows support, or a release. Sandbox timings include the runner's supervision and are not benchmarks against Rust or Cargo.
