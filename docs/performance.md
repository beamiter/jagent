# Request and streaming performance

These measurements cover local work inside the sans-IO core. They do not
measure provider generation speed, HTTP latency, terminal rendering, or total
task completion time. Both implementations preserve the same byte budgets,
protocol validation, and explicit command-review boundary.

## 2026-12-15 snapshot restoration

The [snapshot benchmark](../examples/bench_snapshot.rs) compares
[`18bbb3b`](https://github.com/beamiter/jagent/commit/18bbb3bf2941c5f1ccf30b01e4900dbf09303ab9)
with the updated validator. It now checks each observation against the
preceding approval and reads execution diagnostics in place. This avoids
two hash tables and repeated string formatting on failed commands.

| Outcomes for 63 commands | Baseline | Updated | Time change |
|---|---:|---:|---:|
| Normal exits | 55.136 µs | 37.783 µs | -31.5% |
| Cancelled with partial output | 209.389 µs | 68.135 µs | -67.5% |

Each operation clones a typed snapshot, restores the session and drops it.
Both fixtures have 127 entries and end at the turn limit. The example checks
that restoration preserves the encoded JSON outside the timed loop.
The timings exclude JSON encoding, decoding and storage.

Run `cargo +1.86.0 run --locked --release --example bench_snapshot` on both
revisions, copying the example into the baseline. Both builds used the same
lockfile. The [raw samples](benchmarks/2026-12-15-snapshot-cpu.csv) record
nine interleaved processes per build on one pinned Linux CPU. Each cell
shows the median of those processes. Each process reports the median of
11 batches of 300 operations after three warmups. Shared host load can
affect small differences.

## 2026-12-15 session replay and snapshot accounting

The [session benchmark](../examples/bench_session.rs) compares
[`8385f46`](https://github.com/beamiter/jagent/commit/8385f462d18de61fca277f139fba9ac71bad8c9d)
with the updated replay, observation and redaction code. Plain command
strings avoid a temporary JSON allocation during replay and can be borrowed
when scanning for secrets. Snapshot accounting measures the observation
envelope with Serde and counts escaped sample bytes directly. The serialized
snapshot format is unchanged.

| Steps | Output per step | Baseline full loop | Updated full loop | Time change |
|---:|---:|---:|---:|---:|
| 5 | 40 B | 75.673 µs | 79.228 µs | +4.7% |
| 60 | 40 B | 2.517 ms | 2.446 ms | -2.8% |
| 240 | 40 B | 16.475 ms | 15.529 ms | -5.7% |
| 60 | 3,900 B | 5.274 ms | 5.063 ms | -4.0% |
| 240 | 3,900 B | 22.170 ms | 21.498 ms | -3.0% |

Run `cargo run --locked --release --example bench_session` on each revision.
The full loop includes simulated approvals and Text request preparation
through the caller-managed Ollama path at every step. Final prompt byte
counts agreed in all five workloads. Both binaries used Rust 1.100.1 and
the same lockfile. Runs were interleaved on one pinned Linux CPU. Each cell
uses the median of nine processes per build, each reporting a median over
11 batches after three warmups. The [raw samples](benchmarks/2026-12-15-session-cpu.csv)
include the run order and separate session maintenance and last-request
timings. Individual runs varied on the shared host. Small differences may
reflect contention. This benchmark does not measure the new response receiver
or model generation.

## 2026-12-12 long session replay

The [session benchmark](../examples/bench_session.rs) compares
[`183f231d`](https://github.com/beamiter/jagent/commit/183f231d05e794d95a423dc3d34af6ea081fd8e8)
with this checkout. Each step parses a synthetic proposal, simulates review
and records successful output. The full loop also renders a Text replay,
redacts it and builds an Ollama request before every step and once at the
end. Both builds use the caller-managed `prepare_agent_request` path to
isolate the session changes.

| Steps | Output per step | Baseline full loop | Current full loop | Time change |
|---:|---:|---:|---:|---:|
| 5 | 40 B | 59.7 µs | 61.2 µs | +2.6% |
| 60 | 40 B | 2.011 ms | 2.068 ms | +2.8% |
| 240 | 40 B | 12.782 ms | 13.230 ms | +3.5% |
| 60 | 3,900 B | 6.787 ms | 4.438 ms | −34.6% |
| 240 | 3,900 B | 28.445 ms | 18.816 ms | −33.8% |

Retention has a CPU cost. Over 240 short steps, maintaining the session alone
took 0.816 ms before and 1.006 ms after. For 240 verbose steps, the last
user message shrank from 32,357 to 16,512 UTF-8 bytes and the final request
preparation fell from 112.7 to 71.4 µs. The [evidence checks](evaluation.md)
measure which information survives the shorter replay.

Run `cargo run --locked --release --example bench_session` on both revisions,
copying the example into the baseline. Both builds used Rust 1.96.0 and
the baseline commit's lockfile (Serde 1.0.229). Each process reports
the median of 11 batches after three warmups. The table uses the median
of three processes per revision on one pinned Linux CPU. The order was
baseline, current, current, baseline, baseline, current.
The [process measurements](benchmarks/2026-12-12-session-cpu.csv)
include all three operations in nanoseconds. Host contention can affect
small differences.

## 2026-12-02 terminal context serialization

Selected terminal blocks now serialize directly from typed fields. Both
release builds used Rust 1.97.1, the repository lockfile and one pinned Linux
CPU. The table shows the median of 21 batches per variant through
`agent_user_prompt`.

| Terminal output fixture | Before | After | Time reduction |
|---|---:|---:|---:|
| Short output with Unicode text | 4.570 µs | 2.741 µs | 40.0% |
| 49,000 bytes of plain output | 345.443 µs | 196.702 µs | 43.1% |
| 64 KiB with controls, quotes and Unicode text | 2.556 ms | 1.896 ms | 25.8% |
| Output with repeated closing delimiters | 267.792 µs | 234.058 µs | 12.6% |

The complete composed prompts matched by SHA-256 in all four fixtures.

## 2026-12-02 history role pruning

History preparation removes a leading run of assistant turns before reversing
the kept window. The benchmark ran the same reporting API over 40 short
Unicode messages on the same pinned Linux CPU with Rust 1.97.1. Each value
is the median of 21 batches of 18,000 preparations per build.

| Role sequence | Before | After | Time reduction |
|---|---:|---:|---:|
| Assistant only | 5.307 µs | 4.018 µs | 24.3% |
| 28 assistant turns before the first user turn | 5.331 µs | 4.516 µs | 15.3% |
| Alternating user and assistant turns | 4.643 µs | 4.690 µs | −1.0% |

Retained messages and history accounting matched in all three comparisons.

## 2026-12-02 session prompt rendering

Retained turns now write directly into the final prompt buffer. The two
release builds differed only in session rendering and used Rust 1.97.1, the
repository lockfile and the same pinned Linux CPU.

| Session fixture | Before | After | Time reduction |
|---|---:|---:|---:|
| 5 short dialogues with a command observation | 3.200 µs | 1.028 µs | 67.9% |
| 60 dialogues with mixed terminal evidence and compacted history | 53.709 µs | 47.963 µs | 10.7% |
| 18 dialogues with quote, control and Unicode characters in replies | 75.220 µs | 68.111 µs | 9.5% |
| One 16,240-byte Unicode user instruction | 1.610 µs | 0.723 µs | 55.1% |

The table reports medians over 21 batches per variant. Each batch rendered
the same session 2,000–16,000 times. Process order was before/after/after/
before/before/after. Both Text and NativeTools prompts matched by SHA-256 in
each fixture, including the omission markers and closing instructions.

## 2026-12-02 history elision comparison

The updated history fitter reuses JSON byte counts for unchanged portions of
each candidate sample. Both release builds used Rust 1.97.1 and the repository
lockfile on the same pinned Linux CPU. The before and after builds differed
only in the history-fitting source and its tests.

| Request history | Before | After | Time reduction |
|---|---:|---:|---:|
| 40 turns × 5,320 bytes, redaction disabled | 0.815 ms | 0.811 ms | 0.5% |
| Same history, default redaction enabled | 1.455 ms | 1.456 ms | −0.1% |
| One 192 KiB escape-heavy turn, redaction disabled | 3.015 ms | 2.358 ms | 21.8% |

The table reports the median of 21 batches per build. Each batch prepared 120
requests, using the existing [`bench_requests` example](../examples/bench_requests.rs).
The processes ran before/after/after/before/before/after. The fitting tests
compare the retained sample and encoded size against exhaustive Serde JSON
measurements across UTF-8 boundaries and both sides of the elision marker.

## 2026-10-26 comparison

Baseline: `d5492320686879c8b92106d2e31e4293ff125a5a`.
Updated: the request-history and streaming changes in this revision.
Both variants used Rust 1.99.1 release builds on the same shared Linux host.
Compilation time is excluded. Host contention was visible, so treat the
numbers as a reproducible workload comparison, not a performance SLA.

### Request preparation

The updated path borrows the already prepared history instead of cloning and
bounding it a second time, and reuses encoded-size accounting. It independently
validates the prepared window before provider encoding and retains the final
transport-envelope validation. Invalid configuration is rejected before the
redaction scan.

| Input | Baseline per request | Updated per request | Time reduction |
|---|---:|---:|---:|
| 40 turns × 5,320 bytes, redaction disabled | 2.390 ms | 0.848 ms | 64.5% |
| Same history, default redaction enabled | 3.783 ms | 2.112 ms | 44.2% |
| One 192 KiB escape-heavy turn, redaction disabled | 4.048 ms | 3.096 ms | 23.5% |

The comparison ran baseline/updated/updated/baseline processes. Each process
used eight warmups and seven batches of 120 preparations per workload. The
table uses the median of the fourteen per-batch average timings for each
variant. The default-redaction row retains the actual production default;
the other rows isolate preparation costs with redaction disabled explicitly.

The public builders and optimized path are also checked for identical request
bytes across 120 combinations of provider, protocol, delivery, system-prompt
choice, and history shape. Speed alone is not a correctness gate.

- Harness: [`examples/bench_requests.rs`](../examples/bench_requests.rs)
- Raw data: [`2026-10-26-request-preparation.txt`](benchmarks/2026-10-26-request-preparation.txt)

### Streaming parsing

The workload is a 282,081-byte OpenAI-compatible SSE response with 2,000 text
deltas. Each row measures 50 complete parses. Complete lines can now be
borrowed from incoming chunks, fragmented-line/SSE buffers retain capacity,
and tool fragments avoid redundant JSON cloning. Small chunks retain a
lightweight byte path so scanning overhead does not erase the improvement.

| Transport chunk | Baseline, 50 parses | Updated, 50 parses | Time reduction |
|---|---:|---:|---:|
| 1 byte | 410.210 ms | 343.293 ms | 16.3% |
| 64 bytes | 235.691 ms | 203.611 ms | 13.6% |
| 4,096 bytes | 244.112 ms | 187.818 ms | 23.1% |
| Whole response | 232.844 ms | 187.042 ms | 19.7% |

These are individual measured runs per chunk size, not confidence intervals.
The recorded streaming comparison used a separate harness lockfile with
`serde_json 1.0.154` and `regex 1.13.1`, held constant for both variants. The
repository lockfile uses `serde_json 1.0.151`; the checked-in example reproduces
the workload, while exact timing can differ with that dependency graph. The
[recorded harness lockfile](benchmarks/2026-10-26-stream-Cargo.lock) preserves
the dependency versions used for the table.
Tests separately check all two-chunk split points for representative text,
tool, UTF-8, BOM, CRLF, EOF, and failure fixtures, together with exact budget
boundaries. Progress counters are diagnostics and do not change acceptance.

- Harness: [`examples/bench_stream.rs`](../examples/bench_stream.rs)
- Raw data: [baseline](benchmarks/2026-10-26-stream-before.txt) and
  [updated](benchmarks/2026-10-26-stream-after.txt)

## Reproduce locally

Run from the checkout you want to measure:

```text
cargo run --locked --release --example bench_requests
cargo run --locked --release --example bench_stream
```

The fixtures use an invalid/local endpoint only to build request values; no
request is sent and no command is executed. For a baseline comparison, create
a separate checkout at the baseline SHA, copy these two example files into
its `examples/` directory, and run the same commands. Keep compiler, build
profile, machine, and workload fixed; alternate baseline/updated runs and
compare repeated samples. Do not benchmark concurrent builds.
