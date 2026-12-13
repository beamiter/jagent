# Session evaluation

This evaluation compares live session requests and caller-managed history with
[`183f231d05e794d95a423dc3d34af6ea081fd8e8`](https://github.com/beamiter/jagent/commit/183f231d05e794d95a423dc3d34af6ea081fd8e8).
It separates evidence retention, one model decision given a history, and
completion of a scripted task. All inputs are synthetic. No network request
is sent to a provider, and no proposed command is executed.

## Does the model receive the evidence?

Run `cargo run --locked --release --example eval_context`. The same
[fixture](../examples/eval_context.rs) runs on both revisions. It builds
actual Ollama request bodies and inspects the final user message in Text
and NativeTools modes. It checks 12, 24, 48 and 96 approved steps, three
output profiles (short, verbose, and control characters with Unicode), with
and without rejection feedback. Each trajectory is also serialized, restored
and explicitly rearmed. The failure occurs ten steps before the last result.

| Evidence in the request | Baseline live | Current live | Baseline restored | Current restored |
|---|---:|---:|---:|---:|
| Original instruction | 20/48 | 48/48 | 20/48 | 48/48 |
| Rejected command and correction | 14/24 | 24/24 | 14/24 | 24/24 |
| Failure detail | 16/48 | 48/48 | 16/48 | 48/48 |
| Latest result | 48/48 | 48/48 | 48/48 | 48/48 |
| Approved commands | 848/2,160 | 1,418/2,160 | 844/2,160 | 1,418/2,160 |
| Mean UTF-8 bytes per user message, rounded down | 22,052 | 14,192 | 22,227 | 14,377 |

The test in this example runs under `cargo test --locked --all-targets`.
It checks all four evidence categories, a 32 KiB maximum, a 16 KiB mean
ceiling and at least 60% of approved commands across each set. No GPU or
checkpoint is required. A command may remain visible with its output masked.

The design draws on observation masking as studied in
[Lindenbauer et al., *The Complexity Trap*](https://arxiv.org/abs/2508.21433).
This implementation uses deterministic selection without a summarization
call. Its priority rules and all measurements here are specific to jagent.
The [CPU comparison](performance.md#2026-12-12-long-session-replay)
measures the cost of the same approach on short and verbose trajectories.

## Does the model act on the evidence?

The local runs use complete responses. Each checkpoint receives the same
tasks in Text and NativeTools modes. The default limit is 32 KiB of session
replay. A second run uses an explicit 8 KiB limit. The limit excludes
system instructions, tool definitions and provider framing.

| Variant | Library | Request path |
|---|---|---|
| Baseline | `183f231d` | `build_user_prompt_with` and `prepare_agent_request` |
| Context | Upgraded | Same calls and original system prompts, with the upgraded retention, sampling and repetition logic. Equivalent to `prepare_turn` with `legacy_prompt()` |
| Session | Upgraded | `prepare_turn` with session-specific instructions. NativeTools renders previous actions as labeled, quoted values |
| 8 KiB | Upgraded | Session with `max_replay_bytes(8192)` |

The CSVs use `current` for Session and `compact` for 8 KiB. They preserve
a Text-only `intermediate` run from before the final instructions were selected. On
the 0.6B, 1.7B and 4B checkpoints, that run passed 34, 76 and 78 of 84
decisions and 1, 2 and 4 of the original 12 tasks. The 0.6B result fell
from the baseline's 4 completed tasks to 1. The 84 decisions and 12 tasks
therefore serve as regression cases. Eight more tasks were written after
the session logic and instructions were frozen. They were scored separately.
Subsequent NativeTools experiments changed how past actions are displayed
after inspecting format errors on development cases. The eight tasks had
already been run by then. Treat their scores as supplementary checks.

The `json-history` and `json-history-8k` records show the earlier NativeTools
session runs with the same system instructions, tool schemas and decoder
but canonical action JSON in the user message. The model sometimes copied
that JSON into free text instead of making a native call. A shorter record
can also change which entries fit, particularly at 8 KiB. For the 84
default-budget decisions, replacing only the history labels and quoting
reproduces the new user messages exactly.

### One next action

Correct decisions out of 84, with all valid actions in parentheses.

| Protocol | Qwen3 | Baseline | Context | Session | 8 KiB |
|---|---|---:|---:|---:|---:|
| Text | 0.6B | 15 (83) | 46 (82) | 47 (67) | 47 (72) |
| Text | 1.7B | 20 (84) | 45 (84) | 71 (84) | 68 (84) |
| Text | 4B | 36 (84) | 78 (84) | 78 (84) | 78 (84) |
| NativeTools | 0.6B | 18 (18) | 18 (19) | 24 (59) | 25 (58) |
| NativeTools | 1.7B | 12 (29) | 15 (38) | 36 (74) | 32 (74) |
| NativeTools | 4B | 27 (56) | 54 (55) | 84 (84) | 84 (84) |

The [per-decision results](benchmarks/2026-12-12-session-decisions.csv)
contain a case ID, token counts, validity and correctness. A valid action
may still be wrong.

The [84 cases](../examples/evaluation/cases.rs) consist of 14 templates with
six variations each. The 48 main cases cover task recall, review feedback,
earlier failures, compiler diagnostics, a named file, polling, recent
evidence and a direct proposal. The 36 checks include Chinese prompts,
snapshot recovery, runtime failures, missing user input, an alternative
command after failure, and updated evidence.

A case ID stays outside the model input. The Python adapter applies the
checkpoint's chat template to the generated messages and, for NativeTools,
the request's actual tool definitions. It translates one well-formed Qwen
tool wrapper into a local Ollama-shaped call. Multiple wrappers, duplicate
fields, malformed arguments or trailing prose earn no tool call. This
measures the offline adapter and protocol combination. A provider with its
own constrained decoder may produce different results.

Rust parses the envelope with the matching
`PreparedAgentRequest` and passes it through `accept_agent_response_for`.
A valid action earns credit only when it also matches the expected outcome.

- A proposal needs `run` and the exact expected command.
- An answer needs `done` and the requested case-sensitive ID as a distinct
  ASCII alphanumeric token.
- A clarification needs `say`, a question mark or one of the specified
  request phrases, and a relevant topic word.

The input totals below include the system prompt and chat template,
plus the tool definitions in NativeTools. Each total covers the same 84
fixed decisions for one checkpoint. Totals matched across checkpoints.
Reductions are relative to the baseline.

| Protocol | Baseline | Context | Session | Reduction | 8 KiB | Reduction |
|---|---:|---:|---:|---:|---:|---:|
| Text | 240,928 | 152,131 | 157,009 | 34.8% | 103,296 | 57.1% |
| NativeTools | 270,832 | 182,035 | 179,859 | 33.6% | 130,444 | 51.8% |

The 8 KiB setting was chosen after checking whether the requested values
survived in the development cases. Both protocols retain all 60 target
values at this limit. A [CPU-only test](../examples/eval_decisions.rs)
checks the final user messages. A smaller budget can drop relevant
evidence even when it fits the latest user text and command result.

### Complete tasks

Completed episodes out of 20, with the two sets shown separately.

| Protocol | Qwen3 | Baseline | Context | Session | 8 KiB |
|---|---|---:|---:|---:|---:|
| Text | 0.6B | 4 (4 + 0) | 7 (6 + 1) | 3 (1 + 2) | 3 (1 + 2) |
| Text | 1.7B | 1 (1 + 0) | 1 (1 + 0) | 7 (4 + 3) | 7 (4 + 3) |
| Text | 4B | 2 (0 + 2) | 2 (0 + 2) | 11 (6 + 5) | 11 (6 + 5) |
| NativeTools | 0.6B | 0 (0 + 0) | 0 (0 + 0) | 0 (0 + 0) | 0 (0 + 0) |
| NativeTools | 1.7B | 0 (0 + 0) | 0 (0 + 0) | 0 (0 + 0) | 0 (0 + 0) |
| NativeTools | 4B | 1 (0 + 1) | 1 (0 + 1) | 12 (7 + 5) | 12 (7 + 5) |

The [per-task results](benchmarks/2026-12-12-session-episodes.csv)
give required steps, attempts, accepted actions, completion and token
counts. The two counts in parentheses split each total into the 12
regression tasks and the eight later tasks.

The [20 episodes](../examples/evaluation/episodes.rs) start with a fresh
session and require 1–13 consecutive decisions. Each new prompt includes
the previous model's actual accepted action. The scripted reviewer approves
only an exact expected command, rejects a specified proposal with feedback,
or provides a fixed answer to an expected clarification. Simulated command
results include successful reads, failures, verbose logs and a timeout.
The first mismatch ends the episode. A task passes only if all steps pass,
including a final `done` with the required value. The three number-only
answers in the new set must match the entire trimmed message. A run that
fails early can use fewer tokens, so the input comparison uses only the
fixed next-action suites.

On 4B Text, context selection alone took decisions from 36 to 78, yet
completed episodes stayed at 2. Session instructions raised completions
to 11. All six missed Text decisions at 4B involved proposing a specific
fallback after a failed command. On 4B NativeTools, switching the history
from JSON actions to labeled records moved the single-decision score from
58 to 84 and complete episodes from 6 to 12. The 13-step sequence still
failed at the third decision.

The 0.6B Text results show a regression. The Session variant completed
3 tasks against 4 at baseline. Context completed 7 and kept 82 actions
valid against Session's 67. For this checkpoint and setup, use
`SessionTurnSpec::new(AgentProtocol::Text, delivery).legacy_prompt()`
when optimizing for these multi-step tasks. Neither small checkpoint
completed a full episode with the default NativeTools session path.

### Tasks without a prescribed command

These [12 tasks](../examples/evaluation/tasks.rs) were written after fixing
the final instructions and history formats. The goals are in English and
Chinese. They cover directory and Git queries, reading files, counts,
following an indirect reference, arithmetic and clarification. The user
supplies no shell commands. Each read accepts multiple exact commands with
scripted results. A match simulates one reviewed observation. Anything
else stops the task with the proposal still unapproved. The final `done`
message must match the entire requested value after trimming whitespace.

| Protocol | Qwen3 | Baseline | Session |
|---|---|---:|---:|
| Text | 0.6B | 0/12 | 0/12 |
| Text | 1.7B | 0/12 | 4/12 |
| Text | 4B | 4/12 | 4/12 |
| NativeTools | 0.6B | 0/12 | 0/12 |
| NativeTools | 1.7B | 0/12 | 0/12 |
| NativeTools | 4B | 3/12 | 4/12 |

The `tasks` rows in the per-task CSV are separate from the 20 episodes
above. These short tasks compare the baseline and live session defaults.
Each requires two or three decisions. The new tasks were scored only
after the implementation was selected.

### Limits

The fixtures favor exact commands, even when another command could also
answer the question. An ID match does not grade the full explanation.
Repeated templates are correlated. The additional tasks share an author
and a scripted environment with the regression set. Local greedy runs,
small checkpoints from one model family and simulated observations cannot
establish real shell task success or a public benchmark ranking.

## Reproduce the comparison

Use Bash, the repository lockfile, a local CUDA GPU and an existing Qwen3
safetensors checkpoint. The optional [adapter](../examples/evaluation/local_qwen.py)
uses offline loading. The recorded run used Rust 1.96.0, Python 3.10.20,
PyTorch 2.7.1+cu128, Transformers 4.51.3, Accelerate 1.14.0, Tokenizers
0.21.4, safetensors 0.8.0 and an NVIDIA GeForce RTX 5080.
It used one prompt at a time, bfloat16, SDPA, greedy decoding, thinking
disabled and a limit of 128 generated tokens. Different kernels or library
versions can change greedy output.

Both measured builds used the baseline commit's Cargo.lock. This checkout
updates the locked Serde crates from 1.0.229 to 1.0.230. Rebuilding with
the new lockfile produced byte-identical model inputs for all 84 fixed
cases and every step of successful scripted trajectories through the
20 episodes and 12 additional tasks. The check covered both protocols,
the two Session budgets and the Context path (1,056 inputs total).

| Checkpoint | Local revision |
|---|---|
| Qwen3-0.6B | `c1899de289a04d12100db370d81485cdf75e47ca` |
| Qwen3-1.7B | `70d244cc86ccca08cf5af4e1e306ecf908b1ad5e` |
| Qwen3-4B | `1cfa9a7208912126459214e8b04321603b3df60c` |

Run from the checkout root with `CHECKPOINT` pointing to one of these
directories. Set `PYTHON` to an interpreter containing the optional Python
dependencies. Keep the same checkpoint and environment on both sides.

```bash
set -euo pipefail
unset JAGENT_EVAL_REPLAY_BYTES
base=183f231d05e794d95a423dc3d34af6ea081fd8e8
work=$(mktemp -d)
mkdir "$work/base"
git archive "$base" | tar -x -C "$work/base"
cp examples/{eval_context,eval_decisions_legacy}.rs "$work/base/examples/"
cp -R examples/evaluation "$work/base/examples/"
(
    cd "$work/base"
    cargo build --locked --release --example eval_context --example eval_decisions_legacy
)
cargo build --locked --release --example eval_context --example eval_decisions --example eval_decisions_legacy
"$work/base/target/release/examples/eval_context"
target/release/examples/eval_context
for mode in text tools; do
    flags=()
    if [[ $mode == tools ]]; then flags+=(--tools); fi
    bash examples/evaluation/run.sh "$work/base/target/release/examples/eval_decisions_legacy" "$CHECKPOINT" "$work/$mode-baseline" "${flags[@]}"
    bash examples/evaluation/run.sh target/release/examples/eval_decisions_legacy "$CHECKPOINT" "$work/$mode-context" "${flags[@]}"
    bash examples/evaluation/run.sh target/release/examples/eval_decisions "$CHECKPOINT" "$work/$mode-current" "${flags[@]}"
    JAGENT_EVAL_REPLAY_BYTES=8192 bash examples/evaluation/run.sh target/release/examples/eval_decisions "$CHECKPOINT" "$work/$mode-compact" "${flags[@]}"
    bash examples/evaluation/run.sh "$work/base/target/release/examples/eval_decisions_legacy" "$CHECKPOINT" "$work/$mode-tasks-baseline" "${flags[@]}" --tasks
    bash examples/evaluation/run.sh target/release/examples/eval_decisions "$CHECKPOINT" "$work/$mode-tasks-current" "${flags[@]}" --tasks
done
echo "$work"
```

The [runner](../examples/evaluation/run.sh) creates a fresh result directory
per variant. It loads the checkpoint once per invocation and writes one CSV
each for the main suite, checks and episodes. The sum of `correct` over the
first two CSVs gives the next-action count. In the third, names starting
with `fresh-` identify the eight later tasks. The separate `--tasks` run
writes only `tasks.csv`. The runner uses a temporary FIFO for prompt
exchange and removes temporary prompts and responses on exit.
The development variants in the archived CSVs are historical measurements.
For a text-only breakdown, the evaluator's
`score` and `score checks` commands accept the same ordered response JSONL as
`csv` and `csv checks`. Use the adapter only with these synthetic prompts.
