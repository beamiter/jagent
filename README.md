# jagent

[![CI](https://github.com/beamiter/jagent/actions/workflows/ci.yml/badge.svg)](https://github.com/beamiter/jagent/actions/workflows/ci.yml)
![MSRV](https://img.shields.io/badge/MSRV-1.86-dea584.svg)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

`jagent` is a review-first, sans-IO Rust core for terminal AI agents. It owns
the bounded session state machine, provider wire formats, protocol parsing,
request preparation, streaming accumulation, and command-review invariants.
Your integration owns HTTP, process execution, durable storage, and UI.

For ambient UI, `AgentState::activity()` exposes a content-free `AgentActivity`
summary. An idle `Ready` session returns `None`; working, review, finished, and
gone phases contain no command or model text and do not authorize execution.

[jsh](https://github.com/beamiter/jsh) and
[forge](https://github.com/beamiter/forge) use it directly.
[jterm_core](https://github.com/beamiter/jterm_core) carries the shared
integration used by anvil, ember, forge, and frost.

| Capability | Contract |
|---|---|
| Providers | Anthropic Messages, OpenAI-compatible Chat Completions, and Ollama `/api/chat` |
| Action protocols | Strict JSON-in-text and provider-native tools |
| Delivery | Bounded complete-response decoding and incremental SSE/NDJSON streaming |
| Long tasks | Prioritized session replay, bounded command output, and repeated-step diagnostics |
| Task planning | Validate dependencies and select ready tasks within a host's concurrency limit |
| Execution | Never performed by this crate; every command becomes a proposal requiring explicit approval |
| Runtime coupling | None: no HTTP client, async runtime, process, PTY, storage, or UI dependency |
| Rust baseline | Rust 1.86 (edition 2021) |

Documentation:

- [Integration guide](docs/integration-guide.md) — transport, streaming,
  review, failure, and persistence ownership.
- [Quickstart example](examples/quickstart.rs) — a complete non-streaming Text
  turn with a local response fixture.
- [Streaming example](examples/streaming.rs) — chunked native-tool streaming
  through the same review state machine.
- [Recovery example](examples/recovery.rs) — retry identity, late callbacks,
  content-free progress, restored review, and task completion.
- [Long task example](examples/long_task.rs) — a compiler error preserved
  across a dozen verbose reports, with incremental input and redaction.
- [Parallel plan example](examples/parallel_plan.rs) — resume a two-worker
  plan, retry a failed task, and unlock review after verifying all results.
- [Session evaluation](docs/evaluation.md) — reproducible context checks and
  optional offline model comparisons.
- [Migration notes](docs/jterm4-migration.md) — compatibility guidance for
  `jterm_core` and existing terminal consumers.
- [Changelog](CHANGELOG.md) — release history and compatibility notes.
- [Performance measurements](docs/performance.md) — reproducible local
  request-preparation and streaming benchmarks with their scope and limits.

## Quick start

The checkout's new `AgentSession::prepare_turn` API builds a request for a
live model attempt. For caller-managed history or custom system instructions,
use `prepare_agent_request` with `AgentRequestSpec`.

1. Submit user input and select a protocol and delivery mode with
   `SessionTurnSpec`. Optionally attach an environment and a selected block.
2. Call `session.prepare_turn`, inspect the replay and redaction reports,
   then call `turn.into_transport()` to get the HTTP request and its receiver.
3. Send the request with your transport. After checking the HTTP status, feed
   response chunks to the receiver. At EOF call `finish` or use
   `finish_with_report` to retain token counts even on an invalid action.
   Use `fail` on transport errors. All callbacks check the originating attempt.
4. Present each proposal for review. Only an explicit approval yields an
   `ApprovedCommand`. The integration owns execution and reports the result.

Run the repository example:

```text
cargo run --example quickstart
```

It performs no network or process I/O. It builds a request for a loopback
OpenAI-compatible endpoint, checks the preparation report, then feeds a local
response fixture through the review state machine.

```rust
use jagent::{
    AgentDelivery, AgentProtocol, AgentSession, ChatConfig, EnvironmentMeta,
    ModelOutcome, Provider, SessionTurnSpec,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protocol = AgentProtocol::Text;
    let mut session = AgentSession::new(8);

    // A labeled synthetic secret makes the default redaction observable.
    const SECRET: &str = "documentation-only-password";
    session.submit_user(format!(
        "show the current directory; an accidental setting was pasted: password=\"{SECRET}\""
    ))?;

    let environment = EnvironmentMeta {
        cwd: "/workspace/jagent".into(),
        shell: "bash".into(),
        os: "linux".into(),
        git: None,
    };
    let spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete)
        .environment(&environment);

    let config = ChatConfig {
        provider: Provider::OpenAiCompatible,
        api_key: None,
        model: "local-agent".into(),
        base_url: "http://127.0.0.1:1234".into(),
        max_tokens: 512,
        temperature: Some(0.0),
    };
    let turn = session.prepare_turn(&config, spec)?;
    let prepared = &turn.prepared;
    assert_eq!(turn.prompt_report.included_turns, 1);

    assert_eq!(
        prepared.request.url,
        "http://127.0.0.1:1234/chat/completions"
    );
    assert!(prepared.report.redaction_enabled);
    assert_eq!(prepared.report.history.changed_history_turns, 1);
    assert_eq!(prepared.report.history.omitted_history_turns, 0);
    assert!(!prepared.request.body.contains(SECRET));

    // A real integration sends the request and checks the HTTP status.
    // This local fixture supplies the response bytes directly.
    let (_request, mut reply) = turn.into_transport();
    let response_bytes = br#"{
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "{\"action\":\"run\",\"command\":\"pwd\"}"
            },
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 20, "completion_tokens": 8}
    }"#;
    for chunk in response_bytes.chunks(13) {
        reply.push(chunk);
    }
    // Record provider counts before propagating any action error.
    let (result, report) = reply.finish_with_report(&mut session);
    assert_eq!(report.usage.and_then(|u| u.input_tokens), Some(20));
    assert_eq!(report.received_bytes, response_bytes.len());
    assert!(report.turn_consumed);
    let outcome = result?;

    let ModelOutcome::Proposal {
        id,
        command,
        danger,
    } = outcome
    else {
        panic!("fixture should produce a command proposal");
    };
    assert_eq!(command, "pwd");
    assert!(danger.is_none());

    // Approval only yields a value. jagent never starts the command.
    let approved = session.approve(id)?;
    assert_eq!(approved.command, "pwd");

    // After the integration deliberately executes the approved value, it
    // records the real exit status and output. Here both are simulated.
    session.observe(approved.proposal_id, 0, "/workspace/jagent\n")?;
    Ok(())
}
```

The [same receiver](docs/integration-guide.md#receive-a-session-response)
handles complete JSON, SSE and NDJSON. It exposes progress without revealing
partial model output. For a UI that renders text as it arrives, keep using
`turn.prepared.response_stream()` and `accept_agent_response_for`.

`EnvironmentMeta` and optional `BlockContext` values are JSON-encoded inside
the user role. They are never interpolated into system instructions. Default
request preparation redacts the outbound `Message`; it does not mutate the
session transcript or claim to be a complete DLP system.

The session instructions distinguish a question for the user from a final
answer. NativeTools shows previous commands and messages as labeled, quoted
values. To retain the original built-in instructions and canonical JSON
history, use `spec.legacy_prompt()`. Both options keep the replay budget,
redaction and command review. [Offline comparisons](docs/evaluation.md)
show why it is worth measuring complete tasks with the model you deploy.

## Long-running tasks

After review, use `session.observation_stream(approved.proposal_id)` to
ingest terminal bytes as they arrive. A collector buffers less than 8 KiB of
input, even for an unbounded line. Finish it with a real exit code or a
typed failure. The 4 KiB sample can preserve a diagnostic that would otherwise
be lost between the beginning and end of a failed command's output.

The 32 KiB session replay favors the user's current instruction, corrections,
recent results and the latest failure. When the user compares two named
files, it also prioritizes both reads, even for a request like
`比较old.toml和new.toml的版本`.
Under pressure, a verbose older observation can retain its command and exit
status with a marker in place of its output. `turn.prompt_report` counts
these changes separately from `turn.prepared.report`, which covers provider
preparation and redaction. `session.repetition()` flags repeated commands and
outcomes for reassessment. Approval, cancellation and turn limits stay with
the normal state machine.

For a smaller context, `spec.max_replay_bytes(12 * 1024)` sets a strict
UTF-8 budget for this part of the prompt. If the latest user text and
current result cannot fit, preparation reports the minimum required size
and leaves the attempt live. Account for the system prompt, optional
terminal context, wire encoding and model token limits separately.

For a model-specific input limit, call
[`prepare_turn_with_token_budget`](docs/integration-guide.md#fit-a-model-input-budget).
Give it the available input tokens after reserving output space and a local
counter that applies the model's chat template to the redacted provider
body. It measures up to six candidates and returns the first fitting turn
and its count. The attempt stays live if counting fails or the required
evidence cannot fit.

Run the [worked example](examples/long_task.rs) and the deterministic
[retention checks](docs/evaluation.md) locally. The last command checks
which answer IDs reach the final user message. None requires a model.

```text
cargo run --locked --example long_task
cargo run --locked --example eval_context
cargo run --locked --example eval_decisions -- evidence
```

## Streaming

Use `AgentDelivery::Streaming` on a live session. With caller-managed history,
select streaming as shown below. In both paths the prepared request creates
the matching `AgentStream`.

```rust
# use jagent::{prepare_agent_request, AgentProtocol, AgentRequestSpec, ChatConfig, Message, Provider};
# fn example(history: &[Message]) -> Result<(), Box<dyn std::error::Error>> {
# let config = ChatConfig::new(Provider::OpenAiCompatible);
let protocol = AgentProtocol::Text;
// Before starting transport, capture this turn's identity:
// let attempt = session.model_request_token().expect("model turn is live");
let prepared = prepare_agent_request(
    &config,
    AgentRequestSpec::new(history, protocol).streaming(true),
)?;
let mut response_stream = prepared.response_stream()?;

// Send `prepared.request` with your transport. For each received chunk:
// for event in response_stream.push(chunk) { render(event); }
// At transport EOF:
// for event in response_stream.finish() { render(event); }
// let response = response_stream.into_response()?;
// let outcome = session.accept_agent_response_for(&attempt, &response)?;
# let _ = (&prepared.request, &mut response_stream);
# Ok(())
# }
```

`push` and `finish` return the underlying `StreamEvent`s unchanged while the
wrapper accumulates a high-level response. `into_response` succeeds only after
`Done`. Protocol failure, premature EOF, or a native tool call in Text mode
fails closed. A streamed `ToolCall` event is not execution authorization;
integrations should act only on the proposal produced after successful
response conversion and session ingestion. `parse_response` rejects a request
prepared for streaming, and `response_stream` rejects one prepared for a
complete response body. `AgentStream::protocol` reports the bound protocol and
`is_complete` reports whether the low-level `Done` marker was observed;
`into_response` remains the authoritative final validation step.

Run the no-I/O native-tools companion to exercise arbitrary chunk boundaries,
stream completion, response conversion, and proposal approval:

```text
cargo run --example streaming
```

`stream.progress()` returns a `StreamProgress` snapshot with inspected bytes,
payload frames, emitted text bytes, accepted argument bytes, opened tool calls,
and completion/failure flags. It contains no model text or credentials. A
completed transport can still have a protocol mismatch, so `into_response`
remains the final stream check before session ingestion.

## Scheduling concurrent tasks

Use [`TaskPlan::ready_tasks_with_limit`](docs/integration-guide.md#schedule-concurrent-tasks)
to select work in declaration order. With a limit of four and three tasks
running, the plan offers at most one new task. The host manages workers,
approvals and result verification. Run the local example with
`cargo run --locked --example parallel_plan`.

## Retries and restored sessions

`SessionResponse` carries the `ModelRequestToken` for each attempt. If you use
the direct decoding APIs, keep that token with the request and return it to
`accept_agent_response_for` or `model_failed_for`. Tokens distinguish attempts
even when the session returns to `AwaitingModel`.

- Success, failure, cancellation, and dropping the originating session retire
  its token. `is_active()` is a cooperative cancellation hint for transport.
- A retry or subsequent model turn creates a new identity. A late callback
  returns `ModelRequestError::StaleRequest` without changing the transcript,
  turn budget, or pending proposal.
- Restoring a pending model call records its unknown result and leaves no
  active request token. Reconcile its existing owner before explicitly calling
  `retry_model` to rearm ingestion. A restored approval card requires review.

The existing unguarded ingestion methods remain available for synchronous
integrations that guarantee callback ordering. This upgrade does not change
the snapshot wire format or add an HTTP/runtime dependency.

Run the complete no-I/O recovery fixture:

```text
cargo run --example recovery
```

## Native tools

Set `AgentProtocol::NativeTools` on `SessionTurnSpec` or `AgentRequestSpec`.
`prepare_agent_request` selects the matching tool-aware system prompt and
provider schema, and its prepared response path retains that protocol.
`AgentResponse` then contains a `ToolResponse`, but the session still converts
`run` into the same reviewed proposal as Text mode.

All built-in providers support the two agent protocols and their streaming
forms:

| Provider | Text | NativeTools | Streaming |
|---|---:|---:|---:|
| Anthropic Messages | Yes | Yes | Yes |
| OpenAI-compatible Chat Completions | Yes | Yes | Yes |
| Ollama `/api/chat` | Yes | Yes | Yes |

Ollama uses the function schema documented by its
[`/api/chat` API](https://docs.ollama.com/api/chat) and
[tool-calling guide](https://docs.ollama.com/capabilities/tool-calling), while
omitting the undocumented `tool_choice` field. Exactly one tool call is
required; zero, multiple, malformed, token-limited, or protocol-mismatched
calls fail closed.

## Capability discovery

Split integrations can exchange one bounded, non-sensitive capability token
before choosing a wire protocol. `agent_capabilities(provider)` emits the
version-1 compatibility form that existing 0.7 peers understand. After a peer
token has been decoded, `agent_capabilities_for_peer` emits the same provider
matrix in that peer's schema version. `negotiate` selects the first mutually
supported protocol from the caller's preference order and never guesses a
fallback:

```rust
use jagent::{
    agent_capabilities, agent_capabilities_for_peer, AgentCapabilities,
    AgentDelivery, AgentProtocol, Provider,
};

let first_contact = agent_capabilities(Provider::Ollama);
assert_eq!(first_contact.version(), 1); // safe for an unprobed 0.7 peer
let peer = AgentCapabilities::from_wire(
    "jagent-agent/2;modes=text+complete,native-tools+streaming",
)?;
let local = agent_capabilities_for_peer(Provider::Ollama, peer);
assert_eq!(local.version(), peer.version());
let protocol = local
    .negotiate_with(
        peer,
        &[AgentProtocol::NativeTools, AgentProtocol::Text],
        AgentDelivery::Complete,
    )
    .ok_or("no mutually supported Agent protocol")?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

Version 2 tokens list exact protocol/delivery pairs, so a peer can advertise
`jagent-agent/2;modes=text+complete,native-tools+streaming` without falsely
claiming either crossed combination. Strict version-1 tokens such as
`jagent-agent/1;protocols=text;delivery=complete` remain accepted and retain
their historical Cartesian-product meaning. Names, duplicates, non-canonical
ordering, empty sets, unknown fields/versions, whitespace, and values over 256
bytes are rejected. Tokens contain no endpoint, credential, model, transcript,
or terminal context. Capability agreement selects only an encoding; it never
authorizes a tool call or command. Do not send the opt-in
`agent_capabilities_v2` value to an unprobed peer: an older peer correctly
rejects it as an unsupported version. If a future provider matrix is not a
Cartesian product, compatibility-first v1 emission chooses a representable
subset and may omit a usable mode; it never invents a crossed combination.

## Safety invariants

1. Generated commands are never executed by this crate. Approval returns an
   `ApprovedCommand`; the caller must deliberately hand it to an executor.
2. Ambiguous JSON fails closed. Outbound request validation and inbound
   complete responses, streaming frames, text actions, and native-tool
   arguments reject duplicate object members at every depth instead of
   inheriting a parser's first/last-value rule. The private serde_json RawValue
   escape key is rejected before a feature-unified decoder can reparse its
   string; parse failure never becomes a command proposal.
3. Transcripts, observations, request history, encoded prompt contexts,
   response envelopes, streamed frames, model text, and tool arguments are
   byte-bounded.
4. Terminal output and environment metadata travel as explicitly untrusted
   user-role data, never as system instructions. Context budgets are enforced
   after JSON encoding, and untrusted values cannot spell their raw enclosing
   closing tag.
5. Every proposal requires explicit approval. `is_auto_approvable` remains as
   a compatibility hook and always returns `false`.
6. Snapshot restore revalidates transcript bounds, command shape, model-turn
   accounting, strictly increasing proposal IDs, final-turn state bindings,
   and the adjacent proposal/observation lifecycle. Persisted text cannot
   cover an older approval card or erase an approved command's outcome.
7. Native tool calls are withheld by the low-level stream parser until their
   enclosing response completes. Token-limited output is never promoted to an
   action.

`is_dangerous` provides review warnings only. It neither authorizes nor blocks
execution, and command-text heuristics cannot prove what a configured shell,
alias, function, or helper will do. Its network-content warning follows a
pipeline through intermediate filters before an interpreter, rather than
assuming one benign-looking stage makes downloaded bytes trustworthy. It also
looks through a bounded chain of `xargs` dispatchers while consuming their
option values, so network-controlled argv cannot hide a shell behind
`xargs -0/-n/-I`. The same dispatcher walk reviews its fixed child argv, so
`xargs rm -rf /` or a nested destructive Git command retains the warning it
would receive without `xargs`; runtime data is not guessed.
Classification also interprets shell ANSI-C quoted executable/script text, so
the review warning describes the command after `$'\xNN'`, octal, or Unicode
escape expansion rather than trusting its encoded spelling. Attached and
leading redirections are tokenized separately from argv—including numeric and
`{named}` fd prefixes—so `--hard>log` or `2>/dev/null git clean -fdx` cannot
change which command and fixed arguments receive review.
GNU `env -S` / `--split-string` wrappers are decoded with their own whitespace,
quote, comment, and escape grammar before the same review. Generated argv is
combined with trailing argv and bounded through nested wrappers; unique GNU
long-option abbreviations are resolved too. `${NAME}` expansion receives an
explicit warning because runtime state can change the executable after review,
while malformed variable names and the command-incompatible `--null` form stay
inert. Exceeding either dispatcher budget also warns instead of silently
treating the hidden child as safe.

Bash `exec`, `command`, and `builtin` prefixes retain their execution modes:
`exec -a NAME` still exposes the real executable, while `command -v/-V`, help,
invalid options, and non-existent `builtin` targets remain non-executing data
instead of producing a warning for their later arguments.
Children launched by `env` or `xargs` stay direct argv across nested external
wrappers: shell-only `command`, `eval`, and assignment prefixes are not
interpreted a second time. BusyBox `env` uses its smaller applet grammar, while
GNU-only `-S` remains invalid there. The same context-aware dispatcher walk
follows a fixed `curl`/`wget` child across a pipeline without treating an
uppercase or non-existent wrapper name as a network fetch.
Top-level external `nohup`, `timeout`, `nice`, GNU `time`, and `exec` children
also retain direct argv, so assignment-looking words and shell builtins are not
reparsed. A bare Bash `time` keyword remains shell syntax, including a following
`command`/`builtin`, while an explicit or command-resolved `time` executable
keeps its child direct.

Use `validate_command_text` before an integration copies a proposal into an
approval card, persistence adapter, or review-only shell insertion. It applies
the same public `MAX_COMMAND_BYTES` ceiling and exact single-line/control/bidi
contract as the session parser, while returning the original slice unchanged.
Success is a display/transport invariant, not execution authorization.

## High-level modules

| Module | Responsibility |
|---|---|
| `agent` | `AgentRequestSpec` and `prepare_agent_request`: protocol-matched prompt/schema, secure history preparation, streaming selection, and a history preparation report. |
| `capabilities` | Versioned protocol/delivery discovery, bounded wire tokens, and deterministic preference negotiation. |
| `response` | `AgentResponse` and `AgentStream`: protocol-aware bounded decoding, response metadata, action conversion, and streaming accumulation. |
| `session` | Live request preparation, proposal review, incremental observations, bounded replay, turn limits, cancellation and validated snapshots. |
| `prompt` | Fixed system prompts plus untrusted user-role environment and selected-block framing. |
| `provider` | Provider configuration and the lower-level Anthropic, OpenAI-compatible, and Ollama request/response codecs. |
| `tools` | Native tool schemas and low-level `ToolResponse` parsing. |
| `stream` | Low-level SSE/NDJSON `StreamParser` and `StreamEvent`s. |
| `redact` | Conservative high-confidence secret scrubbing; the borrowing API is `redact_secrets_cow`. |
| `safety` | Non-authorizing destructive-command warnings. |

Secret-setting redaction is label-aware: quoted password, secret, API-key, and
token values are removed as complete values even when they contain spaces,
punctuation, or escaped quote characters. A missing closing quote at a line
break or the end of a sample still triggers redaction. Recognized names
include AWS STS fields and common settings such as `apiKey` and `clientSecret`.
Unquoted labeled values also accept
punctuation and backslash-escaped bytes; whitespace, structured-data closers,
and unescaped shell operators remain value boundaries. Unlabeled opaque
strings remain untouched to avoid erasing ordinary hashes and identifiers.

`validate_no_duplicate_members` exposes the same allocation-light recursive
JSON preflight used by these wire decoders. Integrations can apply it to other
already byte-bounded JSON trust boundaries before their own typed decode,
without constructing a second `Value` tree or learning a hostile field name
from the error. It also rejects serde_json's private RawValue sentinel, which a
feature-unified `Value` decoder would otherwise reinterpret as a second,
unchecked JSON document.

## Low-level compatibility APIs

The 0.7 high-level path is additive. Existing integrations can migrate in
stages:

- `provider::build_chat_request*` and `provider::build_agent_chat_request*`
  remain the low-level request builders. Compatibility variants return only
  `HttpRequest`; `*_with_report` variants return `BuiltRequest` with the
  omissions introduced by that build.
- `provider::bound_history` and `bound_history_with` keep their established
  tuple return types. New `*_with_report` preparation functions distinguish
  changed, elided, and fully omitted turns.
- `provider::parse_chat_response*_bytes` and
  `tools::parse_tool_response_bytes` remain bounded byte entry points.
  Their `serde_json::Value` counterparts are only for trusted or already
  transport-bounded values. These lower-level parsers preserve compatibility
  with sparse legacy fixtures; high-level `AgentResponse` decoding requires a
  complete, unambiguous provider envelope before action parsing.
- `session::accept_model_reply` and `accept_model_tool_reply` remain available
  when an integration deliberately manages protocol pairing itself.
- `StreamParser` remains the raw event parser for integrations that need to
  own accumulation. `AgentStream` is the recommended protocol-aware wrapper.

`AgentResponse::parse_bytes` and `AgentStream::new` also remain available when
an integration deliberately pairs the provider, protocol, and delivery mode
itself. New code should normally decode through its `PreparedAgentRequest` so
those choices stay bound to the request that was sent.

Text-mode request builders retain their compatibility wire behavior. The
high-level path adds secure defaults and fuller reporting; disabling redaction
or replacing the built-in system prompt is explicit on `AgentRequestSpec`.

## Persistence and wire bounds

`session::Turn`, `provider::Message`, and `prompt::BlockContext` are
serialize-only in-memory values, not standalone unbounded decoding formats.
Persisted state must enter through `AgentSessionSnapshot::from_json` and then
`AgentSession::restore`. Allocation-free schema atoms such as `Role`,
`ProposalId`, `ProposalStatus`, and `AgentState` retain Serde decoding, but a
decoded atom does not validate a session.

`PreparedAgentRequest::parse_response` delegates to bounded
`AgentResponse::parse_bytes`, which enforces the shared non-streaming envelope
limit before one JSON decode. A prepared response stream inherits
`StreamParser`'s raw-response, frame-count, per-frame, text, tool-argument, and
call limits. HTTP headers, redirect policy, deadlines, socket cancellation,
TLS policy, and process execution remain integration responsibilities.

See [the integration migration notes](docs/jterm4-migration.md) for the
ownership boundary with `jterm_core` and existing consumers. Release changes
are recorded in [CHANGELOG.md](CHANGELOG.md).

## Development

The repository follows the terminal-family Rust toolchain convention:
`rust-toolchain.toml` selects stable with the minimal profile plus rustfmt and
Clippy. The crate's declared MSRV is Rust 1.86, which CI checks separately.
The full local release gate is:

```text
cargo fmt --all -- --check
cargo run --locked --example quickstart
cargo run --locked --example streaming
cargo run --locked --example recovery
cargo run --locked --example long_task
python3 -B -m unittest discover -s examples/evaluation
cargo check --locked --all-targets --all-features
cargo test --locked --all-targets --all-features --no-fail-fast
cargo test --locked --all-features --doc
cargo clippy --locked --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps
cargo package --locked --allow-dirty
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for compatibility and test expectations.
Potential vulnerabilities should be reported through [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- [Apache License, Version 2.0](LICENSE-APACHE), or
- [MIT License](LICENSE-MIT)

at your option.
