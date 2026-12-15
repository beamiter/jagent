# Integration guide

This guide covers the current checkout, including the unreleased live-session
API. The sans-IO crate prepares bounded HTTP requests and validates
model responses, while the embedding application owns networking, command
execution, storage, cancellation, and every user-facing decision.

For a runnable non-streaming loop, start with
[`examples/quickstart.rs`](../examples/quickstart.rs). The
[`examples/streaming.rs`](../examples/streaming.rs) companion covers streaming
native tool calls. The [long task example](../examples/long_task.rs)
demonstrates command output collection and context selection. All examples
use local fixtures and perform no network or process I/O.

## End-to-end flow

```text
user input
    │
    ▼
AgentSession::submit_user
    │  SessionTurnSpec + optional environment / selected block
    ▼
AgentSession::prepare_turn ──► attempt identity + replay and request reports
    │  turn.into_transport() → HTTP request + matching receiver
    ▼
integration-owned HTTP transport
    │
    ├─ HTTP or transport failure ──► reply.fail(&mut session, diagnostic)
    │
    ▼
reply.push(chunk) for successful JSON, SSE or NDJSON responses
    │
    ▼
reply.finish(&mut session)
    │
    ├─ Said / Completed ──► render
    │
    └─ Proposal ──────────► display exact command and warning
                              │
                              ├─ reject / manual review
                              │
                              └─ approve ──► ApprovedCommand
                                               │
                                               ▼
                                      integration-owned executor
                                               │
                                               ▼
                                        observe_execution
                                      or ObservationStream::finish
```

Keep one `AgentProtocol` value for the full turn. It determines the session's
closing instruction, built-in system prompt, provider schema, and response
decoder. `PreparedAgentRequest` retains the provider, protocol, and delivery
mode so the integration does not have to reconstruct those choices later.

## Schedule concurrent tasks

Use `jagent::planning::TaskPlan` when a host coordinates multiple sessions.
Pass two sets of task IDs to `ready_tasks_with_limit` followed by the maximum
number of concurrent tasks. The first set contains verified completions.
The second contains running tasks, which already occupy slots. The method
validates both sets even if every slot is occupied. A zero limit pauses
admission. Use `ready_tasks` to list every eligible candidate.

Serialize admission decisions in the host. A projection makes no reservation,
so two callers reading the same sets can select the same task. Record each
admission before projecting again. On failure, remove the task from the
running set and apply the host's retry policy. Its dependents stay blocked
until the host verifies success. Every session keeps its own approval flow.
The [parallel example](../examples/parallel_plan.rs) walks through recovery
and retry with two slots.

`TaskPlan::from_json` checks both incoming and canonical JSON against the
1 MiB limit. It caps the task list and each dependency list at 256 entries
during decoding and rejects the whole plan on overflow.

## Discover and negotiate capabilities

When the transport/UI and executor/shell are separate processes, exchange a
capability token before selecting `AgentProtocol`. The token is bounded ASCII
and contains only a schema version plus supported protocol/delivery modes;
it is safe to carry in an environment variable or IPC metadata field and must
not be confused with user context.

1. For first contact, advertise `agent_capabilities(provider)`. It deliberately
   emits version 1 so pre-v2 0.7 peers can decode it.
2. Decode the peer with
   `AgentCapabilities::from_wire`.
3. Use `agent_capabilities_for_peer(provider, peer)` when replying, or the
   explicit `agent_capabilities_v2(provider)` only when peer support is already
   known out of band.
4. Call `local.negotiate_with(peer, preferences, delivery)` with the local
   preference order and required `AgentDelivery`.
5. If it returns `None`, report the incompatibility. Do not silently switch
   protocols after a request has been prepared.

`prepare_agent_request` independently checks the same capability table before
building provider bytes, so discovery cannot drift from enforcement. Version
2 advertises exact pairs and therefore does not infer unsupported crossed
combinations. Strict version-1 tokens remain accepted with their original
Cartesian-product semantics, and remain the default outbound form during a
rolling upgrade. A non-Cartesian provider matrix is safely reduced to a
representable v1 subset rather than overclaimed. Malformed, duplicate,
non-canonical, empty, unknown-version, or overlong tokens fail closed.
Capability agreement does not change the review contract: native tool calls
remain proposals until the session returns an `ApprovedCommand`.

## Prepare a turn

After `session.submit_user`, bind the protocol, delivery mode and optional
context to the current request.

```rust
use jagent::{AgentDelivery, AgentProtocol, AgentSession, ChatConfig, Provider, SessionTurnSpec};

let mut session = AgentSession::new(8);
session.submit_user("Explain the failing check")?;
let config = ChatConfig::new(Provider::Ollama);
let spec = SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete);
let turn = session.prepare_turn(&config, spec)?;
assert!(turn.attempt.is_active());
assert_eq!(turn.prompt_report.included_turns, 1);
assert!(turn.prepared.report.redaction_enabled);
# Ok::<(), Box<dyn std::error::Error>>(())
```

Use `spec.environment(&environment)` and `spec.block(&block)` independently
or together. Both become untrusted user-role data. The fixed session policy
asks the model to propose the next command with `run`, ask a necessary
question with `say`, or give an evidence-based answer with `done`.
On a fresh request with no selected block, it reminds the model to propose
any necessary command before reporting a result. A selected block may
already contain the answer. After a user reply or rejection with feedback,
it asks the model to reconsider the next action using the latest input.
After a recorded nonzero exit it asks the model to check the user's
next-step instructions. Only structured session state
and the presence of a selected block choose these fixed instructions.
No text from the request or terminal becomes system policy. Both protocols
retain their normal parsers and require explicit review for every proposal.

In NativeTools mode the live session labels previous commands and messages
and encodes each value as a JSON string. This avoids demonstrating a Text
action as the expected tool-call format. Approval status and output remain
visible. Text mode retains the canonical JSON action records. In either
mode, `spec.legacy_prompt()` selects the original built-in instructions and
canonical records used by the caller-managed request path. It still uses
the current evidence selection and respects `max_replay_bytes`. The library
never guesses a prompt policy from a model name. Compare both options on
[complete tasks](evaluation.md#complete-tasks) before switching a deployment.

Keep `turn.attempt` with `turn.prepared` through dispatch and callback.
Preparing twice returns the same active identity. It neither consumes a
turn nor authorizes a duplicate dispatch. A suspended, cancelled or pending
review session returns `PrepareTurnError::NoActiveRequest`. An invalid
configuration returns `PrepareTurnError::Provider` and leaves the attempt live.

For custom message history or system policy, capture `model_request_token()`,
call `build_user_prompt_with(protocol)`, optionally compose `agent_user_prompt`,
and pass the resulting user message to `prepare_agent_request` with
`AgentRequestSpec::new`. This route retains its original built-in system
prompts. The [streaming example](../examples/streaming.rs) uses it.

### Interpret replay loss

`turn.prompt_report` describes the bounded UTF-8 session replay before
environment composition or redaction. For caller-managed history,
`build_user_prompt_with_report(protocol)` pairs the canonical JSON replay
from `build_user_prompt_with` with its own report. Its byte counts can
differ from a live native-tool request. Treat `SessionPrompt::text` as
sensitive. The report and the debug view exclude text.

| Field | What it measures |
|---|---|
| `transcript_truncated` | Earlier storage or snapshot compaction already discarded entries. |
| `included_turns`, `omitted_turns` | Counts of retained transcript entries included or skipped during replay. Together they equal `session.transcript().len()`. |
| `masked_observations`, `masked_output_bytes` | Included observations with output replaced by a marker, and the original size of those samples. |
| `prompt_bytes`, `byte_limit` | Rendered replay including framing, reminders and the closing instruction, and its effective byte ceiling. |
| `repetition` | A repeated sequence detected before the replay budget was applied. |

When history fits, all entries appear in order. Under pressure the latest
user input stays whole. Recent command results, the current instruction,
the latest correction and failure, and up to two results named by the user
get priority. A short preceding question and request can give meaning to a reply
such as “renderer”. A rejected card may be left out of the replay if needed
to fit its feedback. Approved commands and their outcomes stay together.
If the latest result cannot fit, the selection avoids substituting stale
results. These priorities do not guarantee that every large entry will fit.

The named-result heuristic compares exact words in recent user inputs with
approved commands. It prefers paths and identifiers and uses the latest
matching read. Two distinct commands can receive priority when the same user
input names both paths or identifiers. A generic word selects at most one.
A newer failed read supersedes a previous success for that term. The matcher
also looks for ASCII filenames directly next to Chinese characters in user
prose. Command words still need to match in full. Terminal output cannot
nominate itself for retention.
Samples over 256 bytes can become `[earlier output omitted]` while the command
and exit status remain visible. The latest three observations get full
samples when space permits. A tight budget can still mask the second or
third most recent sample. Rendering never edits the stored transcript.

The default best-effort limit is `MAX_SESSION_REPLAY_BYTES` (32 KiB). Use
`spec.max_replay_bytes(bytes)` to opt into a strict budget for a model turn.
When the requested budget is larger, the hard limit still applies. The
strict path reserves space for the latest user input, the most recent
approved result in the current request with its command, and any trailing
review or retry diagnostic. It can omit the rejected command attached to
user feedback. If this evidence cannot fit, preparation returns
`PrepareTurnError::ReplayBudgetTooSmall { byte_limit, minimum }`. The
attempt stays active. Retry preparation with a larger budget when possible.
If `minimum` exceeds the hard limit, a strict replay is impossible for this
turn. This can happen when a long command expands during JSON escaping.
The host can present that limitation or explicitly choose best-effort replay.
The ceiling applies before block composition and redaction. Count the
complete request with the target tokenizer to enforce a model token limit.

A large optional assistant thought can be skipped while retaining the
associated action and earlier command results that still fit. The replay
continues to keep approved commands together with their outcomes.

`session.repetition()` compares the latest reviewed commands and retained
outcomes at a model or turn-limit boundary. It reports the shortest period
of one through eight proposals repeated at least three times. Changed output,
feedback, a gap in proposal IDs, an unknown result or a model diagnostic
breaks the comparison. A reminder asks the model to reassess. Identical
samples can hide differences in omitted bytes, and intentional polling can
also trigger the signal. It never approves, executes, stops or retries work.

### Inspect the provider request

### Fit a model input budget

Use `prepare_turn_with_token_budget` when the host has a local tokenizer.
Reserve room for the desired output and any provider overhead outside the
chat template. The method takes the remaining input allowance and leaves
`config.max_tokens` unchanged.

```rust
use jagent::{AgentDelivery, AgentProtocol, AgentSession, ChatConfig,
             PreparedSessionTurn, SessionTurnSpec, TokenBudgetError};

fn prepare_for_model(
    session: &AgentSession,
    config: &ChatConfig,
    context_window: usize,
    count_input: impl FnMut(&str) -> Option<usize>,
) -> Result<(PreparedSessionTurn, usize), TokenBudgetError> {
    let spec = SessionTurnSpec::new(AgentProtocol::NativeTools, AgentDelivery::Streaming);
    let limit = context_window.saturating_sub(config.max_tokens as usize);
    session.prepare_turn_with_token_budget(config, spec, limit, count_input)
}
```

The callback gets the final redacted JSON body without the URL or headers.
Decode the provider fields and count the actual templated input, including
system instructions, native tool definitions and the assistant generation
prefix. Keep the body private. Return `None` when a count is unavailable.
Only send the returned request. Counting itself must perform no dispatch.

The first candidate respects the supplied `max_replay_bytes` or the 32 KiB
hard ceiling. All candidates require the same minimum evidence as strict
replay. If the first count is too high, the planner reduces the replay
budget and measures again, up to six counts in total. Environment and block
context stay attached and undergo the usual sampling and redaction.
The final fallback uses the minimum strict replay. Token counts can rise
when different entries fit. The search returns the first measured fit and
can miss other combinations that would fit.

| Error | Meaning |
|---|---|
| `TokenBudgetError::Prepare` | Session, provider or initial byte-limit validation failed. |
| `TokenBudgetError::CountUnavailable` | The counter returned `None`. No unmeasured request is returned. |
| `TokenBudgetError::Exceeded` | All measured inputs exceeded the allowance. `smallest_measured` describes those candidates only. |

Preparation preserves the live attempt and its turn budget. The
[long task example](../examples/long_task.rs) uses an offline fixture
counter to demonstrate the search. Actual token accuracy depends on
matching the deployed model and chat template.

### Compose terminal context

When terminal context is attached to a bounded session prompt, composition
reserves room for the session and the bounded environment. Within the selected
block, it reserves space for the command and working directory before sampling
the beginning and end of the output. Both layers of JSON escaping count toward
the provider message budget.

The high-level specification uses the protocol-matched built-in prompt and
high-confidence history redaction by default. Preparation redacts the decoded
fields of replayed session actions and framed terminal context, then encodes
changed fields as JSON. It can sample terminal fields again if a replacement
increases their size. Inspect
`PreparedAgentRequest::report` before sending:

- `changed_history_turns` reports retained turns changed by redaction.
- `elided_history_turns` reports retained turns shortened during request preparation.
- `omitted_history_turns` reports older turns dropped from the window.
- `request_body_bytes` lets the transport enforce an equal or tighter body
  policy without logging the body.

The default patterns include explicit authentication headers and literal
username/password pairs passed to curl with `-u`, `-U`, `--user` or
`--proxy-user`. This includes common short flag combinations like `-sSu`.
Shell expansions, aliases and unusual quoting can escape detection.
Keep credentials out of captured input whenever possible.

Ordinary chat integrations calling `redact_secrets` or `redact_secrets_cow`
also get decoded-field redaction for the prompt builders' canonical context.
`PreparedHistory` debug formatting includes only the message count and the
preparation report.

The report contains counts and sizes, never the affected text. Disabling
redaction or replacing the built-in system prompt is an explicit advanced
choice on `AgentRequestSpec`. Low-level provider builders do not apply the
high-level redaction default. Context builders independently enforce their
budget after JSON escaping, mark locally shortened block output as truncated,
and escape any raw closing-tag prefix inside an untrusted value so it cannot
terminate the surrounding prompt envelope.
Prompt composition reserves space for the complete framed JSON sections in the
encoded user turn. It shortens instructions to fit the remaining budget and
marks the omitted text in the composed prompt.

Preparation passes its retained history to the provider builder by reference.
Credential requirements and system prompt length are checked before history
redaction and bounding. Request serialization borrows the prepared text and
the provider extension values.
The builder independently revalidates the canonical turn count, leading-role,
per-turn, and encoded-history bounds without cloning or bounding the turns a
second time. Invalid prepared history fails in release builds, and an
additional-omission guard remains in place. A successful request therefore
has one truthful history-loss report; the optimization does not trust a
caller-supplied report or relax the final request-envelope validation.
When the remaining history budget cannot fit even an empty older turn, the
high-level preparation path stops before redacting that turn.

## Perform the HTTP request

`prepared.request` contains a URL, lowercase headers, and a serialized JSON
body for an HTTP `POST`. Builders have already called
`HttpRequest::validate_transport`; an integration that mutates or constructs
the public value directly should call it again immediately before transport.
The validator requires one complete JSON object whose member names are unique
at every depth, so nested messages, tools, and provider options cannot acquire
transport-dependent first-value/last-value meanings.
Its `HttpRequestMetrics` result contains only URL/header/body sizes and counts.
The embedding transport remains responsible for:

- TLS policy, DNS resolution, proxy behavior, and redirect policy;
- connection, response, and overall deadlines plus cancellation;
- HTTP status validation and bounded header ingestion;
- keeping credentials out of logs, command-line arguments, and error text;
- bounding response bytes before retaining or retrying them.

Remote base URLs must use HTTPS. The host must be an ASCII DNS name or a
canonical IP literal; ambiguous numeric, percent-encoded, Unicode, empty-label,
and otherwise transport-dependent spellings are rejected. Plain HTTP is
accepted only for syntactic loopback hosts so local Ollama and
OpenAI-compatible servers remain usable. `HttpRequest` debug formatting emits
only the same content-free sizes/counts: it omits the URL, every header name
and value, and the body. Applications should still treat the value itself as
sensitive.

If the transport fails before decoding, record a bounded, non-secret
diagnostic with `reply.fail` or, for direct decoding, with
`AgentSession::model_failed_for` and the token captured for that attempt. A retry can then use
`can_retry_model` and `retry_model`; do not feed an HTTP error page to a model
response parser. `SessionError::Protocol` exposes its `ParseError` through the
standard `Error::source` chain when an integration needs typed diagnostics.

### Receive a session response

After inspecting both reports, split the turn once with
`let (request, mut reply) = turn.into_transport();`. The transport owns the
HTTP request. The receiver retains the attempt and decoder, so the callback
can release request headers and prompt bytes as soon as the transport allows.

Check the HTTP status before calling `reply.push(chunk)`. Complete bodies
buffer up to 1 MiB before JSON decoding. Streaming bodies use the incremental
parser with its existing byte and frame limits. For streaming delivery,
`reply.stream_progress()` returns content-free counters. Check the status
returned by `push` or read it with `reply.status()`.

| `ResponseStatus` | Transport action |
|---|---|
| `Receiving` | Continue reading. At clean EOF call `reply.finish(&mut session)`, even if the final frame lacks a newline. |
| `Complete` | The stream ended. Call `finish` to validate the action and apply the result. |
| `Failed` | Stop reading. Call `finish` to record the decoding failure. |
| `Stale` | Discard the receiver. Its attempt has retired. |

On an HTTP error, timeout or transport interruption, consume the receiver
with `reply.fail(&mut session, diagnostic)`. Supply only a non-sensitive
diagnostic suitable for replay. Dropping the receiver alone leaves the
session unchanged.

A successful `finish` returns `(ModelOutcome, Option<Usage>)`. Display a
proposal for explicit review. `FinishTurnError::Provider` means the receiver
already recorded a fixed diagnostic without consuming a turn. A malformed
action or generation limit consumes a turn and returns a session error under
`FinishTurnError::Request`. A stale or foreign callback yields
`FinishTurnError::Request(ModelRequestError::StaleRequest)` and leaves the
session untouched. Retry remains an explicit host decision.

For per-attempt accounting, call `reply.finish_with_report(&mut session)`
in place of `finish`. It returns the action result and a
`SessionResponseReport` as a pair. Record the report before propagating
the result.

| Outcome | Provider usage and length limit | Session turn consumed |
|---|---|---|
| Accepted action | As reported | Yes |
| Invalid action or generation limit in a valid reply | As reported | Yes |
| Invalid envelope or failed stream | No usage or limit inferred | No |
| Stale or foreign callback | Empty report, including byte counters | No |

Usage is optional. Treat a missing count as unknown. The report carries no
prompt, response text, or headers. `received_bytes` counts full chunks passed
to the receiver while it accepted input, including any uninspected tail in
the last chunk. For streams, `stream_progress.raw_response_bytes` counts only
the bytes inspected. Only the action result can produce a proposal.

### Bind asynchronous callbacks to their request

For direct decoding or a UI that needs text deltas, store the
`ModelRequestToken` alongside the prepared request before starting
transport. After decoding, use `accept_agent_response_for(&attempt, &response)`;
on transport or decoding failure, use `model_failed_for(&attempt, diagnostic)`.
Both verify identity before changing the live session. They return
`ModelRequestError::StaleRequest` for an obsolete or foreign callback; discard
that result without retrying or failing the current request.

Each explicit retry and next live model turn creates a fresh identity.
Restoring `AwaitingModel` suspends the ambiguous request as a ready diagnostic
without an active token. A callback from a timed-out request cannot consume
the retry's turn, show an obsolete approval card, or replace its error context.
Responses and failures retire the token even when accepted through a legacy
method. Cancellation and dropping the session retire it as well. Transport
may poll `is_active()` to stop unnecessary work, but the checked callback is
the authoritative synchronization boundary.

Tokens are process-local and intentionally not serializable. A restored
instance rejects the original instance's token even while both instances
remain live. The original owner's token remains active. The runtime owner can
read or attach its existing request, then explicitly call `retry_model` to
rearm local ingestion and deliver that owner-bound result. Rearming performs
no transport dispatch. A new Provider attempt requires the runtime's separate
dispatch decision and budget accounting.
The existing unguarded ingestion methods remain suitable for synchronous
callers that guarantee callback ordering. Mixing guarded and unguarded
callbacks in an asynchronous integration defeats the identity guarantee.

[`examples/recovery.rs`](../examples/recovery.rs) demonstrates timeout, retry,
late success/failure rejection, streaming, saved review restoration, simulated
execution, and completion using only local fixtures.

## Decode a response

For a non-streaming request, pass the complete response bytes to
`prepared.parse_response`. The decoder enforces the provider envelope bound,
uses the bound action protocol, and rejects a delivery-mode mismatch. The
high-level path also requires exactly one completed, protocol-consistent
provider envelope and rejects declared refusals, filtering, pauses, errors, and
unknown completion states before action parsing. The byte-oriented decoder
also rejects duplicate JSON object members at every depth. This prevents the
same provider bytes from selecting different completion states, tool calls, or
commands under first-value-wins and last-value-wins JSON implementations. The
same preflight rejects literal serde_json RawValue and Number sentinel fields
before a feature-unified `Value` decoder can reinterpret the enclosing object.
`AgentResponse::protocol` exposes the retained wire protocol for diagnostics.

The ordinary chat parser accepts sparse response metadata and validates explicit
provider errors, refusals, filtering, pauses, and incomplete Ollama replies
before returning text. Complete OpenAI-compatible parsers reject streaming
chunks and responses carrying a non-null `delta`. Both complete and streaming
OpenAI-compatible decoders report Mistral's `error` completion as a provider
failure and `model_length` as truncation.
The native-tool parser accepts sparse completion metadata and validates a call
against the reported completion state. Agent loops use the prepared high-level
path for protocol and delivery checks.

For a streaming request:

1. Create the accumulator with `prepared.response_stream()`.
2. Feed every transport chunk to `push` and render returned text or usage
   events as desired.
3. At transport EOF, call `finish` and handle its returned events too.
4. Continue only after a `StreamEvent::Done` and no `StreamEvent::Protocol`;
   `is_complete` reports whether the Agent stream emitted `Done`.
5. Consume the accumulator with `into_response`.

Chunk boundaries need not align with UTF-8 characters, SSE frames, or NDJSON
lines. `AgentStream` reassembles them under byte and frame limits and applies
the same duplicate-member rejection to every decoded frame. The Agent stream
checks provider completion metadata and the selected protocol before emitting
tool calls or `Done`. `AgentStream::protocol` reports the selected wire protocol.
A completed envelope that reports a generation limit, including an Anthropic
context-window limit, retains the limit and any reported usage. Both Agent
delivery modes discard its tool calls, and session ingestion returns
`TruncatedResponse`.
A normally completed blank text response returns `ProviderError::EmptyResponse`.
The structured complete parser preserves the limit and usage when generation
ends at its limit with blank text. Text-only parsers require visible text.

For Ollama `/api/chat`, complete agent responses and stream frames require
tool calls to be inside `message.tool_calls`. A nonempty or malformed top-level
`tool_calls` field causes a protocol error. Stream frames use an object for
`message` and a boolean for `done` when those fields appear. For example, a
terminal frame carrying only completion and usage metadata can omit `message`.
Reserve a non-null `done_reason` for a terminal frame. The parser validates it
before releasing text or tool data from that frame.
Ollama agent decoders read text from `message.content`, which may be a string,
null, or absent. Completed responses accept a null or absent `done_reason`.
In ordinary complete Ollama decoding, an explicit non-null `done` must be a
boolean before text is returned.
OpenAI-compatible agent responses use `tool_calls` for native calls. A non-null
legacy `function_call` is a protocol error. Each streamed tool-call index
accepts string fragments or one complete argument object. The same argument
byte limits apply to both formats. Streaming checks the aggregate size again
after normalizing blank arguments to `{}` and before publishing any calls.
`StreamParser` and `AgentStream` debug output omits partial frames, text and
arguments. Individual events can still carry sensitive content.
Complete responses accept string,
multipart array, null, or absent `message.content`. Anthropic streaming treats a
non-null top-level `error` on a data frame as a failed response. Anthropic
and OpenAI-compatible SSE streams also fail a data frame named `event: error`
before emitting any of its contents as a response.
High-level Agent streams report provider errors and unsupported completion
metadata with content-free diagnostics.
Agent decoders also require `assistant` for any non-null role supplied in a
complete response or stream frame. Sparse responses may omit the role.
OpenAI-compatible responses can include an ID. A non-null ID must be nonblank,
free of control characters, and at most 256 bytes. Non-null IDs supplied by
stream frames must agree, including usage-only frames. OpenAI-compatible
streams accept one non-null finish reason and require distinct tool-call
indexes within each frame. Anthropic streams accept an optional `message_start`
before content or message updates. Its non-null `message` must be an object,
and a non-null stop reason must be a string.
Anthropic `server_tool_use` blocks can stream JSON argument fragments. The
decoder validates their event sequence and skips their payloads. Only client
`tool_use` blocks can produce Anthropic calls for local execution.

For UI and telemetry, `StreamParser::progress()` and `AgentStream::progress()`
return content-free `StreamProgress` counters: inspected body bytes, inspected
payload frames, emitted UTF-8 text bytes, accepted tool-argument bytes, and
opened tool calls. Comments/keep-alives count toward raw bytes; payload frame
counts include the terminal SSE sentinel and an inspected malformed frame.
Input after termination is ignored. Call and argument counts remain available
after completion even though the parser has released its private call storage.
These counters support activity displays without copying response content.

`is_complete` reflects `Done`, and `is_failed` records a parsing or protocol
failure before completion. Commands require successful `into_response`,
request-bound ingestion, and explicit proposal approval.

## Review and execution

Pass the decoded value and its captured request token to
`AgentSession::accept_agent_response_for`. A `run`
action yields `ModelOutcome::Proposal`; show its exact `id`, `command`, and
optional `danger` warning to the user.

- `approve(id)` returns an `ApprovedCommand` and moves the session to
  `AwaitingObservation`.
- `edit_and_approve(id, command)` authorizes the validated edited command.
- `reject_with_feedback(id, feedback)` requests another model turn.
- `edit_for_manual_review(id, command)` returns text for a normal editor but
  does not authorize execution.

Only an `ApprovedCommand` should cross into the executor. Keep its
`proposal_id` attached to a `CommandExecutionOutcome`, using `Exited` only for
a real status and `Failed` for setup, timeout, or cancellation paths, then pass
it to `observe_execution`. The older `observe` and
`observe_execution_failure` entry points remain source-compatible shorthands.

For incremental output, begin an `ObservationStream` after approval. Keep the
collector with the owning session and proposal, feed chunks with `push`, and
finish only once. The bytes may split UTF-8 characters and line endings.

```rust
# use jagent::{AgentSession, ApprovedCommand};
# fn capture(session: &mut AgentSession, approved: ApprovedCommand, chunks: &[&[u8]], exit: i32)
#     -> Result<(), jagent::SessionError> {
let mut output = session.observation_stream(approved.proposal_id)?;
for chunk in chunks {
    output.push(chunk);
}
let report = output.finish(session, Ok(exit))?;
assert!(report.sample_bytes <= jagent::MAX_OBSERVATION_BYTES);
# Ok(())
# }
```

For a timeout, use `Err(CommandExecutionFailure::TimedOut)` in place of
`Ok(exit)`. A dropped collector records nothing. Another session with the
same numeric proposal ID, a restored session, cancellation or a late result
cannot consume the original collector's evidence.

The collector buffers less than 8 KiB of input bytes, excluding allocation
overhead. Invalid UTF-8 is decoded lossily. A 4 KiB sample keeps the beginning
and end. For an unsuccessful exit or missing status, a complete diagnostic
line of up to 1 KiB can also be retained from the omitted middle or across
either cut. Streaming defers this scan until output exceeds 4 KiB. The scan
recognizes colored compiler errors, Go and pytest failures, Python exceptions,
and common build tool diagnostics. It treats progress redraws as line breaks
and counts CRLF once across chunk boundaries. The scan stops within the
first 4 MiB or after 32,768 lines past the head. It can miss unusual, very
long or late diagnostics. Apply the same sampling to buffered output by
passing the original text to `observe_execution`. The report counts raw
input and sample bytes and flags elision and interior diagnostic retention.
The host still bounds capture time and owns any full log it chooses to keep.

Warnings from `is_dangerous` are review hints, never authorization or proof of
safety. They recognize common destructive shell, Git, service,
infrastructure, storage, wrapper, and review-smuggling forms, but intentionally
remain conservative heuristics rather than a shell policy engine.

Anywhere an integration displays or forwards agent-authored text on its own —
a review card, an editor buffer a proposal is inserted into, a status line —
pass complete commands through `jagent::validate_command_text` rather than
copying its byte limit and character checks. For other text, use
`jagent::is_unsafe_invisible_char` rather than a local table. These are the
exact bounds a proposal was already validated against; private copies only
diverge, and the code points that matter most are unassigned, so they are
neither controls nor whitespace and nothing else in the pipeline rejects them.

## Persistence and shutdown

When `session.snapshot()` returns a value, serialize it with `to_json` and
store it with integration-owned permissions and atomic replacement. If JSON
escaping would take the snapshot over 256 KiB, capture uses the same
priorities as live history (128 entries and 128 KiB of rendered entries).
Compacted transcripts remain chronological and may have gaps in the middle.
Check `transcript_truncated` before assuming complete history. Both storage
boundaries keep rejection feedback paired with its proposal. The version-1
schema is unchanged. Snapshot capture preserves live history and state. Restore
untrusted bytes only through `AgentSessionSnapshot::from_json`, followed by
`AgentSession::restore`; both encoded and semantic bounds are checked.
Semantic restoration also binds resumable states to the final retained turn,
checks model-turn accounting, and requires every approved proposal to retain
an adjacent observation or the exact proposal-bound execution-failure note.
A pending model request restores as a ready unknown-result diagnostic.
The snapshot contains no dispatch receipt or durable Provider request identity,
so restoration cannot prove that the old request was never sent. Reconcile
that request with its runtime owner before explicitly rearming with
`retry_model`. Command observations and execution-failure evidence remain in
the transcript through that suspension.
Once retained actions prove the turn budget is exhausted, restore accepts
final-turn rejection feedback and command outcomes while rejecting new user
submissions and model attempts.
For older compacted snapshots, restore can discard a leading observation
whose proposal was removed by the earlier writer. It still checks the
remaining transcript and its approval bindings.
If a model retry fails after restoration, its diagnostic is recorded separately
from the command outcome, including the unknown-result note in older snapshots.
Do not treat `AgentState`, `ProposalStatus`, or a decoded transcript turn as a
validated session on its own.

Use the session's `cancellation_token` to let long-running transport and
executor work observe cancellation. Calling `session.cancel()` changes the
state machine immediately, but terminating sockets, child processes, and PTYs
is still the integration's responsibility.

## Production checklist

- Keep provider, protocol, and delivery mode bound through the prepared path.
- Surface history omission and elision instead of silently implying complete
  context.
- Never place terminal output or environment metadata in system instructions.
- Never log request bodies, credential headers, raw secrets, or unrestricted
  provider error bodies.
- Require an explicit review action for every proposal ID.
- Apply transport and executor timeouts independently of model turn limits.
- Carry a fresh request token through every asynchronous success/error callback;
  ignore stale callbacks without modifying or retrying the current request.
- Test malformed, token-limited, interrupted, oversized, and multi-tool-call
  responses as well as the happy path.
- Exercise snapshot restore with corrupted and stale data.

Existing integrations migrating from low-level APIs should also read
[`jterm4-migration.md`](jterm4-migration.md).
