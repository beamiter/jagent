# Integration guide

This guide describes the recommended `jagent` 0.7 integration path. The crate
is intentionally sans-IO: it prepares bounded HTTP requests and validates
model responses, while the embedding application owns networking, command
execution, storage, cancellation, and every user-facing decision.

For a runnable non-streaming loop, start with
[`examples/quickstart.rs`](../examples/quickstart.rs). The
[`examples/streaming.rs`](../examples/streaming.rs) companion covers streaming
native tool calls. Both examples use local fixtures and perform no network or
process I/O.

## End-to-end flow

```text
user input
    │
    ▼
AgentSession::submit_user
    │  build_user_prompt_with(protocol)
    ▼
Message history + untrusted environment context
    │
    ▼
prepare_agent_request ──► preparation report
    │                     (redaction / elision / omission)
    ▼
integration-owned HTTP transport
    │
    ├─ complete body ──► prepared.parse_response(...)
    │
    └─ chunks ─────────► prepared.response_stream(...)
                          push → finish → into_response
    │
    ▼
AgentSession::accept_agent_response_for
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
```

Keep one `AgentProtocol` value for the full turn. It determines the session's
closing instruction, built-in system prompt, provider schema, and response
decoder. `PreparedAgentRequest` retains the provider, protocol, and delivery
mode so the integration does not have to reconstruct those choices later.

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

1. Call `AgentSession::submit_user` and capture `model_request_token()`.
2. Build the session instruction with `build_user_prompt_with(protocol)`.
3. If terminal or repository context is needed, wrap it with
   `agent_user_prompt`; `EnvironmentMeta` and `BlockContext` are encoded as
   explicitly untrusted user-role data.
4. Put that text in the provider `Message` history.
5. Call `prepare_agent_request` with `AgentRequestSpec::new`.

When a session history exceeds its prompt budget, `build_user_prompt_with`
keeps the newest retained user instruction whole. It fills the remaining
space with recent complete turns and keeps approved proposals paired with
their retained outcomes. A prompt marker reports omitted activity separately
from the in-memory transcript retention marker.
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

If the transport fails before a response can be decoded, record a bounded,
non-secret diagnostic with `AgentSession::model_failed_for` and the token
captured for that attempt. A retry can then use
`can_retry_model` and `retry_model`; do not feed an HTTP error page to a model
response parser. `SessionError::Protocol` exposes its `ParseError` through the
standard `Error::source` chain when an integration needs typed diagnostics.

### Bind asynchronous callbacks to their request

Store the `ModelRequestToken` alongside the prepared request before starting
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
chunks and responses carrying a non-null `delta`. They report Mistral's
`error` completion as a provider failure and `model_length` as truncation.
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
byte limits apply to both formats. Complete responses accept string,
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
escaping would take the snapshot over 256 KiB, capture keeps the most recent
restorable portion of the transcript and sets `transcript_truncated`. Live
history and snapshot compaction keep rejection feedback paired with its
proposal. Snapshot capture preserves the live history and state. Restore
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
