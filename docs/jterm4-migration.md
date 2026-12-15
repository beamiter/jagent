# Migrating terminal integrations onto jagent

`jagent` was originally extracted from the codebase now named `forge`
(historical `jterm4` commit `81070b8`). The current dependency shape is:

- `jsh` embeds `jagent` directly.
- `jterm_core` supplies the shared integration used by `anvil`, `ember`,
  `forge`, and `frost`.
- `forge` also uses `jagent` directly for APIs outside the `jterm_core`
  wrapper.

The old project name below is retained only where it identifies historical
prompt tags or extraction state.

## Ownership boundary

| Concern | Owner | Integration notes |
|---|---|---|
| Protocol/delivery capability discovery | `jagent::capabilities` | Exchange the bounded versioned token across a terminal/shell boundary, negotiate exact v2 mode pairs (with strict v1 compatibility), and let request preparation re-check provider support. |
| Protocol-matched request preparation and response decoding | `jagent::session`, `jagent::agent`, `jagent::response` | Use `prepare_turn` for live sessions and `prepare_agent_request` for caller-managed history. |
| Agent state, proposal review, snapshots, and text-protocol parsing | `jagent::session` | Approval produces an `ApprovedCommand`; execution remains a caller action and returns a typed `CommandExecutionOutcome`. |
| Async request identity and stale callbacks | `jagent::session` | Return the captured attempt through checked success and failure methods. Explicit retry creates a new identity. Restored in-flight work waits for reconciliation. |
| Native tool schemas and response parsing | `jagent::tools` | Text and native-tool protocols converge on the same `ParsedAction` values. |
| Low-level provider encoding and stream events | `jagent::provider`, `jagent::stream` | Compatibility surface for integrations that deliberately coordinate prompt, protocol, delivery, and parsing themselves. |
| Content-free streaming diagnostics | `StreamParser::progress`, `AgentStream::progress` | Display bounded byte/frame/call counters; `into_response` remains authoritative for successful completion. |
| System prompts and untrusted user-role context | `jagent::prompt` | `BlockContext` and `EnvironmentMeta` are shared wire-facing shapes. |
| History bounding and secret preparation | `jagent::agent`, or `jagent::provider` plus `jagent::redact` | The high-level path redacts high-confidence secrets by default and reports changes, elision, and omission. Low-level builders bound history but do not implicitly redact it. |
| Dangerous-command warnings | `jagent::safety` | `is_auto_approvable` is retained for compatibility but always returns `false`. |
| HTTP/process/PTY execution, configuration, UI, and durable storage | Consumer or `jterm_core` | `jagent` exposes plain request and validated snapshot values but performs no IO. |

## Upgrading an existing session

The unreleased checkout keeps the 0.7 request and ingestion APIs. Existing
callers using `AgentSession` get the following changes on upgrade.

- Compaction favors current instructions, corrections and evidence at the
  existing byte and entry limits. A truncated transcript may contain gaps.
  Bind UI cards by proposal ID and read `pending_proposal()` to redraw them.
- Session prompts can mask older verbose output under pressure and add a
  reminder for repeated steps. An unsuccessful exit or an execution failure
  can retain a short interior diagnostic. The version-1 snapshot schema,
  low-level provider encoders and caller-managed system prompts are unchanged.
- For a UI showing context loss, switch from `build_user_prompt_with` to
  `build_user_prompt_with_report`. Keep the report separately from any
  request-level redaction and history counts.

To adopt the new live-session path, replace manual token capture, transcript
rendering and provider preparation with `session.prepare_turn(&config, spec)`.
Build `spec` with `SessionTurnSpec::new(protocol, delivery)` and attach the
same optional environment and block. This path uses session-specific action
instructions and renders native-tool history with labeled, quoted values.
Use `spec.legacy_prompt()` to migrate the attempt and transport code while
retaining the original instructions and canonical JSON replay. Pass
`turn.prepared.request` to the transport and keep `turn.attempt` for
callbacks. Preparation never starts a new attempt.

If the UI only needs progress counters during transport, use
[`turn.into_transport()`](integration-guide.md#receive-a-session-response)
to move the HTTP request and its matching receiver into the transport layer.
Route successful bodies through `push` and `finish`, and HTTP or transport
errors through `fail`. These methods replace manual callback bookkeeping.
A provider decoding error from `finish` has already retired the attempt.
Do not call `model_failed_for` again. The existing direct path remains
available when you want to display streamed text or inspect a decoded reply.

To retain provider usage on a truncated or malformed action, switch to
`let (result, report) = reply.finish_with_report(&mut session);` and record
the report before applying `result?`. Existing `finish` callers keep their
return type. Both methods consume the receiver.

Complete OpenAI-compatible replies now reject malformed `choices` containers,
and native tool replies reject legacy function calls. For multipart Text
actions, emit objects with `type: "text"` and a string `text`. Complete replies
still accept untyped text. Reference metadata no longer contributes action
text. A stream can fail before displaying text from the same invalid frame.

Hosts using `TaskPlan::ready_tasks` can pass the same sets to
`ready_tasks_with_limit` with the total worker capacity as the third
argument. Already running tasks count toward this limit. No plan or session
snapshot migration is required.

To enforce an input token limit, switch the preparation call to
`session.prepare_turn_with_token_budget(&config, spec, limit, count_input)`.
The host supplies its model-specific counter and reserves output space.
The returned pair contains the same turn type and the measured input count.
This option enforces the strict minimum replay even if the caller omitted
`max_replay_bytes`. Existing `prepare_turn` calls retain their byte policy.

Hosts that already buffer bounded command results can keep
`observe_execution`. For large logs use `observation_stream` after approval.
The [long task example](../examples/long_task.rs) covers both session
preparation and incremental ingestion. Never transfer an unfinished
collector to a restored session.

## Migrating caller-managed history on 0.7

Move one complete request/response path at a time so protocol choices cannot
drift between layers:

1. For split processes, make first contact with the compatibility-first
   `agent_capabilities(provider)` v1 token. Decode the peer, reply with
   `agent_capabilities_for_peer`, then intersect the two sets and negotiate the
   required `AgentDelivery`. Fail clearly when no protocol matches.
2. Keep the selected `AgentProtocol` for the full turn and use it with
   `AgentSession::build_user_prompt_with`.
3. Construct untrusted user-role context with `agent_user_prompt`, then call
   `prepare_agent_request(config, AgentRequestSpec::new(history, protocol))`.
4. Surface the returned history report. Redaction is enabled by default;
   disabling it with `AgentRequestSpec::redact_secrets(false)` is an explicit
   integration policy decision.
5. Capture the session's `model_request_token()` and perform the returned
   request with the consumer's bounded HTTP transport. Keep the token with
   this attempt, including any error callback.
6. Decode a complete response with `prepared.parse_response`, or create the
   streaming accumulator with `prepared.response_stream`, feed every chunk,
   call `finish` at EOF, and then call `into_response`.
7. Pass the completed `AgentResponse` and captured token to
   `AgentSession::accept_agent_response_for`. Discard
   `ModelRequestError::StaleRequest`; do not let an old callback fail or retry
   the current attempt. Never interpret a raw streamed
   `ToolCall` as an approval or execution token.
8. Preserve the existing review UI boundary: display the exact proposal and
   execute only the `ApprovedCommand` returned for its ID.

This high-level route is additive. Consumers may retain low-level provider or
stream APIs where they need byte-stable compatibility, but they then own the
prompt/protocol/delivery pairing and secret-preparation policy explicitly.
See the generic [integration guide](integration-guide.md) for transport,
failure, persistence, and production guidance.

The request-token and stream-progress APIs are additive. Existing
`SessionError` variants, snapshot encoding, provider builders, and unguarded
ingestion methods remain available. Async consumers must migrate both success
and failure callbacks to enforce request identity; upgrading the dependency
alone does not fix a consumer that continues to use unguarded callbacks.

## Low-level compatibility and 0.6 wire decoding

The string-owning public shapes `session::Turn`, `provider::Message`, and
`prompt::BlockContext` became serialize-only in 0.6. They are values an
integration constructs after applying its own input policy, not generic JSON
storage schemas. `Role`, `ProposalId`, `ProposalStatus`, and `AgentState` keep
`Deserialize` because they are allocation-free schema atoms; their surrounding
conversation or session still needs contextual validation.

Code that previously re-serialized an `AgentSessionSnapshot` into a local
`#[derive(Deserialize)]` audit struct should instead inspect the bounded value
directly through `version()`, `transcript()`, `transcript_truncated()`,
`state()`, `turns_used()`, `max_turns()`, and `next_proposal_id()`. Persistent
session bytes still enter only through `AgentSessionSnapshot::from_json`, and a
usable session still enters only through `AgentSession::restore`.

For non-streaming HTTP replies, prefer the byte APIs so the shared 1 MiB
envelope ceiling runs before JSON allocation:

- `provider::parse_chat_response_bytes` for display text;
- `provider::parse_chat_response_full_bytes` for text plus token-limit/usage
  metadata;
- `tools::parse_tool_response_bytes` for native tool replies.

The older `Value` APIs remain available for integrations that already decoded
the response under an equivalent transport limit. They are not raw-network
entry points.

## Historical compatibility notes

1. The former provider `Turn { role, text }` became
   `jagent::provider::Message { role, text }`; `session::Turn` is a separate
   state-machine type.
2. The prompt tags were made application-neutral:
   `<jterm4_selected_block_context>` became `<selected_block_context>`, and
   `<jterm4_agent_environment>` became `<agent_environment>`.
3. `BlockContext` keeps the fields `cmd`, `output`, `cwd`, `exit_code`, and
   `truncated`, preserving the migrated payload shape.
4. `Provider::default_model` is only a crate default. Integrations that need a
   stable model choice should continue to supply it through `ChatConfig`.
5. `bound_history` and the `*_with_report` request builders expose an
   omitted-turn count. A builder reports only omissions introduced by that
   invocation; the integration must carry forward any count from earlier
   preparation and owns the user-visible explanation.

## Integration checklist

1. Pair `prepare_turn` or `prepare_agent_request` with
   `accept_agent_response_for` for new or migrated agent loops.
2. Treat the high-level preparation report as part of the UI contract and
   surface changed, elided, or omitted context without logging its contents.
3. For a deliberately low-level path, prepare AI-bound history with
   `jagent::provider::bound_history_cow_with_report(history,
   jagent::redact_secrets_cow)`, then carry its report alongside any omissions
   from a later request builder.
4. Keep transport, response status handling, cancellation, credentials,
   process execution, and storage in the integration layer.
5. Present every command proposal for review and execute only the
   `ApprovedCommand` returned by an explicit approval action.
6. Exercise both the integration's tests and jagent's locked stable-toolchain
   check/test gate before updating a pinned dependency revision.
