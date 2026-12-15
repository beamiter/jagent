# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Snapshot validation checks adjacent proposal outcomes directly and reads
  execution diagnostics without formatting candidate strings. Version-1
  snapshots keep their wire format.
- Failed command sampling recognizes carriage-return progress updates,
  colored compiler messages and more Go, Python, Make, CMake and npm failures.
- Task plan decoding bounds task and dependency list allocations. Canonical
  size validation uses a counting writer.
- Long sessions prioritize the current request, review feedback, recent
  results, the latest failure and up to two results named together in user
  input. The matcher recognizes filenames next to Chinese prose. Truncated
  histories remain chronological and can contain gaps. The same byte limits,
  approval rules and version-1 snapshot format apply.
- Session replay can replace older verbose output with a marker under
  pressure. Repeated reviewed steps can trigger a reminder to reassess.
  A failed command's 4 KiB sample can preserve a middle diagnostic line,
  including one crossing either cut. Streaming skips the diagnostic scan
  for output that fits the sample.
- Session replay borrows unescaped action strings during redaction and
  writes plain quoted values directly to the prompt. Snapshot accounting
  counts escaped sample bytes without serializing the sample. See the
  [session benchmarks](docs/performance.md) for timings. Streamed object
  arguments reuse their serialized buffers.
- `SessionResponse` takes ownership of the first text delta and tool
  arguments during streaming. The direct event API continues to return all
  events to its caller.
- Updated the locked Serde crates from 1.0.229 to 1.0.230. The library's
  dependency requirements are unchanged.
- A snapshot with a pending model turn restores to a retryable unknown-result
  diagnostic. Resolve the outstanding request with its owner before rearming
  local reply ingestion. The snapshot retains its original wire version.

### Added

- `SessionResponse::finish_with_report` separates the action result from
  provider usage, generation limits, bytes, stream progress and turn usage.
  Valid replies keep their counts even when action validation fails.
- `TaskPlan::ready_tasks_with_limit` accounts for occupied slots and checks
  all runtime dependencies before offering work. The
  [parallel plan example](examples/parallel_plan.rs) demonstrates retries.
- `AgentSession::prepare_turn_with_token_budget` accepts a model-specific
  input counter. It measures the final redacted provider body and reduces
  optional replay history within the caller's byte ceiling. A typed
  `TokenBudgetError` leaves the attempt available for another preparation.
- `PreparedSessionTurn::into_transport` returns the HTTP request and a
  bounded `SessionResponse` for either delivery mode. Its checked callbacks
  handle EOF, HTTP or transport failure, stale attempts and retryable
  decoding errors. Existing manual decoding APIs remain available.

- `AgentSession::prepare_turn` pairs a live attempt with its session
  instructions, redacted request, response decoder and context report.
  `SessionTurnSpec` accepts optional environment and selected block context.
  Its optional `max_replay_bytes` limit reports the required minimum if
  recent evidence cannot fit. NativeTools uses labeled command and message
  records. `legacy_prompt()` selects the original built-in instructions
  and canonical JSON replay in either protocol.
- `AgentSession::observation_stream` samples incremental command output
  against the approved proposal and its owning session. `ObservationReport`
  exposes byte counts, elision and diagnostic retention.
- `build_user_prompt_with_report` and `repetition` expose content-free
  diagnostics for replay loss and repeated command sequences.
- Added a [long task example](examples/long_task.rs) and reproducible
  [session evaluation](docs/evaluation.md) with an offline CI check.
- Typed research feedback checks visible context trial statuses and exact
  decimal scores, with numeric equivalence and omitted-history compatibility.
  Complete histories reject unknown feedback trial identities.

- Research contexts cross-check the declared best against complete histories and
  the visible baseline against its frozen commit, while allowing omitted history.
- Research contexts reject `needs_proposal` when a visible trial is queued or
  running, without requiring pending work to appear in a bounded nonready window.
- A complete research history needs a successful original or retried baseline
  before it can request a proposal.
- Proposal-ready histories validate baseline retry order and keep the declared
  best aligned with the latest visible promotion.
- V2 feedback keeps original attempt order for recovered trials admitted later
  and still checks their visible status and scores.
- Prepared research messages preserve objective, budget, and score numbers
  exactly and count those bytes toward the embedded context limit.
- Research requests report structural errors before extracting exact numbers.
  Fixed context and feedback bounds are checked against the original decimal.
- Proposal-ready contexts reject a hidden incumbent when visible lineage proves
  a descendant was promoted, or when a kept trial supersedes the original baseline.
- Research proposals enforce the 32 KiB limit on jsh's canonical encoding as
  well as on the received JSON bytes.
- Exact-limit proposal evidence can be validated and replayed with its final
  newline.
- Research path length checks use the same Unicode character limit as jsh.
- Proposal, edit-plan, and trial hypotheses use jsh's whitespace rules to
  reject blank text.
- Research validation now requires stage-specific failure categories, distinct
  feedback trial identities, admission before bound feedback and screening before
  confirmation. Context scores must agree with trial status. Existing valid V1/V2
  inputs and model edit-plan schemas remain unchanged.
- Successful remote observations expose their exact digest-verified metrics
  JSON through `metrics_artifact_json()`, preserving wide integer measurements.

- Added opaque `ModelRequestToken` identities and checked response/failure
  ingestion methods to isolate asynchronous attempts across retries,
  subsequent turns, session restoration, and task resets. Stale callbacks
  return `ModelRequestError::StaleRequest` before changing the current session.
  Existing ingestion methods and `SessionError` remain source-compatible.
- Added content-free `StreamProgress` snapshots on `StreamParser` and
  `AgentStream` for byte/frame/text/argument/call counters and terminal state.
- Added an executable recovery lifecycle example and public-API integration
  coverage across all three providers, both protocols, complete delivery, and
  multiple UTF-8-splitting streaming chunk sizes.

- Added `validate_command_text`, `CommandTextError`, and the public
  `MAX_COMMAND_BYTES` ceiling so terminals and shells can share the exact
  bounded, nonempty, single-line, control-free, visually unambiguous command
  contract used by model parsing, editing, and snapshot restoration. The API
  returns the original slice without normalization and does not imply that a
  structurally valid command is safe to execute.
- Exported `is_unsafe_invisible_char` so integrations can apply the crate's own
  invisible/bidirectional rule instead of re-deriving it. It is the only such
  check on a model-proposed command, and while it was crate-private every
  consumer kept a private copy that could only diverge from it; a review card,
  or a shell branch that inserts a proposal into the input buffer, can now call
  the same predicate the proposal was validated with. The set may be widened,
  never narrowed, and a test sweeps every Unicode scalar to hold it to that in
  both directions.
- Added the narrow `validate_no_duplicate_members(&[u8])` structural preflight
  used by jagent's own wire decoders, so integrations can apply the identical
  recursive uniqueness rule to other already byte-bounded JSON trust
  boundaries before typed deserialization. Development tests force
  serde_json's map-backed `arbitrary_precision` number and `raw_value` paths so
  downstream feature unification cannot silently change that contract.
- Added `HttpRequest::transport_metrics` and `validate_transport` with a
  content-free `HttpRequestMetrics` report. Generated requests now carry
  explicit URL, header-count, aggregate-header-byte, JSON-object, and body
  postconditions before leaving the sans-I/O boundary. Directly constructed or
  mutated requests receive the same HTTPS/loopback-HTTP authority checks, and
  ambiguous duplicate JSON fields are rejected recursively.

- Added versioned `AgentCapabilities` discovery for protocol/delivery
  negotiation across split terminal and shell integrations. Its bounded ASCII
  token supports capability subsets, strict parsing, and preference-ordered
  negotiation; `prepare_agent_request` consults the same provider capability
  table before constructing a request.
- Added exact protocol/delivery pairs in capability token version 2 while
  retaining strict version-1 decoding and compatibility-first v1 emission.
  Peer-version-aware and explicit v2 APIs prevent a new endpoint from sending
  an unsupported-version token to an unprobed 0.7 peer. Added
  `CommandExecutionOutcome` plus `observe_execution` so integrations cannot
  turn setup failures into synthetic exit codes.

- Added a runnable no-I/O NativeTools streaming example and a production
  integration guide covering transport, response decoding, review, failure,
  cancellation, and persistence boundaries.
- Added contributor and private security-reporting guidance.
- Added a dedicated Rust 1.86 CI lane, packaged-crate verification, executable
  example checks, pull-request dependency review, and weekly Cargo and GitHub
  Actions update checks.
- Added `AgentResponse::protocol`, `AgentStream::protocol`, and
  `AgentStream::is_complete` for integration diagnostics, plus an error source
  from `SessionError::Protocol` to its underlying `ParseError`.

### Changed

- History budgeting reuses compact prepared text that already fits and avoids
  allocating a sampled copy of a turn outside the retained window.
- JSON duplicate-member checks borrow unescaped names and keep small objects'
  member tracking on the stack.
- History byte accounting measures JSON escaping directly from UTF-8 bytes.
- History elision counts only the changed edges between candidate samples
  when fitting text into the encoded JSON budget.
- History preparation trims the oldest assistant turns in one pass before
  restoring chronological order.
- Selected terminal blocks serialize directly from their typed JSON fields.
- Session prompts preserve the latest retained user instruction and select
  complete recent turns when the transcript exceeds the prompt budget.
  Approved proposals stay with their execution results, and a prompt marker
  reports omitted activity separately from in-memory transcript compaction.
- Session prompt rendering appends retained turns directly to one buffer.
- Redaction can skip its ordered replacements after one scan finds no
  candidate matches in ASCII text.
- Default agent request redaction scrubs decoded terminal and environment
  fields, keeps their JSON parseable, and reports elision when replacements
  exceed the prompt budget.
- Default redaction also scrubs decoded `say` and `run` actions replayed in
  session prompts. Multiline private-key redaction still spans replay-shaped
  lines inside a plaintext key block.
- Ordinary chat redaction recognizes the prompt builders' canonical terminal
  and environment sections and preserves their JSON.
- Redaction covers complete compound credentials in Bearer, explicit token
  and API-key headers, and sensitive URL parameters even when a provider rule
  matched only one segment.
- Prompt composition reserves the bounded session and environment before
  sampling selected terminal context against the encoded request budget.
- Complete Ollama agent responses match streaming chat handling for optional
  `done_reason` and nested `message.content`.
- A normally completed blank text response reports `EmptyResponse` in
  either delivery mode. Generation-limited text responses retain their limit
  and usage metadata even when no text was emitted.
- Agent streams validate completion metadata and the selected protocol before
  publishing tool calls or `Done`. Generation-limited native replies report
  the limit and usage while discarding tool calls in both delivery modes.
- Anthropic streaming requires an object for non-null `message_start.message`.
  OpenAI-compatible frames require distinct tool-call indexes within a frame.
- OpenAI-compatible complete responses validate the types of content and
  optional response IDs. Complete and streaming responses share the ID check.
- Ordinary chat decoding rejects explicit provider errors, Anthropic pauses
  and refusals, OpenAI refusals and filters, and incomplete Ollama responses.
  Complete chat, tool, and research decoders reject OpenAI streaming chunks.
- Research author completion decoding rejects explicit provider error markers
  before reading any choices.
- Endpoint validation rejects bare hexadecimal IPv4 spellings that URL parsers
  can interpret as numeric hosts.
- Research context uses round-trip JSON floats for reservation checks at the
  exact budget boundary. Pending actions require a visible matching trial or
  an unclaimed omitted slot for one.
- Research snapshots check queued evaluation, budget exhaustion, and baseline
  retry against available budget and visible work in jsh's decision order.
- Research snapshots reject a second visible running trial and scores attached
  to work still running.
- jsh stage means stay within the observed seed-score range under floating-point
  rounding.
- Research objectives and remote result keys use the evaluator's shared
  128-character metric-name limit.
- Agent run proposals validate the raw command before trimming surrounding
  spaces, so boundary control characters and overlong commands are rejected.
- Research edit requests validate the embedded context in the decoded input
  and use that same data to build the authoring prompt.
- Research proposal preparation serializes the validated context by reference
  and preserves the existing prompt and schema.
- Sessions update their transcript byte counts when turns change. History
  compaction and snapshot capture reuse those counts. Prompt byte accounting
  measures rendered fields without allocating a rendered turn.
- Snapshot restore excludes command-execution diagnostics from the possible
  model-turn count in complete histories. History compaction keeps approved
  proposals and their execution diagnostics together.
- Snapshot restore requires a pending model attempt immediately after a
  reported execution failure when model turns remain.
- Snapshot restore rejects user input immediately following a proposal-bound
  execution failure that left the session awaiting the model.
- Snapshot restore rejects new user input and model attempts after retained
  actions prove that the session turn budget is exhausted.
- Remote observation metrics follow the jsh evaluator's name, count, and
  finite-number bounds.
- Successful remote observations verify `metrics_sha256` over the metrics
  artifact encoded in jsh's canonical JSON format.
- Research author completion decoding accepts an empty refusal indicator and
  enforces the 64 KiB next-round source budget across the resulting file set.
- Anthropic and OpenAI-compatible streams reject named SSE error events
  before emitting text, tool calls, or completion from those frames.
- High-level Agent stream diagnostics report provider errors and unsupported
  metadata without exposing the provider's error body or field values.
- Research path validation shares an allocation-free path prefix check between
  editable/protected overlap checks and source-authoring requests.
- Request preparation reuses its already-bounded history by reference, with
  independent canonical-history validation and cached encoded-size accounting.
  It no longer clones/bounds the same history a second time; provider request
  bytes and truthful history diagnostics are preserved.
- High-level request preparation skips redaction for older turns when their
  mandatory message framing alone cannot fit in the remaining history budget.
- Provider request serialization borrows message text, system prompts, and
  extension values directly.
- Streaming processes complete lines directly from transport chunks, reuses
  fragmented-line and SSE buffers, and avoids cloning tool-delta JSON arrays
  or Ollama argument objects. Tool-field limits are checked before copying.

- Provider extension values are measured through the JSON serializer before
  cloning or request assembly, with independent per-value and cumulative
  encoded budgets. Extension failures and duplicate/reserved-name diagnostics
  no longer reflect caller-controlled names or values.
- Provider configuration rejects port zero and caps implausible output-token
  requests, while generated headers are checked as unique canonical lowercase
  HTTP tokens with printable-ASCII values and exactly one JSON content type.

- API keys are now validated as exact, non-empty printable-ASCII HTTP header
  values. Configuration with surrounding/internal whitespace, Unicode, or
  other transport-dependent bytes is rejected instead of being silently
  trimmed or delegated to an HTTP client's inconsistent header parser.
- Declared Rust 1.86 as the crate MSRV, added docs.rs and repository metadata,
  forbade unsafe Rust, and restricted published package contents to the public
  source, examples, guides, policies, changelog, and licenses.
- Pinned every third-party CI action to a full commit SHA and made CI
  credentials read-only and non-persistent.
- Provider generation-limit reporting now includes Anthropic context-window
  exhaustion as incomplete output, including the high-level action guard and
  streaming event path.
- Selected-block and environment contexts are now budgeted after JSON encoding;
  local output elision is reported and untrusted closing-tag prefixes are
  escaped so values cannot terminate their prompt envelope.
- High-confidence redaction now covers more provider/package tokens, truncated
  private-key blocks, named secret settings and headers, and signed/OAuth URL
  parameters while remaining idempotent.
- Dangerous-command warnings now recognize shell boundaries, substitutions,
  wrappers, top-level targets, destructive Git/infrastructure/service/storage
  operations, and review-smuggling control or invisible characters.

### Fixed

- Complete OpenAI-compatible replies reject malformed choices containers
  and conflicting legacy tool calls. Agent Text actions ignore reference
  metadata and reject malformed multipart entries.
- OpenAI-compatible and Ollama streams validate tool fragments before
  emitting text from the same frame. Anthropic text block joins check the
  combined byte limit before emitting a separator.
- An oversized optional thought no longer blocks earlier command results
  that still fit the session replay budget.
- OpenAI-compatible streams classify Mistral `model_length` and `error`
  consistently with complete responses. Streaming checks the total tool
  argument budget after normalizing missing or blank arguments to `{}`.
- Debug formatting of both stream accumulators excludes buffered data,
  assistant text and private tool arguments.
- Outbound redaction covers AWS STS settings, signed URL session tokens,
  common camelCase credentials, URI passwords with empty usernames and
  quoted settings truncated at line or sample boundaries.

- Structured complete chat responses retain usage and the generation-limit
  flag when the provider stops before emitting visible text.
- Edit request and plan debug output reports counts without exposing source
  contents, paths, or hypotheses.
- Prepared history debug output shows the message count and preparation report
  without exposing message text.
- Ordinary complete Ollama chat rejects a non-boolean `done` field.
- OpenAI-compatible streams accept a bounded JSON object for a native tool
  call's arguments, including the shape used by Mistral.
- Complete OpenAI-compatible replies treat Mistral's `model_length` as
  truncation and reject an explicit generation `error`.
- Anthropic streams validate the `message_delta` container before using stop
  metadata or usage.
- Anthropic streams accept server tool argument fragments and omit those calls
  from the tools returned for local execution.
- Request redaction covers adjacent shell fragments in an explicit credential
  assignment, including quoted segments in terminal evidence.
- Complete OpenAI-compatible Agent replies validate typed text and thinking
  chunks. Extraction excludes thinking from visible reply text.
- Signed remote research results apply the metric limit to exact integer
  tokens before accepting the canonical artifact.
- Live transcript and snapshot compaction retain rejection feedback together
  with the proposal it addresses.
- Successful OpenAI-compatible tool streams require a function name before
  publishing native calls, matching complete-response decoding.
- Anthropic streams reject mismatched known SSE event names before publishing
  frame content or completing tool calls.
- Complete OpenAI-compatible replies reject explicit multipart refusal markers
  in chat and native tool responses.
- OpenAI-compatible streams validate terminal metadata and the tool-list shape
  before publishing content from that frame.
- Anthropic completion parsing recognizes an explicit refusal in structured
  stop details, including in streamed responses.
- Ollama validates the optional native function index in complete and streamed
  replies.
- OpenAI-compatible streams accept typed text chunks used by Mistral reasoning
  streams while keeping thinking chunks out of visible text.
- Complete native-tool replies enforce the same cumulative argument budget as
  streamed replies.
- Anthropic streamed text blocks must finish in content order before the next
  text block begins, preserving the boundaries of the final response.
- Ollama streams retain usage counters from valid nonterminal frames when the
  terminal frame supplies only the remaining counters.
- Authenticated remote research responses accept an optional UTF-8 BOM within
  the original signed byte limit.
- Anthropic streams retain cumulative usage updates before `message_stop`,
  including metadata sent after the stop reason.
- Selected terminal blocks preserve fitting command and working-directory
  metadata before spending the remaining JSON budget on output.
- Anthropic streams reject prefilled content and terminal stop reasons in
  the initial `message_start` envelope before accepting tool fragments.
- OpenAI-compatible streams reject complete response objects or messages before
  they can emit text or finalize a pending tool call.
- A content-filtered OpenAI-compatible frame emits its error before publishing
  any text or tool fragments from that frame.
- Research validation binds commits, selected blobs, and proposal schemas to
  the frozen repository's SHA-1 or SHA-256 object ID width.
- OpenAI-compatible and Ollama streams reject explicitly typed provider error
  frames before emitting text, tool calls, or completion.
- Research contexts accept literal whitespace-only Git path prefixes that
  jsh can freeze in a manifest. Selected source paths still require nonblank names.
- Request builders check credential requirements and system prompt length
  before processing history.
- User prompts reserve encoded space for the complete environment and terminal
  context sections before shortening the instruction.
- OpenAI-compatible streams bind explicit response IDs across content and
  usage frames and reject repeated finish reasons. Anthropic streams reject
  repeated or late `message_start` events and malformed stop-reason types.
- Edited approvals and rejections with feedback check cancellation and proposal
  identity before validating the submitted content.
- Agent response decoders reject explicit non-assistant roles in complete
  and streamed output.
- Recover older compacted version-1 snapshots that start with the output of an
  omitted proposal. Restoration discards the unbound output and validates the
  remaining transcript normally.
- Sessions remain restorable at the proposal identifier limit. A model reply
  that attempts to allocate another identifier consumes only its own turn.
- Complete OpenAI-compatible agent responses reject legacy `function_call`
  payloads. Anthropic streams reject errors on ordinary frames before emitting
  their content.
- Remote research observations require a positive lease interval and a matching
  exchange nonce with nonblank, NUL-free text.
- Live session snapshots stay within the 256 KiB JSON limit by retaining the
  most recent restorable history when escaping expands the encoded transcript.
- Research snapshots require visible parents to be completed and to precede
  their children. Omitted parent, incumbent, and feedback identities share the
  same trial count. Feedback for a known omitted trial must agree with its
  status as a parent or incumbent.
- Model retry failures preserve the recorded execution outcome in restored
  version 1 sessions, including older unknown-result diagnostics.
- Research contexts bind a declared original baseline and visible successful
  baseline retries to the frozen commit, including when the original trial is
  outside the visible window.
- Ollama agent responses reject misplaced top-level tool calls in both complete
  and streaming delivery. Streams reject misplaced calls and invalid types for
  `message` or `done` before emitting the frame's payload. A non-null
  `done_reason` is validated on its terminal frame before payload publication.
- Main CI runs its minimum-version checks with Rust 1.86 explicitly, even with
  the repository's stable toolchain override active.
- Submitting new input at the final turn no longer overwrites a pending
  approval, in-flight execution, or completed state with `TurnLimitReached`.
  Rejected transitions leave the session and its snapshot unchanged.
- Snapshots produced by rejecting the final proposal with feedback now
  restore correctly; the final user turn must immediately follow the rejected
  proposal, so unrelated forged final user turns remain invalid.
- Overlapping Anthropic tool blocks retain their opening order even when
  blocks close in a different order.
- OpenAI-compatible scalar or array `function` fragments fail immediately
  instead of being silently ignored until a later fragment supplies a value.
- Restored a missing `#[test]` attribute on the container-init regression and
  resolved strict Clippy/formatting failures present on the upgrade baseline.

- `runc run` and `crun run` now expose explicit command overrides to the same
  classifier as `docker run`, so low-level OCI launches warn on destructive
  child argv instead of stopping at the runtime name.
- `dumb-init` and `tini` init wrappers no longer hide the program they exec.
  Their option parsing now exposes the direct child argv to the dangerous-command
  classifier, so container PID-1 forms such as `dumb-init rm -rf /` warn like
  the bare command.
- `docker run` and `podman run` no longer stop at the engine name when an
  explicit image command is present. Flag parsing exposes the post-image argv to
  the same dangerous-command classifier, so forms such as
  `docker run --rm alpine rm -rf /` warn like the bare command.

- Snapshot restoration now binds approval and in-flight execution states to
  the final retained proposal, validates model-turn accounting and terminal
  state shape, and requires an approved command's observation to be adjacent
  (or its exact proposal-bound execution-failure diagnostic to be retained).
  A syntactically valid persisted transcript can no longer cover an older
  approval card with newer text, reorder an observation, or silently erase an
  approved command's outcome.

- Rejected serde_json's private RawValue sentinel during structural preflight.
  With the dependency's `raw_value` feature unified into a downstream graph,
  native `Value` decoding otherwise reparsed the sentinel's string value as a
  new unchecked JSON document, allowing nested duplicate members to bypass the
  first pass and collapse with last-value-wins semantics.
- Structural preflight also rejects the private Number sentinel as a literal
  object member. Genuine arbitrary-precision JSON numbers remain valid.

- `HttpRequest::validate_transport` now rejects duplicate JSON object members
  recursively, including nested messages, tools, and provider options. The
  earlier top-level-only preflight left directly constructed or mutated bodies
  with parser-dependent first-value/last-value semantics below the root.
- Complete provider responses, SSE/NDJSON frames, JSON-in-text actions, and
  string-valued native-tool arguments now reject duplicate JSON object members
  at every depth. The shared duplicate-aware preflight prevents
  first-value/last-value parser differences from changing a completion state
  or proposed command without allocating a second response tree.
- The protocol-aware request path now rejects a second history omission at
  runtime in release builds. A future drift between preparation and provider
  JSON-wire budgets can no longer silently make `AgentRequestReport`
  understate lost context.
- Corrected migration guidance to distinguish the high-level request path's
  default secret redaction from the low-level builders' explicit preparation
  policy.
- Streaming SSE/NDJSON framing now accepts CRLF delimiters split across
  transport chunks, bare-CR record endings, and an initial SSE UTF-8 BOM.
- Ollama error payloads are surfaced as structured provider failures instead
  of falling through to unrelated response-shape errors.
- Base URL validation now requires an ASCII DNS hostname or canonical IP
  literal and rejects ambiguous numeric, encoded, empty-label, and otherwise
  transport-dependent host spellings.

### Compatibility

- High-level `AgentResponse` decoding now requires one complete,
  protocol-consistent provider envelope before action parsing. The low-level
  native-tool parser retains harmless sparse-fixture compatibility while
  rejecting explicit failures, ambiguous choices, and completion metadata
  inconsistent with a present call; the legacy low-level chat parser remains
  a tolerant text extractor.

### Security

- History redaction covers literal curl username/password arguments and
  additional explicit authentication headers, including quoted header dumps.
- Network-to-interpreter warnings now follow downloaded bytes across an entire
  shell pipeline instead of checking only the adjacent stage, so filters such
  as `tee` or `sed` cannot hide a later interpreter. The stdin-interpreter set
  now also covers `ash`, the C-shell family, `python2`, and `php`.
- Network provenance now follows a bounded chain of `xargs` dispatchers to its
  fixed command. GNU/POSIX and common BSD option values are consumed before
  classification, covering `curl | xargs sh` without mistaking `-I sh` or
  `-n sh` option arguments for an interpreter.
- Destructive-command classification now reviews the fixed utility and argv
  behind the same bounded `xargs` chain. Dispatching `rm -rf /`, destructive
  Git operations, or elevation wrappers through `xargs` no longer suppresses
  the warning, while runtime stdin content is deliberately not guessed.
- Shell redirections are now excluded from the warning classifier's argv while
  preserving the command on either side. Attached, leading, fd-duplication,
  here-string, numeric-fd, and Bash `{named}`-fd forms can no longer disguise
  `--hard`, a top-level removal target, or the real executable.
- GNU `env -S` / `--split-string` carriers are now decoded with env's argument
  grammar and combined with trailing argv before destructive/interpreter
  classification. Unique long-option abbreviations are resolved, nested split
  options are bounded, and malformed variable names or `--null` plus a command
  remain inert. `${NAME}` expansion warns instead of guessing runtime bytes;
  exceeding the env/xargs dispatcher review budget now warns fail-closed.
- Bash builtin wrapper parsing now consumes `exec -a NAME`, including attached
  and clustered forms, before reviewing the actual executable. Query-only
  `command -v/-V`, help/invalid options, and non-builtin `builtin` targets stay
  inert instead of misclassifying their remaining argv as an executed command.
- Fixed argv behind `env`, BusyBox `env`, or `xargs` now remains in
  direct-execution context across nested external wrappers: shell-only
  assignments, `command`, and `eval` are no longer reparsed after dispatch.
  Fixed network fetchers remain visible across the same bounded walk, and `--`
  correctly ends env options without disabling following `NAME=VALUE` operands.
- Top-level external execution wrappers and `exec` now preserve direct child
  argv instead of reapplying shell assignments, reserved words, or builtin
  prefixes. Bare Bash `time` remains a shell pipeline keyword; command-resolved
  or path-qualified GNU `time` remains an external wrapper.
- Destructive-command warnings now decode shell ANSI-C quoting before
  classification. Hex, octal, and Unicode escapes or concatenated quote parts
  can no longer disguise the executable in forms such as
  `$'\x72\x6d' -rf /` or hide a destructive `eval`/`sh -c` script, while the
  same spelling passed as ordinary data remains unflagged.
- High-confidence setting redaction now consumes complete single- or
  double-quoted credential values, including whitespace, punctuation, and
  escaped quotes. Explicit `*_PASSWORD`, `*_SECRET`, and provider-token labels
  no longer leak a suffix merely because the secret is not base64-shaped.
- Unquoted credential settings now accept punctuation and backslash-escaped
  bytes behind explicit labels, and generic `*_SECRET` / `*_TOKEN` names use
  the same redaction path. Shell operators and structured-data closers remain
  boundaries so adjacent commands and fields stay available to the model.

- The invisible/bidirectional character set that gates every model-proposed
  command, provider model name, endpoint URL, and generated header value now
  matches the whole supplementary tag plane (`U+E0000..=U+E0FFF`) and the
  reserved specials (`U+FFF0..=U+FFF8`) rather than only the tag characters and
  variation selectors Unicode has assigned. Unassigned code points such as
  `U+E0000` and `U+E0080` have general category `Cn`, so `char::is_control` is
  false and they are not whitespace; a reply like
  `{"action":"run","command":"ls -la /etc\u{E0000}"}` previously passed
  `validate_command` and reached the approval card carrying text the reviewer
  could not see. Assigned neighbours (`U+FFF9..=U+FFFB` interlinear annotation
  anchors, `U+13430` onward) remain valid command text.
- High-level response handling now fails closed before action conversion on
  provider refusals, content filtering, context truncation, unknown completion
  reasons, multiple choices, legacy `function_call` deltas, malformed choices,
  and invalid tool-call types.
- The high-level Anthropic/OpenAI `AgentStream` now requires a supported
  completion reason before the final marker (the low-level `StreamParser`
  event contract remains compatible), and non-streaming OpenAI/Ollama replies
  reject explicitly non-function tool-call types.
- Anthropic/OpenAI completion reasons must agree with whether a tool payload is
  present, so tool-shaped endings cannot promote valid-looking text and
  ordinary endings cannot authorize contradictory tool calls.

## [0.7.0] - 2026-08-10

### Added

- Added `AgentRequestSpec` and `prepare_agent_request`, the recommended
  protocol-aware request path with matching built-in prompts, declarative
  streaming, default high-confidence secret redaction, and a history
  preparation report.
- Added `PreparedAgentRequest::parse_response` and `response_stream` so the
  response provider, protocol, and delivery mode stay bound to the request;
  using the wrong delivery path is rejected.
- Added `HistoryReport`, `PreparedHistory`, and report-bearing history helpers
  that distinguish changed, middle-elided, and fully omitted turns.
- Added `AgentResponse` to unify bounded Text and NativeTools response parsing,
  metadata access, and action conversion. Text mode now rejects native tool
  calls explicitly.
- Added `AgentStream`, which folds low-level events into an `AgentResponse` and
  succeeds only after a complete, protocol-consistent stream.
- Added NativeTools request, non-streaming response, and streaming support for
  Ollama `/api/chat` using its OpenAI-shaped tool-call wire format.
- Added `AgentSession::accept_agent_response` as the high-level response
  ingestion point.
- Added `pending_proposal`, `transcript_truncated`, rejection feedback, and
  explicit command-execution failure transitions to the session API.
- Added an integration-first, no-I/O quickstart example and complete MIT and
  Apache-2.0 license texts.

### Changed

- Aligned local development and CI with the terminal-family Rust `stable`
  toolchain convention (`minimal` profile with rustfmt and Clippy).
- High-level agent request preparation now redacts high-confidence secrets by
  default before history budgeting. Opting out is explicit.
- `HttpRequest` debug output now reports only URL/body lengths and header count
  instead of emitting AI-bound context or caller-controlled header names and
  values.
- Plain HTTP loopback endpoints are accepted for every provider so local
  OpenAI-compatible servers and proxies can be configured without weakening
  the HTTPS requirement for remote hosts.
- Base URL validation now rejects surrounding whitespace and ports outside the
  `u16` range.
- Failed provider, transport, and command turns are framed as general bounded
  diagnostics rather than incorrectly describing each as a JSON violation.
- In-place proposal lifecycle changes re-run transcript compaction before the
  session can be snapshotted.

### Compatibility

- Existing provider request builders, response parsers, native tool helpers,
  `StreamParser`, and protocol-specific session ingestion methods remain
  available as lower-level APIs.
- Existing `bound_history` and `bound_history_with` tuple results are retained;
  the new report-bearing variants are additive.
- The validated snapshot wire version remains version 1.

### Security

- Default history preparation now avoids cloning oversized clean turns before
  bounding them, preventing attacker-controlled transient memory growth.
- Anthropic streaming now validates the complete content-block lifecycle and
  rejects index reuse or block-kind confusion before publishing tool calls.
- Token-limited Text responses cannot become actions even when their partial
  contents happen to be syntactically valid JSON.
- Text-mode non-streaming and streaming paths fail closed when native tool
  calls appear.
- Custom environment tag names are syntax- and length-checked before they are
  used as untrusted-data framing delimiters.
- A complete streamed tool call still becomes only a proposal and never an
  execution authorization.

## [0.6.0] - 2026-08-08

### Added

- Added bounded snapshot decoding with allocation budgets and semantic restore
  validation.
- Added bounded byte-oriented parsing for non-streaming text and native tool
  responses.
- Added raw-response and decoded-frame ceilings to the streaming parser.
- Added reported request builders, provider configuration validation, and
  request-side history/system-prompt budgets.

[Unreleased]: https://github.com/beamiter/jagent/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/beamiter/jagent/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/beamiter/jagent/releases/tag/v0.6.0
