//! Sans-IO incremental parsing of streaming chat responses.
//!
//! [`StreamParser`] consumes the raw HTTP response body of a streaming chat
//! request (see [`crate::provider::build_chat_request_streaming_with_report`]) as it
//! arrives and yields [`StreamEvent`]s. It is a push parser: the integration
//! feeds whatever byte chunks its transport produces — split mid-line,
//! mid-UTF-8 sequence, or mid-frame — and calls [`StreamParser::finish`] at
//! EOF. One parser instance handles exactly one response.
//!
//! Wire formats:
//!
//! - **Anthropic** Messages SSE: `content_block_delta`/`text_delta` frames
//!   carry text, `message_delta` carries `stop_reason` and usage,
//!   and `message_stop` terminates. Recognized SSE event names must match
//!   their JSON payload types.
//! - **OpenAI-compatible** chat.completions SSE: `data:` JSON frames carry
//!   `choices[0].delta.content` and `finish_reason`, plus an optional usage
//!   frame; `data: [DONE]` terminates.
//! - **Ollama** `/api/chat` NDJSON: one JSON object per line with
//!   `message.content` deltas and complete `message.tool_calls[]` entries; the
//!   `"done": true` frame carries `done_reason` and token counts and
//!   terminates.
//!
//! Semantics match [`crate::provider::parse_chat_response_full`]: the
//! concatenated [`StreamEvent::TextDelta`]s equal the text it would extract
//! from the equivalent non-streaming response (including the `"\n"` join
//! between multiple Anthropic text blocks), [`StreamEvent::ReachedTokenLimit`]
//! mirrors `reached_token_limit`, and [`StreamEvent::Usage`] mirrors its
//! usage extraction.
//!
//! Fail closed (jagent invariant #2): a malformed or duplicate-member frame,
//! an invalid-UTF-8 frame, payload after an end signal, an empty completed text
//! response, a provider-reported stream error, or an exceeded bound emits one
//! [`StreamEvent::Protocol`], after which the parser is inert and ignores all
//! further input. Bounds (invariant #3): the raw response, number of decoded
//! frames, a single buffered line/frame, cumulative delivered text/tool
//! arguments, and the number of calls are capped. Completed tool blocks remain
//! private until the enclosing response succeeds, so a later error cannot
//! leave an actionable call behind.
//!
//! UTF-8 and line handling: input is buffered as bytes and split on LF, CRLF,
//! or bare CR without splitting a multi-byte character. CRLF may itself span
//! two pushes, and SSE's optional initial UTF-8 BOM is accepted. A *complete*
//! frame that still fails UTF-8 validation is rejected as malformed rather
//! than decoded lossily — every supported wire format is JSON, which is valid
//! UTF-8 by definition, so replacement characters could only corrupt model
//! text.

use crate::provider::{
    openai_finish_reason_is_limit, validate_assistant_role, validate_ollama_tool_call_placement,
    validate_openai_response_id, Provider, ProviderError, Usage, MAX_MODEL_TEXT_BYTES,
    OPENAI_GENERATION_ERROR,
};
use crate::text::elide_middle;
use crate::tools::{
    serialize_tool_arguments, validate_ollama_function_index, AgentProtocol, ToolCall,
    MAX_STREAM_TOOL_CALLS, MAX_TOOL_ARGUMENTS_BYTES, MAX_TOOL_ID_BYTES, MAX_TOOL_NAME_BYTES,
};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashMap;

/// Provider detail retained in a low-level [`StreamEvent::Protocol`] message
/// is elided to this many bytes.
const MAX_ERROR_DETAIL_BYTES: usize = 256;
const PROVIDER_RESPONSE_ERROR: &str = "provider returned an error instead of a completion";
const OPENAI_RESPONSE_REFUSED: &str = "OpenAI-compatible provider refused the response";
const OPENAI_MIXED_TOOL_ARGUMENTS: &str =
    "OpenAI-compatible tool call mixes string and object arguments";
const ANTHROPIC_DATA_AFTER_STOP: &str = "Anthropic streamed data after its stop reason";
pub(crate) const TEXT_STREAM_CONTAINED_TOOL_CALL: &str =
    "text protocol stream contained a native tool call";
pub(crate) const STREAM_MISSING_COMPLETION_REASON: &str =
    "stream reached its final marker without a supported completion reason";

/// Maximum raw body bytes one [`StreamParser`] will inspect for a response.
///
/// Streaming JSON carries framing overhead beyond the retained 256-KiB model
/// text budget, but it must not become an unlimited sequence of keep-alives or
/// semantically irrelevant frames. Integrations should use the same ceiling at
/// their transport boundary where possible; the parser enforces it again so
/// its public sans-IO API is safe on its own.
pub const MAX_STREAM_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum JSON/SSE payload frames decoded for one response.
///
/// This independently bounds CPU and repeated temporary `serde_json::Value`
/// allocations when an attacker sends many tiny frames inside the raw-byte
/// ceiling. SSE comments and blank lines consume the raw-byte budget but are
/// not decoded frames.
pub const MAX_STREAM_FRAMES: usize = 4096;

/// Content-free counters and completion state for one response stream.
///
/// Integrations can display these counters while private tool arguments are
/// still arriving, without copying or exposing model text. Counters remain
/// available after completion or failure. This value never authorizes a tool
/// call or proves that a completed response contains a valid agent action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamProgress {
    /// Raw body bytes inspected, including framing and keep-alives. Input
    /// after completion or failure is ignored and is not counted.
    pub raw_response_bytes: usize,
    /// Payload frames inspected, including a terminal SSE sentinel and any
    /// malformed frame that caused failure. Comments are not payload frames.
    pub decoded_frames: usize,
    /// UTF-8 bytes emitted as text deltas, including Anthropic block joins.
    pub text_bytes: usize,
    /// Tool-argument bytes accepted before completion or failure, before
    /// normalizing blank arguments to `{}`. Calls remain private until
    /// completion and this count conveys no execution permission.
    pub tool_argument_bytes: usize,
    /// Distinct tool calls opened, including calls later discarded on error.
    pub tool_calls: usize,
    /// Whether the parser emitted [`StreamEvent::Done`].
    pub is_complete: bool,
    /// Whether parsing or protocol validation failed before completion.
    pub is_failed: bool,
}

/// One parsed increment of a streaming chat response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    /// The next fragment of assistant text, in order. Concatenating every
    /// delta of a completed stream yields exactly the text that
    /// [`crate::provider::parse_chat_response_full`] would extract from the
    /// equivalent non-streaming response.
    TextDelta(String),
    /// The provider stopped before a complete response because it exhausted a
    /// generation bound — Anthropic `stop_reason` `"max_tokens"` or
    /// `"model_context_window_exceeded"`, OpenAI `finish_reason` `"length"`
    /// or `"model_length"`, or Ollama `done_reason` `"length"`. Emitted at
    /// most once per stream. This includes context-window exhaustion, which
    /// can also leave partial JSON that is unsafe to promote to an action.
    ReachedTokenLimit,
    /// A native tool call from a response that finished successfully.
    /// Anthropic's `tool_use` block must first reach `content_block_stop`, and
    /// the enclosing response must then complete (`message_stop`, or EOF after
    /// an explicit stop reason); OpenAI-compatible calls are finalized at the
    /// response completion marker. Ollama sends complete calls rather than
    /// fragments, but they likewise remain private until its `"done": true`
    /// frame. Calls are emitted in the order they were opened, always
    /// immediately before [`StreamEvent::Usage`] and [`StreamEvent::Done`]. A
    /// later malformed or truncated frame therefore cannot leave an
    /// already-published call for a caller to act on. The value is identical
    /// in shape to what
    /// [`crate::tools::parse_tool_response`] extracts from the equivalent
    /// non-streaming reply, so
    /// [`crate::tools::ToolResponse::to_action`] applies unchanged.
    ToolCall(ToolCall),
    /// Token usage reported by the provider. Emitted at most once, directly
    /// before [`StreamEvent::Done`], and only when the provider reported at
    /// least one count. A transport interruption before valid completion
    /// never emits usage.
    Usage(Usage),
    /// The provider's completion frame arrived (`message_stop`, `[DONE]`, or
    /// `"done": true`). The parser is inert afterwards; a subsequent
    /// [`StreamParser::finish`] returns no further events.
    Done,
    /// A malformed frame, invalid UTF-8, a provider-reported error, or an
    /// exceeded byte bound. Fail closed: the parser is inert afterwards and
    /// ignores all further input.
    /// [`crate::AgentStream`] omits free-form provider error details and
    /// unsupported wire values from these diagnostics.
    Protocol(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Streaming,
    Finished,
    Failed,
    EmptyResponse,
}

/// Provider block type retained for the lifetime of one Anthropic response.
/// Known delta kinds are accepted only for the block type that owns them;
/// unknown block/delta pairs remain forward-compatible without allowing a
/// known text/tool/thinking delta to be rebound to the wrong kind of block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AnthropicBlockKind {
    Text,
    ToolUse,
    ServerToolUse,
    Thinking,
    Other,
}

impl AnthropicBlockKind {
    fn accepts_delta(self, delta_type: &str) -> bool {
        match self {
            Self::Text => matches!(delta_type, "text_delta" | "citations_delta"),
            Self::ToolUse | Self::ServerToolUse => delta_type == "input_json_delta",
            Self::Thinking => matches!(delta_type, "thinking_delta" | "signature_delta"),
            Self::Other => !matches!(
                delta_type,
                "text_delta"
                    | "citations_delta"
                    | "input_json_delta"
                    | "thinking_delta"
                    | "signature_delta"
            ),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::ToolUse => "tool_use",
            Self::ServerToolUse => "server_tool_use",
            Self::Thinking => "thinking",
            Self::Other => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct AnthropicBlockState {
    kind: AnthropicBlockKind,
    open: bool,
}

/// Push parser for one streaming chat response body. See the module
/// documentation for wire formats, bounds, and failure semantics.
/// Debug output exposes only the provider, optional protocol and progress.
pub struct StreamParser {
    provider: Provider,
    agent_protocol: Option<AgentProtocol>,
    phase: Phase,
    /// Bytes of the current, not-yet-newline-terminated line.
    line: Vec<u8>,
    /// A `\r` line ending has already been consumed. The following `\n`, if
    /// any, belongs to the same CRLF delimiter and must not create a second
    /// empty line. Keeping this bit across [`Self::push`] calls makes CRLF
    /// splitting independent of transport chunk boundaries.
    pending_cr: bool,
    /// The SSE standard permits one UTF-8 BOM at the very beginning of the
    /// event stream. It is stripped from the first line only.
    first_line: bool,
    /// SSE only: accumulated `data:` payload of the event being assembled.
    event_data: String,
    event_has_data: bool,
    /// SSE only: the last `event:` declaration, if recognized for this provider.
    event_name: Option<&'static str>,
    raw_response_bytes: usize,
    decoded_frames: usize,
    delivered_text_bytes: usize,
    /// Whether any delivered text survives Unicode whitespace trimming. This
    /// lets completion mirror the non-streaming parser's empty-response rule
    /// without retaining another copy of the streamed text.
    saw_non_whitespace_text: bool,
    /// Index of Anthropic's latest text block. A later text block must follow
    /// it in order, and the two are joined with `"\n"`.
    anthropic_last_text_block: Option<u64>,
    /// Anthropic content-block indexes are response-wide identities. Retain
    /// closed entries too, so an index cannot be reused after its first block
    /// closes and a delta/stop cannot be rebound to a different block kind.
    anthropic_blocks: HashMap<u64, AnthropicBlockState>,
    /// A start frame or message payload began the Anthropic response. Sparse
    /// streams may omit the start frame.
    anthropic_message_started: bool,
    /// The provider signaled end-of-message (`stop_reason`/`finish_reason`)
    /// even if its closing sentinel frame has not arrived yet.
    saw_message_end: bool,
    reached_token_limit: bool,
    usage: Usage,
    // The first explicit OpenAI response ID binds subsequent fragments.
    openai_response_id: Option<String>,
    /// Tool calls still accumulating, in the order they were opened. Keyed by
    /// the provider's own index (Anthropic content-block index, OpenAI
    /// `tool_calls[].index`) or an internal response-wide ordinal (Ollama,
    /// whose complete calls need no fragment correlation).
    pending_tools: Vec<PendingToolCall>,
    /// Calls whose provider-specific block is closed but whose enclosing
    /// response has not completed yet. Holding these back makes publication
    /// transactional: a later malformed frame or truncated response can still
    /// fail closed without leaking an actionable call to the integration.
    completed_tools: Vec<PendingToolCall>,
    /// Cumulative bytes of tool-call arguments seen, bounded like text.
    delivered_tool_bytes: usize,
    /// Response-wide count survives publication or discarding of private calls.
    opened_tool_calls: usize,
}

impl std::fmt::Debug for StreamParser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamParser")
            .field("provider", &self.provider)
            .field("agent_protocol", &self.agent_protocol)
            .field("progress", &self.progress())
            .finish_non_exhaustive()
    }
}

struct PendingToolCall {
    index: u64,
    ordinal: usize,
    id: String,
    /// OpenAI fragments may omit the name until a later frame.
    name: Option<String>,
    arguments: String,
    /// Whether an OpenAI-compatible response supplied a complete argument object.
    arguments_are_object: bool,
}

impl StreamParser {
    pub fn new(provider: Provider) -> Self {
        Self {
            provider,
            agent_protocol: None,
            phase: Phase::Streaming,
            line: Vec::new(),
            pending_cr: false,
            first_line: true,
            event_data: String::new(),
            event_has_data: false,
            event_name: None,
            raw_response_bytes: 0,
            decoded_frames: 0,
            delivered_text_bytes: 0,
            saw_non_whitespace_text: false,
            anthropic_last_text_block: None,
            anthropic_blocks: HashMap::new(),
            anthropic_message_started: false,
            saw_message_end: false,
            reached_token_limit: false,
            usage: Usage::default(),
            openai_response_id: None,
            pending_tools: Vec::new(),
            completed_tools: Vec::new(),
            delivered_tool_bytes: 0,
            opened_tool_calls: 0,
        }
    }

    pub(crate) fn for_agent(provider: Provider, protocol: AgentProtocol) -> Self {
        Self {
            agent_protocol: Some(protocol),
            ..Self::new(provider)
        }
    }

    /// Snapshot the response's bounded, content-free progress counters.
    pub fn progress(&self) -> StreamProgress {
        StreamProgress {
            raw_response_bytes: self.raw_response_bytes,
            decoded_frames: self.decoded_frames,
            text_bytes: self.delivered_text_bytes,
            tool_argument_bytes: self.delivered_tool_bytes,
            tool_calls: self.opened_tool_calls,
            is_complete: self.phase == Phase::Finished,
            is_failed: matches!(self.phase, Phase::Failed | Phase::EmptyResponse),
        }
    }

    /// Whether a provider that reports completion reasons separately from its
    /// final stream marker has supplied one we recognized.
    ///
    /// Ollama's `done: true` is itself the completion status and its
    /// `done_reason` remains optional for compatible local servers.
    fn has_explicit_completion_reason(&self) -> bool {
        match self.provider {
            Provider::Anthropic | Provider::OpenAiCompatible => self.saw_message_end,
            Provider::Ollama => true,
        }
    }

    pub(crate) fn is_empty_completion(&self) -> bool {
        self.phase == Phase::EmptyResponse && self.has_explicit_completion_reason()
    }

    /// Feed the next chunk of raw response body bytes. Chunk boundaries are
    /// arbitrary. Returns the events completed by this chunk; after
    /// [`StreamEvent::Done`] or [`StreamEvent::Protocol`] the parser is inert
    /// and always returns no events.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        // Tiny transport fragments do not amortize delimiter scanning and
        // slice setup. Retain the inexpensive byte path while sharing the
        // same bounds and reusable line/event buffers.
        if bytes.len() <= 64 {
            self.push_small_chunk(bytes, &mut events);
            return events;
        }
        let mut remaining = bytes;
        while !remaining.is_empty() && self.phase == Phase::Streaming {
            if self.raw_response_bytes == MAX_STREAM_RESPONSE_BYTES {
                self.fail(
                    &format!("stream response exceeds the {MAX_STREAM_RESPONSE_BYTES} byte limit"),
                    &mut events,
                );
                break;
            }
            if self.pending_cr {
                self.pending_cr = false;
                if remaining[0] == b'\n' {
                    // The preceding CR already flushed this line. This LF is
                    // the second half of the same CRLF delimiter, including
                    // when the pair was split across transport chunks.
                    self.raw_response_bytes += 1;
                    remaining = &remaining[1..];
                    continue;
                }
            }

            // Inspect at most the remaining response/line budget. Complete
            // lines borrow the caller's chunk; only fragmented lines require
            // copying. This also avoids scanning an arbitrarily large tail
            // after the first byte that would exceed a bound.
            let line_budget = MAX_MODEL_TEXT_BYTES - self.line.len();
            let scan_len = remaining
                .len()
                .min(MAX_STREAM_RESPONSE_BYTES - self.raw_response_bytes)
                .min(line_budget + 1);
            let scan = &remaining[..scan_len];
            if let Some(end) = scan.iter().position(|byte| matches!(*byte, b'\r' | b'\n')) {
                self.raw_response_bytes += end + 1;
                if self.line.is_empty() {
                    self.handle_line(&scan[..end], &mut events);
                } else {
                    self.line.extend_from_slice(&scan[..end]);
                    self.flush_buffered_line(&mut events);
                }
                self.pending_cr = scan[end] == b'\r' && self.phase == Phase::Streaming;
                remaining = &remaining[end + 1..];
            } else {
                self.raw_response_bytes += scan_len;
                if scan_len > line_budget {
                    self.fail(
                        &format!("stream frame exceeds the {MAX_MODEL_TEXT_BYTES} byte limit"),
                        &mut events,
                    );
                    break;
                }
                self.line.extend_from_slice(scan);
                remaining = &remaining[scan_len..];
            }
        }
        events
    }

    fn push_small_chunk(&mut self, bytes: &[u8], events: &mut Vec<StreamEvent>) {
        for &byte in bytes {
            if self.phase != Phase::Streaming {
                break;
            }
            if self.raw_response_bytes == MAX_STREAM_RESPONSE_BYTES {
                self.fail(
                    &format!("stream response exceeds the {MAX_STREAM_RESPONSE_BYTES} byte limit"),
                    events,
                );
                break;
            }
            self.raw_response_bytes += 1;
            if self.pending_cr {
                self.pending_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            match byte {
                b'\r' | b'\n' => {
                    self.flush_buffered_line(events);
                    self.pending_cr = byte == b'\r' && self.phase == Phase::Streaming;
                }
                _ if self.line.len() == MAX_MODEL_TEXT_BYTES => {
                    self.fail(
                        &format!("stream frame exceeds the {MAX_MODEL_TEXT_BYTES} byte limit"),
                        events,
                    );
                }
                _ => self.line.push(byte),
            }
        }
    }

    /// Signal EOF. Flushes any buffered final line or SSE event, then emits
    /// [`StreamEvent::Done`] if the provider had already signaled
    /// end-of-message (some OpenAI-compatible servers omit the `[DONE]`
    /// sentinel), or a truncation [`StreamEvent::Protocol`] if the stream
    /// ended mid-message. Idempotent: later calls return no events.
    pub fn finish(&mut self) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        if self.phase != Phase::Streaming {
            return events;
        }
        // A trailing CR already terminated and flushed its line in `push`.
        self.pending_cr = false;
        if !self.line.is_empty() {
            self.flush_buffered_line(&mut events);
        }
        // An SSE stream may end at EOF instead of a final blank line.
        if self.phase == Phase::Streaming && self.event_has_data {
            self.flush_sse_frame(&mut events);
        }
        if self.phase == Phase::Streaming {
            if self.saw_message_end {
                self.complete(&mut events);
            } else {
                self.fail(
                    "stream ended before the provider's completion frame; \
                     the response is truncated",
                    &mut events,
                );
            }
        }
        events
    }

    fn flush_buffered_line(&mut self, events: &mut Vec<StreamEvent>) {
        let mut line = std::mem::take(&mut self.line);
        self.handle_line(&line, events);
        if self.phase == Phase::Streaming {
            line.clear();
            self.line = line;
        }
    }

    fn flush_sse_frame(&mut self, events: &mut Vec<StreamEvent>) {
        let mut data = std::mem::take(&mut self.event_data);
        self.event_has_data = false;
        let event_name = self.event_name.take();
        self.dispatch_sse_frame(&data, event_name, events);
        if self.phase == Phase::Streaming {
            data.clear();
            self.event_data = data;
        }
    }

    fn handle_line(&mut self, line: &[u8], events: &mut Vec<StreamEvent>) {
        let line = if self.first_line {
            self.first_line = false;
            if self.provider != Provider::Ollama {
                line.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(line)
            } else {
                line
            }
        } else {
            line
        };
        let Ok(line) = std::str::from_utf8(line) else {
            self.fail("stream frame is not valid UTF-8", events);
            return;
        };
        match self.provider {
            Provider::Anthropic | Provider::OpenAiCompatible => self.handle_sse_line(line, events),
            Provider::Ollama => self.handle_ndjson_line(line, events),
        }
    }

    fn handle_sse_line(&mut self, line: &str, events: &mut Vec<StreamEvent>) {
        if line.is_empty() {
            if self.event_has_data {
                self.flush_sse_frame(events);
            } else {
                self.event_name = None;
            }
            return;
        }
        if line.starts_with(':') {
            return; // SSE comment; used as a keep-alive by several providers.
        }
        let (field, value) = match line.split_once(':') {
            Some((field, value)) => (field, value.strip_prefix(' ').unwrap_or(value)),
            None => (line, ""),
        };
        match field {
            "event" => {
                self.event_name = match (self.provider, value) {
                    (_, "error") => Some("error"),
                    (Provider::Anthropic, _) => [
                        "message_start",
                        "content_block_start",
                        "content_block_delta",
                        "content_block_stop",
                        "message_delta",
                        "message_stop",
                        "ping",
                    ]
                    .into_iter()
                    .find(|name| *name == value),
                    _ => None,
                };
                return;
            }
            "data" => {}
            // Other fields carry no chat payload.
            _ => return,
        }
        let additional_bytes = value.len().saturating_add(usize::from(self.event_has_data));
        if self.event_data.len().saturating_add(additional_bytes) > MAX_MODEL_TEXT_BYTES {
            self.fail(
                &format!("stream frame exceeds the {MAX_MODEL_TEXT_BYTES} byte limit"),
                events,
            );
            return;
        }
        if self.event_has_data {
            self.event_data.push('\n');
        }
        self.event_has_data = true;
        self.event_data.push_str(value);
    }

    fn dispatch_sse_frame(
        &mut self,
        data: &str,
        event_name: Option<&str>,
        events: &mut Vec<StreamEvent>,
    ) {
        if !self.begin_decoded_frame(events) {
            return;
        }
        if event_name == Some("error") {
            self.fail_with_provider_detail(
                PROVIDER_RESPONSE_ERROR,
                || {
                    let payload = crate::json::from_str(data).ok();
                    bounded_provider_error(payload.as_ref().and_then(|frame| frame.get("error")))
                },
                events,
            );
            return;
        }
        match self.provider {
            Provider::Anthropic => self.anthropic_frame(data, event_name, events),
            // Ollama never assembles SSE events; the arm is unreachable but
            // harmless, and avoids a panic path in an untrusted-data parser.
            Provider::OpenAiCompatible | Provider::Ollama => self.openai_frame(data, events),
        }
    }

    fn anthropic_frame(
        &mut self,
        data: &str,
        event_name: Option<&str>,
        events: &mut Vec<StreamEvent>,
    ) {
        let Ok(frame) = crate::json::from_str(data) else {
            self.fail("malformed JSON in stream frame", events);
            return;
        };
        let Some(kind) = frame.get("type").and_then(Value::as_str) else {
            self.fail("stream frame is missing its type", events);
            return;
        };
        if event_name.is_some_and(|name| name != kind) {
            self.fail(
                "Anthropic SSE event name does not match its payload type",
                events,
            );
            return;
        }
        if kind != "error" && frame.get("error").is_some_and(|error| !error.is_null()) {
            self.fail(PROVIDER_RESPONSE_ERROR, events);
            return;
        }
        let (message_delta, stop_details) = match kind {
            "message_start" => (None, frame.pointer("/message/stop_details")),
            "message_delta" => match frame.get("delta") {
                None | Some(Value::Null) => (None, None),
                Some(Value::Object(delta)) => (Some(delta), delta.get("stop_details")),
                Some(_) => {
                    let message = if self.saw_message_end {
                        ANTHROPIC_DATA_AFTER_STOP
                    } else {
                        "Anthropic message_delta delta is not an object"
                    };
                    self.fail(message, events);
                    return;
                }
            },
            _ => (None, None),
        };
        if let Err(message) = crate::provider::reject_anthropic_refusal_details(stop_details) {
            self.fail(message, events);
            return;
        }
        if self.saw_message_end {
            let allowed = match kind {
                "message_stop" | "ping" => true,
                "message_delta" => is_anthropic_usage_only_delta(&frame),
                _ => false,
            };
            if !allowed {
                self.fail(ANTHROPIC_DATA_AFTER_STOP, events);
                return;
            }
        }
        match kind {
            "message_start" => {
                if self.anthropic_message_started {
                    self.fail(
                        "Anthropic message_start arrived after the message began",
                        events,
                    );
                    return;
                }
                let message = match frame.get("message") {
                    None | Some(Value::Null) => None,
                    Some(Value::Object(message)) => Some(message),
                    Some(_) => {
                        self.fail("Anthropic message_start message is not an object", events);
                        return;
                    }
                };
                if let Err(error) =
                    validate_assistant_role(message.and_then(|value| value.get("role")))
                {
                    self.fail(error, events);
                    return;
                }
                if message
                    .and_then(|value| value.get("stop_reason"))
                    .is_some_and(|reason| !reason.is_null())
                {
                    self.fail("Anthropic message_start has a non-null stop_reason", events);
                    return;
                }
                match message.and_then(|value| value.get("content")) {
                    None | Some(Value::Null) => {}
                    Some(Value::Array(content)) if content.is_empty() => {}
                    _ => {
                        self.fail(
                            "Anthropic message_start content is not an empty array",
                            events,
                        );
                        return;
                    }
                }
                self.anthropic_message_started = true;
                self.merge_usage(
                    message.and_then(|value| value.get("usage")),
                    "input_tokens",
                    "output_tokens",
                );
            }
            "content_block_start" => {
                self.anthropic_message_started = true;
                let Some(index) = block_index(&frame) else {
                    self.fail("content_block_start carries no valid index", events);
                    return;
                };
                let Some(block) = frame.get("content_block").and_then(Value::as_object) else {
                    self.fail("content_block_start carries no content block", events);
                    return;
                };
                let Some(block_type) = block.get("type").and_then(Value::as_str) else {
                    self.fail("content_block_start carries no block type", events);
                    return;
                };
                let block_kind = match block_type {
                    "text" => AnthropicBlockKind::Text,
                    "tool_use" => AnthropicBlockKind::ToolUse,
                    "server_tool_use" => AnthropicBlockKind::ServerToolUse,
                    "thinking" => AnthropicBlockKind::Thinking,
                    _ => AnthropicBlockKind::Other,
                };
                if block_kind == AnthropicBlockKind::ToolUse {
                    let name = block.get("name").and_then(Value::as_str);
                    let Some(name) = name else {
                        self.fail("tool_use block carries no name", events);
                        return;
                    };
                    let id = match block.get("id") {
                        None | Some(Value::Null) => "",
                        Some(Value::String(id)) => id,
                        Some(_) => {
                            self.fail("tool call id is not a string", events);
                            return;
                        }
                    };
                    // `input` in this frame is the required empty-object
                    // placeholder; the arguments arrive only as
                    // input_json_delta fragments.
                    if !block
                        .get("input")
                        .and_then(Value::as_object)
                        .is_some_and(serde_json::Map::is_empty)
                    {
                        self.fail("tool_use block input is not an empty object", events);
                        return;
                    }
                    if !self.open_anthropic_block(index, block_kind, events) {
                        return;
                    }
                    self.open_tool_call(index, id, Some(name), events);
                    return;
                }
                if !self.open_anthropic_block(index, block_kind, events) {
                    return;
                }
                if block_kind == AnthropicBlockKind::Text {
                    let Some(text) = block.get("text").and_then(Value::as_str) else {
                        self.fail("text content block carries no string text", events);
                        return;
                    };
                    if self.anthropic_last_text_block.replace(index).is_some() {
                        // parse_chat_response_full joins multiple text blocks
                        // with "\n". Budget both before emitting the separator.
                        if !self.check_text_budget(text.len() + 1, events) {
                            return;
                        }
                        self.deliver_text("\n", events);
                    }
                    self.deliver_text(text, events);
                }
            }
            "content_block_delta" => {
                let Some(delta) = frame.get("delta").and_then(Value::as_object) else {
                    self.fail("content_block_delta carries no delta object", events);
                    return;
                };
                let Some(delta_type) = delta.get("type").and_then(Value::as_str) else {
                    self.fail("content_block_delta carries no delta type", events);
                    return;
                };
                // Validate required payload fields before lifecycle lookup so
                // malformed known deltas retain their precise diagnostics.
                let payload = match delta_type {
                    "text_delta" => match delta.get("text").and_then(Value::as_str) {
                        Some(text) => Some(text),
                        None => {
                            self.fail("text_delta frame carries no text", events);
                            return;
                        }
                    },
                    "input_json_delta" => match delta.get("partial_json").and_then(Value::as_str) {
                        Some(fragment) => Some(fragment),
                        None => {
                            self.fail("input_json_delta frame carries no partial_json", events);
                            return;
                        }
                    },
                    _ => None,
                };
                let Some(index) = block_index(&frame) else {
                    self.fail("content_block_delta carries no valid index", events);
                    return;
                };
                let Some(kind) = self.match_anthropic_delta(index, delta_type, events) else {
                    return;
                };
                match (delta_type, payload) {
                    ("text_delta", Some(text)) => self.deliver_text(text, events),
                    ("input_json_delta", Some(fragment)) if kind == AnthropicBlockKind::ToolUse => {
                        self.extend_tool_call(index, Cow::Borrowed(fragment), false, events)
                    }
                    // The provider runs server tools. Their argument fragments
                    // follow the same framing and need no local accumulation.
                    _ => {}
                }
                // thinking deltas are non-text content; the non-streaming
                // parser ignores those blocks as well.
            }
            "content_block_stop" => {
                let Some(index) = block_index(&frame) else {
                    self.fail("content_block_stop carries no valid index", events);
                    return;
                };
                self.close_anthropic_block(index, events);
            }
            "message_delta" => {
                let stop_reason = match message_delta.and_then(|delta| delta.get("stop_reason")) {
                    None | Some(Value::Null) => None,
                    Some(Value::String(reason)) => Some(reason.as_str()),
                    Some(_) => {
                        self.fail("Anthropic stop_reason is not a string", events);
                        return;
                    }
                };
                self.anthropic_message_started = true;
                self.merge_usage(frame.get("usage"), "input_tokens", "output_tokens");
                if let Some(stop_reason) = stop_reason {
                    self.saw_message_end = true;
                    let has_tool_calls =
                        !self.pending_tools.is_empty() || !self.completed_tools.is_empty();
                    match stop_reason {
                        "max_tokens" | "model_context_window_exceeded" => {
                            self.emit_token_limit(events)
                        }
                        "end_turn" | "stop_sequence" if !has_tool_calls => {}
                        "end_turn" | "stop_sequence" => {
                            self.fail(
                                "Anthropic stream contains tool_use with a non-tool stop reason",
                                events,
                            );
                        }
                        "tool_use" if has_tool_calls => {}
                        "tool_use" => {
                            self.fail("Anthropic tool_use stop has no completed tool call", events);
                        }
                        "pause_turn" => {
                            self.fail(
                                "Anthropic paused its server-side tool turn before completion",
                                events,
                            );
                        }
                        "refusal" => {
                            self.fail("Anthropic refused the response", events);
                        }
                        other => {
                            self.fail_with_provider_detail(
                                "Anthropic response has an unknown stop_reason",
                                || {
                                    format!(
                                        "unsupported Anthropic stop reason '{}'",
                                        elide_middle(other, MAX_ERROR_DETAIL_BYTES)
                                    )
                                },
                                events,
                            );
                        }
                    }
                }
            }
            "message_stop" => self.complete(events),
            "error" => {
                self.fail_with_provider_detail(
                    PROVIDER_RESPONSE_ERROR,
                    || bounded_provider_error(frame.get("error").filter(|error| error.is_object())),
                    events,
                );
            }
            // ping and future event types carry no text, stop reason, usage,
            // or tool call.
            _ => {}
        }
    }

    /// Register one Anthropic content block before any text or tool state is
    /// mutated. Indexes are response-wide identities: both a duplicate open
    /// and reuse after close are protocol failures.
    fn open_anthropic_block(
        &mut self,
        index: u64,
        kind: AnthropicBlockKind,
        events: &mut Vec<StreamEvent>,
    ) -> bool {
        if let Some(previous) = self.anthropic_blocks.get(&index).copied() {
            let message = if previous.kind == AnthropicBlockKind::ToolUse
                && kind == AnthropicBlockKind::ToolUse
            {
                // Preserve the established diagnostic for the tool-only case.
                "stream reused a tool-call index"
            } else {
                "Anthropic stream reused a content-block index"
            };
            self.fail(message, events);
            return false;
        }
        if let (AnthropicBlockKind::Text, Some(previous_text)) =
            (kind, self.anthropic_last_text_block)
        {
            if self
                .anthropic_blocks
                .get(&previous_text)
                .is_some_and(|block| block.open)
            {
                self.fail("Anthropic text blocks overlap", events);
                return false;
            }
            if index < previous_text {
                self.fail("Anthropic text block indexes are out of order", events);
                return false;
            }
        }
        self.anthropic_blocks
            .insert(index, AnthropicBlockState { kind, open: true });
        true
    }

    /// Require a delta to identify one currently-open block and to carry a
    /// delta kind owned by that block type. This prevents, for example, a text
    /// block from receiving tool arguments or a duplicate text start from
    /// later closing an already-open tool call at the same index.
    fn match_anthropic_delta(
        &mut self,
        index: u64,
        delta_type: &str,
        events: &mut Vec<StreamEvent>,
    ) -> Option<AnthropicBlockKind> {
        let Some(state) = self.anthropic_blocks.get(&index).copied() else {
            let message = if delta_type == "input_json_delta" {
                "tool-call arguments arrived for an unopened tool call".to_string()
            } else {
                "Anthropic content-block delta references an unopened block".to_string()
            };
            self.fail(&message, events);
            return None;
        };
        if !state.open {
            self.fail(
                "Anthropic content-block delta arrived after its block closed",
                events,
            );
            return None;
        }
        if !state.kind.accepts_delta(delta_type) {
            self.fail_with_provider_detail(
                "Anthropic content-block delta does not match the open block",
                || {
                    format!(
                        "Anthropic {} does not match the open {} block",
                        elide_middle(delta_type, MAX_ERROR_DETAIL_BYTES),
                        state.kind.label()
                    )
                },
                events,
            );
            return None;
        }
        Some(state.kind)
    }

    /// Close exactly the block that opened this index. Unknown and repeated
    /// stops fail closed; only a matched tool block moves its private call into
    /// the completed-but-not-yet-published collection.
    fn close_anthropic_block(&mut self, index: u64, events: &mut Vec<StreamEvent>) {
        let kind = {
            let Some(state) = self.anthropic_blocks.get_mut(&index) else {
                self.fail(
                    "Anthropic content_block_stop references an unopened block",
                    events,
                );
                return;
            };
            if !state.open {
                self.fail(
                    "Anthropic content_block_stop repeated for a closed block",
                    events,
                );
                return;
            }
            state.open = false;
            state.kind
        };
        if kind == AnthropicBlockKind::ToolUse {
            self.close_tool_call(index);
        }
    }

    fn openai_frame(&mut self, data: &str, events: &mut Vec<StreamEvent>) {
        if data.trim() == "[DONE]" {
            self.complete(events);
            return;
        }
        let Ok(frame) = crate::json::from_str(data) else {
            self.fail("malformed JSON in stream frame", events);
            return;
        };
        if !frame.is_object() {
            self.fail("stream frame is not a JSON object", events);
            return;
        }
        if self.fail_on_provider_error(&frame, events) {
            return;
        }
        if frame["object"] == "chat.completion" {
            self.fail(
                "OpenAI-compatible stream contains a complete response object",
                events,
            );
            return;
        }
        match validate_openai_response_id(frame.get("id"), self.openai_response_id.as_deref()) {
            Ok(Some(id)) if self.openai_response_id.is_none() => {
                self.openai_response_id = Some(id.to_owned());
            }
            Ok(_) => {}
            Err(message) => {
                self.fail(message, events);
                return;
            }
        }
        let choice = match frame.get("choices") {
            None | Some(Value::Null) => None,
            Some(Value::Array(choices)) if choices.is_empty() => None,
            Some(Value::Array(choices)) if choices.len() == 1 => {
                let Some(choice) = choices[0].as_object() else {
                    self.fail("OpenAI-compatible choice is not an object", events);
                    return;
                };
                if choice
                    .get("index")
                    .is_some_and(|index| index.as_u64() != Some(0))
                {
                    self.fail(
                        "OpenAI-compatible choice index is not the requested choice zero",
                        events,
                    );
                    return;
                }
                if choice
                    .get("message")
                    .is_some_and(|message| !message.is_null())
                {
                    self.fail(
                        "OpenAI-compatible stream choice contains a complete response message",
                        events,
                    );
                    return;
                }
                match choice.get("delta") {
                    None | Some(Value::Null) | Some(Value::Object(_)) => {}
                    Some(_) => {
                        self.fail("OpenAI-compatible choice delta is not an object", events);
                        return;
                    }
                }
                Some(choice)
            }
            Some(Value::Array(_)) => {
                self.fail(
                    "OpenAI-compatible stream returned more than one choice",
                    events,
                );
                return;
            }
            Some(_) => {
                self.fail("OpenAI-compatible choices field is not an array", events);
                return;
            }
        };
        let delta = choice.and_then(|choice| choice.get("delta"));
        if let Err(message) = validate_assistant_role(delta.and_then(|delta| delta.get("role"))) {
            self.fail(message, events);
            return;
        }
        if delta
            .and_then(|delta| delta.get("function_call"))
            .is_some_and(|call| !call.is_null())
        {
            self.fail(
                "legacy OpenAI-compatible function_call streaming is unsupported",
                events,
            );
            return;
        }
        match delta.and_then(|delta| delta.get("refusal")) {
            Some(Value::String(refusal)) if !refusal.is_empty() => {
                self.fail(OPENAI_RESPONSE_REFUSED, events);
                return;
            }
            Some(Value::String(_) | Value::Null) | None => {}
            Some(_) => {
                self.fail("OpenAI-compatible refusal delta is not a string", events);
                return;
            }
        }
        let finish_reason = choice.and_then(|choice| choice.get("finish_reason"));
        if self.saw_message_end
            && (finish_reason.is_some_and(|reason| !reason.is_null())
                || delta
                    .and_then(Value::as_object)
                    .is_some_and(|delta| !delta.is_empty()))
        {
            self.fail(
                "OpenAI-compatible streamed data after its finish reason",
                events,
            );
            return;
        }
        let finish_reason = match finish_reason {
            Some(Value::String(reason)) => match reason.as_str() {
                "stop" | "tool_calls" => Some(reason.as_str()),
                reason if openai_finish_reason_is_limit(reason) => Some(reason),
                "error" => {
                    self.fail(OPENAI_GENERATION_ERROR, events);
                    return;
                }
                "content_filter" => {
                    self.fail(
                        "OpenAI-compatible provider filtered the response before completion",
                        events,
                    );
                    return;
                }
                "function_call" => {
                    self.fail(
                        "legacy OpenAI-compatible function_call streaming is unsupported",
                        events,
                    );
                    return;
                }
                other => {
                    self.fail_with_provider_detail(
                        "OpenAI response has an unknown finish_reason",
                        || {
                            format!(
                                "unsupported OpenAI-compatible finish reason '{}'",
                                elide_middle(other, MAX_ERROR_DETAIL_BYTES)
                            )
                        },
                        events,
                    );
                    return;
                }
            },
            None | Some(Value::Null) => None,
            Some(_) => {
                self.fail("OpenAI-compatible finish_reason is not a string", events);
                return;
            }
        };
        let tool_entries = match delta.and_then(|delta| delta.get("tool_calls")) {
            Some(Value::Array(entries)) => entries.as_slice(),
            None | Some(Value::Null) => &[],
            Some(_) => {
                self.fail("delta tool_calls is not an array", events);
                return;
            }
        };
        let has_tool_calls = !self.pending_tools.is_empty()
            || !self.completed_tools.is_empty()
            || !tool_entries.is_empty();
        let conflict = match finish_reason {
            Some("stop") if has_tool_calls => {
                Some("OpenAI-compatible stream contains tool calls with stop finish reason")
            }
            Some("tool_calls") if !has_tool_calls => {
                Some("OpenAI-compatible tool_calls finish has no tool call")
            }
            _ => None,
        };
        if let Some(message) = conflict {
            self.fail(message, events);
            return;
        }
        // Tool fragments stay private, but a text delta goes straight to
        // the UI. Validate every fragment before publishing sibling text.
        for (position, entry) in tool_entries.iter().enumerate() {
            self.accumulate_openai_tool_call(entry, &tool_entries[..position], events);
            if self.phase != Phase::Streaming {
                return;
            }
        }
        match delta.and_then(|delta| delta.get("content")) {
            Some(Value::String(text)) => self.deliver_text(text, events),
            Some(Value::Array(chunks)) => {
                if !self.deliver_openai_content_chunks(chunks, events) {
                    return;
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => {
                self.fail("delta content is not a string", events);
                return;
            }
        }
        self.merge_usage(frame.get("usage"), "prompt_tokens", "completion_tokens");
        self.saw_message_end |= finish_reason.is_some();
        if finish_reason.is_some_and(openai_finish_reason_is_limit) {
            self.emit_token_limit(events);
        }
    }

    fn deliver_openai_content_chunks(
        &mut self,
        chunks: &[Value],
        events: &mut Vec<StreamEvent>,
    ) -> bool {
        // Validate all entries and their combined text length before emitting
        // any part of the frame. Thinking and other non-text chunks stay opaque.
        let total = chunks.iter().try_fold(0usize, |total, chunk| {
            openai_content_chunk_text(chunk)
                .map(|text| total.saturating_add(text.map_or(0, str::len)))
        });
        let total = match total {
            Ok(total) => total,
            Err(message) => {
                self.fail(message, events);
                return false;
            }
        };
        if !self.check_text_budget(total, events) {
            return false;
        }
        for chunk in chunks {
            if let Ok(Some(text)) = openai_content_chunk_text(chunk) {
                self.deliver_text(text, events);
            }
        }
        true
    }

    fn handle_ndjson_line(&mut self, line: &str, events: &mut Vec<StreamEvent>) {
        if line.trim().is_empty() {
            return;
        }
        if !self.begin_decoded_frame(events) {
            return;
        }
        let Ok(frame) = crate::json::from_str(line) else {
            self.fail("malformed JSON in stream frame", events);
            return;
        };
        if !frame.is_object() {
            self.fail("stream frame is not a JSON object", events);
            return;
        }
        if self.fail_on_provider_error(&frame, events) {
            return;
        }
        if let Err(message) = validate_ollama_tool_call_placement(frame.get("tool_calls")) {
            self.fail(message, events);
            return;
        }
        let done = match frame.get("done") {
            None => false,
            Some(Value::Bool(done)) => *done,
            Some(_) => {
                self.fail("Ollama done is not a boolean", events);
                return;
            }
        };
        let reached_token_limit = match frame.get("done_reason") {
            Some(Value::Null) | None => false,
            Some(_) if !done => {
                self.fail("Ollama done_reason requires a terminal frame", events);
                return;
            }
            Some(Value::String(reason)) if reason == "stop" => false,
            Some(Value::String(reason)) if reason == "length" => true,
            Some(Value::String(reason)) => {
                self.fail_with_provider_detail(
                    "Ollama response has an unknown done_reason",
                    || {
                        format!(
                            "unsupported Ollama done reason '{}'",
                            elide_middle(reason, MAX_ERROR_DETAIL_BYTES)
                        )
                    },
                    events,
                );
                return;
            }
            Some(_) => {
                self.fail("Ollama done_reason is not a string", events);
                return;
            }
        };
        let message = match frame.get("message") {
            None => None,
            Some(Value::Object(message)) => Some(message),
            Some(_) => {
                self.fail("Ollama message is not an object", events);
                return;
            }
        };
        let role = message.and_then(|message| message.get("role"));
        if let Err(reason) = validate_assistant_role(role) {
            self.fail(reason, events);
            return;
        }
        let text = match message.and_then(|message| message.get("content")) {
            Some(Value::String(text)) => text.as_str(),
            Some(Value::Null) | None => "",
            Some(_) => {
                self.fail("message content is not a string", events);
                return;
            }
        };
        match message.and_then(|message| message.get("tool_calls")) {
            Some(Value::Array(entries)) => {
                for entry in entries {
                    self.append_ollama_tool_call(entry, events);
                    if self.phase != Phase::Streaming {
                        return;
                    }
                }
            }
            Some(Value::Null) | None => {}
            Some(_) => {
                self.fail("Ollama message tool_calls is not an array", events);
                return;
            }
        }
        self.deliver_text(text, events);
        self.merge_usage(Some(&frame), "prompt_eval_count", "eval_count");
        if done {
            if reached_token_limit {
                self.emit_token_limit(events);
            }
            self.complete(events);
        }
    }

    /// Append one complete Ollama `/api/chat` tool call. Unlike OpenAI's
    /// streaming shape, Ollama's native `arguments` value is a complete JSON
    /// object (compatible string-valued calls are complete too), and later
    /// chunks append array entries rather than fragments. The optional
    /// provider index is therefore validated but is not used to merge calls;
    /// a private response-wide ordinal preserves arrival order.
    fn append_ollama_tool_call(&mut self, entry: &Value, events: &mut Vec<StreamEvent>) {
        let Some(entry) = entry.as_object() else {
            self.fail("Ollama tool_calls entry is not an object", events);
            return;
        };
        match entry.get("type") {
            None | Some(Value::Null) => {}
            Some(Value::String(kind)) if kind == "function" => {}
            Some(_) => {
                self.fail("Ollama tool call type is not 'function'", events);
                return;
            }
        }
        let Some(function) = entry.get("function").and_then(Value::as_object) else {
            self.fail("Ollama tool_calls entry has no function object", events);
            return;
        };
        if let Err(message) = validate_ollama_function_index(function.get("index")) {
            self.fail(message, events);
            return;
        }
        let Some(name) = function.get("name").and_then(Value::as_str) else {
            self.fail("Ollama tool call has no string name", events);
            return;
        };
        let id = match entry.get("id") {
            None | Some(Value::Null) => "",
            Some(Value::String(id)) => id,
            Some(_) => {
                self.fail("Ollama tool call id is not a string", events);
                return;
            }
        };

        // This ordinal is private bookkeeping: Ollama calls are already
        // complete, so their optional provider indexes must never trigger the
        // OpenAI fragment-concatenation path.
        let index = self
            .pending_tools
            .len()
            .saturating_add(self.completed_tools.len()) as u64;
        self.open_tool_call(index, id, Some(name), events);
        if self.phase != Phase::Streaming {
            return;
        }

        let arguments = match function.get("arguments") {
            None | Some(Value::Null) => Cow::Borrowed(""),
            Some(Value::String(arguments)) => Cow::Borrowed(arguments.as_str()),
            Some(arguments @ Value::Object(_)) => match serialize_tool_arguments(arguments) {
                Ok(arguments) => Cow::Owned(arguments),
                Err(ProviderError::ResponseTooLarge { .. }) => {
                    self.fail(
                        &format!(
                            "one tool call's arguments exceed the {MAX_TOOL_ARGUMENTS_BYTES} byte limit"
                        ),
                        events,
                    );
                    return;
                }
                Err(error) => {
                    self.fail(
                        &format!("could not serialize Ollama tool arguments: {error}"),
                        events,
                    );
                    return;
                }
            },
            Some(_) => {
                self.fail(
                    "Ollama tool call arguments are neither a JSON string nor an object",
                    events,
                );
                return;
            }
        };
        self.extend_tool_call(index, arguments, false, events);
        if self.phase == Phase::Streaming {
            self.close_tool_call(index);
        }
    }

    fn begin_decoded_frame(&mut self, events: &mut Vec<StreamEvent>) -> bool {
        if self.decoded_frames == MAX_STREAM_FRAMES {
            self.fail(
                &format!("stream contains more than {MAX_STREAM_FRAMES} decoded frames"),
                events,
            );
            return false;
        }
        self.decoded_frames += 1;
        true
    }

    /// Merge one OpenAI-compatible `tool_calls` delta entry. Fragments are
    /// keyed by the entry's `index`; `id` and `name` normally arrive whole in
    /// the opening fragment but are appended defensively, and `arguments`
    /// fragments concatenate into the raw JSON object text. A map supplies
    /// the complete arguments for that call. Each index can appear once per
    /// frame.
    fn accumulate_openai_tool_call(
        &mut self,
        entry: &Value,
        prior_entries: &[Value],
        events: &mut Vec<StreamEvent>,
    ) {
        match entry.get("type") {
            None | Some(Value::Null) => {}
            Some(Value::String(kind)) if kind == "function" => {}
            Some(_) => {
                self.fail("streamed tool call type is not 'function'", events);
                return;
            }
        }
        let Some(index) = block_index(entry) else {
            self.fail("tool call carries no valid index", events);
            return;
        };
        if prior_entries
            .iter()
            .any(|entry| block_index(entry) == Some(index))
        {
            self.fail("OpenAI-compatible frame repeated a tool-call index", events);
            return;
        }
        let id = match entry.get("id") {
            Some(Value::String(id)) => id.as_str(),
            Some(Value::Null) | None => "",
            Some(_) => {
                self.fail("tool call id is not a string", events);
                return;
            }
        };
        let function = match entry.get("function") {
            None | Some(Value::Null) => None,
            Some(function @ Value::Object(_)) => Some(function),
            Some(_) => {
                self.fail("tool call function is not an object", events);
                return;
            }
        };
        let name = match function.and_then(|function| function.get("name")) {
            Some(Value::String(name)) => Some(name.as_str()),
            Some(Value::Null) | None => None,
            Some(_) => {
                self.fail("tool call name is not a string", events);
                return;
            }
        };
        let position = self.pending_index(index);
        let pending = position.map(|position| &self.pending_tools[position]);
        let arguments = function.and_then(|function| function.get("arguments"));
        let object_arguments = matches!(arguments, Some(Value::Object(_)));
        let arguments = match arguments {
            Some(Value::String(arguments)) => {
                if !arguments.is_empty() && pending.is_some_and(|call| call.arguments_are_object) {
                    self.fail(OPENAI_MIXED_TOOL_ARGUMENTS, events);
                    return;
                }
                Cow::Borrowed(arguments.as_str())
            }
            Some(Value::Null) | None => Cow::Borrowed(""),
            Some(arguments @ Value::Object(_)) => {
                if pending.is_some_and(|call| call.arguments_are_object) {
                    self.fail(
                        "OpenAI-compatible tool call repeats object arguments",
                        events,
                    );
                    return;
                }
                if pending.is_some_and(|call| !call.arguments.is_empty()) {
                    self.fail(OPENAI_MIXED_TOOL_ARGUMENTS, events);
                    return;
                }
                match serialize_tool_arguments(arguments) {
                    Ok(arguments) => Cow::Owned(arguments),
                    Err(ProviderError::ResponseTooLarge { .. }) => {
                        self.fail(
                            &format!(
                                "one tool call's arguments exceed the {MAX_TOOL_ARGUMENTS_BYTES} byte limit"
                            ),
                            events,
                        );
                        return;
                    }
                    Err(_) => {
                        self.fail(
                            "could not serialize OpenAI-compatible tool arguments",
                            events,
                        );
                        return;
                    }
                }
            }
            Some(_) => {
                self.fail("tool call arguments are not a string", events);
                return;
            }
        };
        match position {
            None => self.open_tool_call(index, id, name, events),
            Some(position) => {
                let pending = &self.pending_tools[position];
                let name_bytes = pending.name.as_ref().map_or(0, String::len);
                if !self.check_tool_identifier_lengths(
                    pending.id.len().saturating_add(id.len()),
                    name_bytes.saturating_add(name.map_or(0, str::len)),
                    events,
                ) {
                    return;
                }
                let pending = &mut self.pending_tools[position];
                pending.id.push_str(id);
                if let Some(name) = name {
                    pending.name.get_or_insert_default().push_str(name);
                }
            }
        }
        if self.phase != Phase::Streaming {
            return;
        }
        self.extend_tool_call(index, arguments, object_arguments, events);
    }

    fn pending_index(&self, index: u64) -> Option<usize> {
        self.pending_tools
            .iter()
            .position(|pending| pending.index == index)
    }

    /// Start accumulating a tool call, enforcing the whole-response call
    /// bound. Anthropic calls close independently, so counting only currently
    /// open blocks would let a response stream an unbounded sequence of calls.
    fn open_tool_call(
        &mut self,
        index: u64,
        id: &str,
        name: Option<&str>,
        events: &mut Vec<StreamEvent>,
    ) {
        if self.phase != Phase::Streaming {
            return;
        }
        if self.opened_tool_calls >= MAX_STREAM_TOOL_CALLS {
            self.fail(
                &format!("stream contains more than {MAX_STREAM_TOOL_CALLS} tool calls"),
                events,
            );
            return;
        }
        if self.pending_index(index).is_some()
            || self
                .completed_tools
                .iter()
                .any(|completed| completed.index == index)
        {
            self.fail("stream reused a tool-call index", events);
            return;
        }
        if !self.check_tool_identifier_lengths(id.len(), name.map_or(0, str::len), events) {
            return;
        }
        self.pending_tools.push(PendingToolCall {
            index,
            ordinal: self.opened_tool_calls,
            id: id.to_string(),
            name: name.map(str::to_owned),
            arguments: String::new(),
            arguments_are_object: false,
        });
        self.opened_tool_calls += 1;
    }

    fn check_tool_identifier_lengths(
        &mut self,
        id_bytes: usize,
        name_bytes: usize,
        events: &mut Vec<StreamEvent>,
    ) -> bool {
        if name_bytes > MAX_TOOL_NAME_BYTES {
            self.fail("streamed tool name exceeds its byte limit", events);
            return false;
        }
        if id_bytes > MAX_TOOL_ID_BYTES {
            self.fail("streamed tool call id exceeds its byte limit", events);
            return false;
        }
        true
    }

    /// Retain argument bytes under the per-call and cumulative bounds.
    fn extend_tool_call(
        &mut self,
        index: u64,
        fragment: Cow<'_, str>,
        object_arguments: bool,
        events: &mut Vec<StreamEvent>,
    ) {
        if self.phase != Phase::Streaming || fragment.is_empty() {
            return;
        }
        let Some(position) = self.pending_index(index) else {
            self.fail(
                "tool-call arguments arrived for an unopened tool call",
                events,
            );
            return;
        };
        let total = self.delivered_tool_bytes.saturating_add(fragment.len());
        if total > MAX_MODEL_TEXT_BYTES {
            self.fail(
                &format!("streamed tool arguments exceed the {MAX_MODEL_TEXT_BYTES} byte limit"),
                events,
            );
            return;
        }
        if self.pending_tools[position]
            .arguments
            .len()
            .saturating_add(fragment.len())
            > MAX_TOOL_ARGUMENTS_BYTES
        {
            self.fail(
                &format!(
                    "one tool call's arguments exceed the {MAX_TOOL_ARGUMENTS_BYTES} byte limit"
                ),
                events,
            );
            return;
        }
        self.delivered_tool_bytes = total;
        let pending = &mut self.pending_tools[position];
        // A serialized argument object already owns the entire buffer.
        match fragment {
            Cow::Owned(arguments) if pending.arguments.is_empty() => pending.arguments = arguments,
            fragment => pending.arguments.push_str(&fragment),
        }
        pending.arguments_are_object |= object_arguments;
    }

    /// Finish the tool call accumulating at `index`, if any. Anthropic closes
    /// each `tool_use` block explicitly; other content blocks close with no
    /// pending call and are a no-op here. Finished calls remain private until
    /// the enclosing response completes successfully.
    fn close_tool_call(&mut self, index: u64) {
        if self.phase != Phase::Streaming {
            return;
        }
        let Some(position) = self.pending_index(index) else {
            return;
        };
        let pending = self.pending_tools.remove(position);
        self.completed_tools.push(pending);
    }

    /// Finish every still-open tool call, in the order they were opened. Used
    /// only for OpenAI-compatible completion frames, whose protocol has no
    /// per-call terminator. Anthropic calls must close explicitly.
    fn finish_open_tool_calls(&mut self) {
        debug_assert!(self.completed_tools.is_empty());
        self.completed_tools = std::mem::take(&mut self.pending_tools);
    }

    fn check_text_budget(&mut self, additional: usize, events: &mut Vec<StreamEvent>) -> bool {
        if additional > MAX_MODEL_TEXT_BYTES - self.delivered_text_bytes {
            self.fail(
                &format!("streamed text exceeds the {MAX_MODEL_TEXT_BYTES} byte limit"),
                events,
            );
            return false;
        }
        true
    }

    /// Emit a text delta, enforcing the cumulative text bound. Empty deltas
    /// are dropped; they carry no information.
    fn deliver_text(&mut self, text: &str, events: &mut Vec<StreamEvent>) {
        if self.phase != Phase::Streaming
            || text.is_empty()
            || !self.check_text_budget(text.len(), events)
        {
            return;
        }
        self.delivered_text_bytes += text.len();
        self.saw_non_whitespace_text |= text.chars().any(|character| !character.is_whitespace());
        events.push(StreamEvent::TextDelta(text.to_string()));
    }

    fn emit_token_limit(&mut self, events: &mut Vec<StreamEvent>) {
        if self.phase != Phase::Streaming || self.reached_token_limit {
            return;
        }
        self.reached_token_limit = true;
        events.push(StreamEvent::ReachedTokenLimit);
    }

    /// Record any usage counts the value carries; later frames overwrite
    /// earlier ones (Anthropic reports input in `message_start` and the
    /// final output count in `message_delta`).
    fn merge_usage(&mut self, usage: Option<&Value>, input_key: &str, output_key: &str) {
        let Some(usage) = usage else { return };
        if let Some(input) = usage.get(input_key).and_then(Value::as_u64) {
            self.usage.input_tokens = Some(input);
        }
        if let Some(output) = usage.get(output_key).and_then(Value::as_u64) {
            self.usage.output_tokens = Some(output);
        }
    }

    fn complete(&mut self, events: &mut Vec<StreamEvent>) {
        if self.phase != Phase::Streaming {
            return;
        }
        if self.provider == Provider::Anthropic {
            if self
                .anthropic_blocks
                .values()
                .any(|state| state.open && state.kind == AnthropicBlockKind::ToolUse)
                || !self.pending_tools.is_empty()
            {
                self.fail(
                    "Anthropic message ended before a tool_use block was closed",
                    events,
                );
                return;
            }
            if self.anthropic_blocks.values().any(|state| state.open) {
                self.fail(
                    "Anthropic message ended before a content block was closed",
                    events,
                );
                return;
            }
        }
        if self.provider == Provider::OpenAiCompatible {
            self.finish_open_tool_calls();
        }
        if self.agent_protocol.is_some() && !self.has_explicit_completion_reason() {
            self.fail(STREAM_MISSING_COMPLETION_REASON, events);
            return;
        }
        if self.agent_protocol == Some(AgentProtocol::Text) && !self.completed_tools.is_empty() {
            self.fail(TEXT_STREAM_CONTAINED_TOOL_CALL, events);
            return;
        }
        if self.reached_token_limit && !self.completed_tools.is_empty() {
            if self.agent_protocol == Some(AgentProtocol::NativeTools) {
                // The provider finished at its declared generation limit.
                // Report the attempt and usage without releasing private calls.
                self.completed_tools.clear();
            } else {
                self.fail(
                    "tool response reached the provider output limit and may be truncated",
                    events,
                );
                return;
            }
        }
        if self.provider == Provider::OpenAiCompatible
            && self.completed_tools.iter().any(|call| call.name.is_none())
        {
            self.fail("tool call has no string name", events);
            return;
        }
        if self.completed_tools.is_empty()
            && !self.saw_non_whitespace_text
            && !self.reached_token_limit
            && self.agent_protocol != Some(AgentProtocol::NativeTools)
        {
            self.fail("the model returned an empty response", events);
            self.phase = Phase::EmptyResponse;
            return;
        }
        // Missing or blank arguments become an empty JSON object. The
        // published calls must fit the aggregate budget too, even when
        // the provider sent no argument bytes for some of them.
        let mut remaining = MAX_MODEL_TEXT_BYTES;
        for call in &mut self.completed_tools {
            let blank = call.arguments.trim().is_empty();
            let len = if blank {
                "{}".len()
            } else {
                call.arguments.len()
            };
            if len > remaining {
                self.fail(
                    &format!(
                        "streamed tool arguments exceed the {MAX_MODEL_TEXT_BYTES} byte limit"
                    ),
                    events,
                );
                return;
            }
            remaining -= len;
            if blank {
                call.arguments.clear();
                call.arguments.push_str("{}");
            }
        }
        // Anthropic blocks can close in a different order than they opened.
        // Publish the documented opening order regardless of close order or
        // the numeric indexes chosen by a compatible provider.
        self.completed_tools
            .sort_unstable_by_key(|call| call.ordinal);
        for pending in std::mem::take(&mut self.completed_tools) {
            events.push(StreamEvent::ToolCall(ToolCall {
                id: pending.id,
                name: pending.name.unwrap_or_default(),
                arguments: pending.arguments,
            }));
        }
        if self.usage.input_tokens.is_some() || self.usage.output_tokens.is_some() {
            events.push(StreamEvent::Usage(self.usage));
        }
        events.push(StreamEvent::Done);
        self.phase = Phase::Finished;
        self.line = Vec::new();
        self.pending_cr = false;
        self.event_data = String::new();
        self.anthropic_blocks.clear();
        self.openai_response_id = None;
    }

    fn fail_on_provider_error(&mut self, frame: &Value, events: &mut Vec<StreamEvent>) -> bool {
        let error = frame.get("error").filter(|error| !error.is_null());
        if error.is_none() && frame.get("type").and_then(Value::as_str) != Some("error") {
            return false;
        }
        self.fail_with_provider_detail(
            PROVIDER_RESPONSE_ERROR,
            || bounded_provider_error(error),
            events,
        );
        true
    }

    /// Preserve legacy operator messages without putting provider-controlled
    /// value bytes in Agent events or assembled response errors.
    fn fail_with_provider_detail(
        &mut self,
        agent_message: &str,
        legacy_message: impl FnOnce() -> String,
        events: &mut Vec<StreamEvent>,
    ) {
        if self.agent_protocol.is_some() {
            self.fail(agent_message, events);
        } else {
            self.fail(&legacy_message(), events);
        }
    }

    fn fail(&mut self, message: &str, events: &mut Vec<StreamEvent>) {
        if self.phase != Phase::Streaming {
            return;
        }
        events.push(StreamEvent::Protocol(message.to_string()));
        self.phase = Phase::Failed;
        self.line = Vec::new();
        self.pending_cr = false;
        self.event_data = String::new();
        // A half-accumulated call is never emitted: an incomplete argument
        // fragment, or a fully accumulated call from a response that later
        // failed, must not become a reviewable command.
        self.pending_tools = Vec::new();
        self.completed_tools = Vec::new();
        self.anthropic_blocks.clear();
        self.openai_response_id = None;
    }
}

fn bounded_provider_error(error: Option<&Value>) -> String {
    let detail = error
        .and_then(|error| {
            error
                .get("message")
                .and_then(Value::as_str)
                .or_else(|| error.as_str())
        })
        .unwrap_or("unspecified");
    format!(
        "provider error: {}",
        elide_middle(detail, MAX_ERROR_DETAIL_BYTES)
    )
}

/// A cumulative usage update may follow the stop reason but cannot change it
/// or carry any new message content.
fn is_anthropic_usage_only_delta(frame: &Value) -> bool {
    let Some(frame) = frame.as_object() else {
        return false;
    };
    if !frame.get("usage").is_some_and(Value::is_object)
        || !frame
            .keys()
            .all(|key| matches!(key.as_str(), "type" | "delta" | "usage" | "error"))
    {
        return false;
    }
    match frame.get("delta") {
        None | Some(Value::Null) => true,
        Some(Value::Object(delta)) => delta.iter().all(|(key, value)| {
            matches!(
                key.as_str(),
                "stop_reason" | "stop_sequence" | "stop_details" | "container"
            ) && value.is_null()
        }),
        _ => false,
    }
}

fn openai_content_chunk_text(chunk: &Value) -> Result<Option<&str>, &'static str> {
    let kind = chunk
        .get("type")
        .and_then(Value::as_str)
        .filter(|kind| !kind.trim().is_empty())
        .ok_or("OpenAI-compatible content chunk has no string type")?;
    match kind {
        "text" => chunk
            .get("text")
            .and_then(Value::as_str)
            .map(Some)
            .ok_or("OpenAI-compatible text chunk has no string text"),
        "thinking"
            if !chunk.get("thinking").is_some_and(Value::is_array)
                || chunk
                    .get("closed")
                    .is_some_and(|closed| !closed.is_boolean()) =>
        {
            Err("OpenAI-compatible thinking chunk is malformed")
        }
        "refusal" => Err(OPENAI_RESPONSE_REFUSED),
        _ => Ok(None),
    }
}

/// Anthropic's block index and OpenAI's `tool_calls[].index` both live here.
fn block_index(frame: &Value) -> Option<u64> {
    frame.get("index").and_then(Value::as_u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::parse_chat_response_full;
    use crate::{AgentResponse, AgentStream};
    use serde_json::json;

    const TEXT: &str = "Hello, 编译 world 🙂";

    fn sse(event: &str, data: &Value) -> String {
        format!("event: {event}\ndata: {data}\n\n")
    }

    fn openai_line(data: &Value) -> String {
        format!("data: {data}\n\n")
    }

    fn ndjson_line(data: &Value) -> String {
        format!("{data}\n")
    }

    fn anthropic_body(stop_reason: &str) -> String {
        [
            sse(
                "message_start",
                &json!({"type": "message_start", "message": {
                    "id": "msg_1",
                    "usage": {"input_tokens": 25, "output_tokens": 1},
                }}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "Hello, "}}),
            ),
            sse("ping", &json!({"type": "ping"})),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "编译"}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": " world 🙂"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            sse(
                "message_delta",
                &json!({"type": "message_delta",
                        "delta": {"stop_reason": stop_reason, "stop_sequence": null},
                        "usage": {"output_tokens": 15}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat()
    }

    fn openai_body(finish_reason: &str) -> String {
        [
            openai_line(&json!({"id": "c1", "choices": [
                {"index": 0, "delta": {"role": "assistant"}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"content": "Hello, "}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"content": "编译 world 🙂"}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {}, "finish_reason": finish_reason},
            ]})),
            openai_line(&json!({"choices": [],
                "usage": {"prompt_tokens": 9, "completion_tokens": 12}})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat()
    }

    fn ollama_body(done_reason: &str) -> String {
        [
            ndjson_line(&json!({"model": "m",
                "message": {"role": "assistant", "content": "Hello, "}, "done": false})),
            ndjson_line(&json!({"model": "m",
                "message": {"role": "assistant", "content": "编译 world 🙂"}, "done": false})),
            ndjson_line(&json!({"model": "m",
                "message": {"role": "assistant", "content": ""},
                "done": true, "done_reason": done_reason,
                "prompt_eval_count": 26, "eval_count": 298})),
        ]
        .concat()
    }

    fn happy_body(provider: Provider) -> String {
        match provider {
            Provider::Anthropic => anthropic_body("end_turn"),
            Provider::OpenAiCompatible => openai_body("stop"),
            Provider::Ollama => ollama_body("stop"),
        }
    }

    fn limit_body(provider: Provider) -> String {
        match provider {
            Provider::Anthropic => anthropic_body("max_tokens"),
            Provider::OpenAiCompatible => openai_body("length"),
            Provider::Ollama => ollama_body("length"),
        }
    }

    fn happy_usage(provider: Provider) -> Usage {
        let (input, output) = match provider {
            Provider::Anthropic => (25, 15),
            Provider::OpenAiCompatible => (9, 12),
            Provider::Ollama => (26, 298),
        };
        Usage {
            input_tokens: Some(input),
            output_tokens: Some(output),
        }
    }

    /// Push the whole body in one chunk, then finish.
    fn run(provider: Provider, body: &str) -> Vec<StreamEvent> {
        let mut parser = StreamParser::new(provider);
        let mut events = parser.push(body.as_bytes());
        events.extend(parser.finish());
        events
    }

    #[derive(Debug, Default, PartialEq)]
    struct Folded {
        text: String,
        calls: Vec<ToolCall>,
        reached_token_limit: bool,
        usage: Option<Usage>,
        done: bool,
        protocol: Option<String>,
    }

    fn fold(events: &[StreamEvent]) -> Folded {
        let mut folded = Folded::default();
        for event in events {
            match event {
                StreamEvent::TextDelta(delta) => folded.text.push_str(delta),
                StreamEvent::ToolCall(call) => folded.calls.push(call.clone()),
                StreamEvent::ReachedTokenLimit => folded.reached_token_limit = true,
                StreamEvent::Usage(usage) => folded.usage = Some(*usage),
                StreamEvent::Done => folded.done = true,
                StreamEvent::Protocol(message) => folded.protocol = Some(message.clone()),
            }
        }
        folded
    }

    const ALL_PROVIDERS: [Provider; 3] = [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ];

    #[test]
    fn anthropic_happy_path_yields_exact_events() {
        let events = run(Provider::Anthropic, &anthropic_body("end_turn"));
        assert_eq!(
            events,
            vec![
                StreamEvent::TextDelta("Hello, ".into()),
                StreamEvent::TextDelta("编译".into()),
                StreamEvent::TextDelta(" world 🙂".into()),
                StreamEvent::Usage(happy_usage(Provider::Anthropic)),
                StreamEvent::Done,
            ]
        );
    }

    #[test]
    fn openai_happy_path_yields_exact_events() {
        let events = run(Provider::OpenAiCompatible, &openai_body("stop"));
        assert_eq!(
            events,
            vec![
                StreamEvent::TextDelta("Hello, ".into()),
                StreamEvent::TextDelta("编译 world 🙂".into()),
                StreamEvent::Usage(happy_usage(Provider::OpenAiCompatible)),
                StreamEvent::Done,
            ]
        );
    }

    #[test]
    fn ollama_happy_path_yields_exact_events() {
        let events = run(Provider::Ollama, &ollama_body("stop"));
        assert_eq!(
            events,
            vec![
                StreamEvent::TextDelta("Hello, ".into()),
                StreamEvent::TextDelta("编译 world 🙂".into()),
                StreamEvent::Usage(happy_usage(Provider::Ollama)),
                StreamEvent::Done,
            ]
        );
    }

    #[test]
    fn byte_by_byte_chunking_matches_whole_body() {
        // Feeding one byte at a time splits every line, SSE event, and
        // multi-byte UTF-8 character across pushes.
        for provider in ALL_PROVIDERS {
            let body = happy_body(provider);
            let mut parser = StreamParser::new(provider);
            let mut events = Vec::new();
            for byte in body.as_bytes() {
                events.extend(parser.push(std::slice::from_ref(byte)));
            }
            events.extend(parser.finish());
            assert_eq!(events, run(provider, &body), "{provider:?}");
        }
    }

    #[test]
    fn every_two_chunk_split_preserves_text_tool_and_error_events() {
        // Exhaust both direct-line and fragmented-line paths, including UTF-8,
        // CRLF, BOM, native arguments, EOF, and a malformed trailing frame.
        let bodies = [
            (Provider::Anthropic, anthropic_tool_body()),
            (Provider::OpenAiCompatible, openai_tool_body()),
            (Provider::Ollama, ollama_tool_body("stop")),
            (
                Provider::OpenAiCompatible,
                "data: {\"choices\":[{\"delta\":{\"content\":\"编译🙂\"}}]}\n\ndata: {broken\n\n"
                    .to_string(),
            ),
        ];
        for (provider, body) in bodies {
            let body = if provider == Provider::Ollama {
                body.replace('\n', "\r\n")
            } else {
                format!("\u{feff}{}", body.replace('\n', "\r\n"))
            };
            let expected = run(provider, &body);
            for split in 0..=body.len() {
                let mut parser = StreamParser::new(provider);
                let mut events = parser.push(&body.as_bytes()[..split]);
                events.extend(parser.push(&body.as_bytes()[split..]));
                events.extend(parser.finish());
                assert_eq!(events, expected, "{provider:?} split {split}");
            }
        }
    }

    #[test]
    fn progress_tracks_private_calls_and_remains_available_after_completion() {
        for (provider, body) in [
            (Provider::Anthropic, anthropic_tool_body()),
            (Provider::OpenAiCompatible, openai_tool_body()),
            (Provider::Ollama, ollama_tool_body("stop")),
        ] {
            let mut parser = StreamParser::new(provider);
            let initial = parser.progress();
            assert_eq!(initial.raw_response_bytes, 0);
            assert_eq!(initial.decoded_frames, 0);
            assert_eq!(initial.text_bytes, 0);
            assert_eq!(initial.tool_argument_bytes, 0);
            assert_eq!(initial.tool_calls, 0);
            assert!(!initial.is_complete);
            assert!(!initial.is_failed);

            let mut events = Vec::new();
            let mut saw_private_arguments = false;
            for byte in body.as_bytes() {
                events.extend(parser.push(std::slice::from_ref(byte)));
                let progress = parser.progress();
                if progress.tool_argument_bytes > 0 && !progress.is_complete {
                    saw_private_arguments = true;
                    assert_eq!(progress.tool_calls, 1);
                    assert!(!events
                        .iter()
                        .any(|event| matches!(event, StreamEvent::ToolCall(_))));
                }
            }
            assert!(saw_private_arguments, "{provider:?}");
            let folded = fold(&events);
            let progress = parser.progress();
            assert!(progress.is_complete);
            assert!(!progress.is_failed);
            assert_eq!(progress.raw_response_bytes, body.len());
            assert!(progress.decoded_frames > 0);
            assert_eq!(progress.text_bytes, folded.text.len());
            assert_eq!(progress.tool_calls, folded.calls.len());
            assert_eq!(
                progress.tool_argument_bytes,
                folded
                    .calls
                    .iter()
                    .map(|call| call.arguments.len())
                    .sum::<usize>()
            );
            assert!(parser.push(b"ignored trailing bytes").is_empty());
            assert!(parser.finish().is_empty());
            assert_eq!(parser.progress(), progress);
        }
    }

    #[test]
    fn stream_debug_omits_partial_frames_and_accumulated_content() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
        let mut parser = StreamParser::new(Provider::OpenAiCompatible);
        let frame = openai_line(&json!({
            "id": "fixture-response",
            "choices": [{"delta": {
                "content": "fixture-text",
                "tool_calls": [{"index": 0, "id": "fixture-call",
                    "function":{"name":"fixture-tool", "arguments":"fixture-arguments"}}]
            }, "finish_reason": "tool_calls"}]
        }));
        for chunk in [frame.strip_suffix('\n').unwrap(), "\n", "data: [DONE]\n\n"] {
            let expected = parser.push(chunk.as_bytes());
            assert_eq!(stream.push(chunk.as_bytes()), expected);
            for debug in [format!("{parser:?}"), format!("{stream:#?}")] {
                assert!(!debug.contains("fixture-"));
                assert!(debug.contains("StreamProgress"));
                assert!(debug.contains("OpenAiCompatible"));
            }
        }
        assert!(stream.is_complete());
        assert_eq!(stream.into_response().unwrap().text(), "fixture-text");
    }

    #[test]
    fn progress_retains_accepted_counts_when_a_private_call_fails() {
        let mut parser = StreamParser::new(Provider::OpenAiCompatible);
        let opening = openai_line(&json!({"choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "call_1", "function": {"name": "run", "arguments": "{\"command\":"}
        }]}}]}));
        assert!(parser.push(opening.as_bytes()).is_empty());
        let before = parser.progress();
        assert_eq!(before.tool_calls, 1);
        assert_eq!(before.tool_argument_bytes, "{\"command\":".len());
        assert!(matches!(
            parser.finish().as_slice(),
            [StreamEvent::Protocol(_)]
        ));
        let after = parser.progress();
        assert!(!after.is_complete);
        assert!(after.is_failed);
        assert_eq!(after.tool_calls, before.tool_calls);
        assert_eq!(after.tool_argument_bytes, before.tool_argument_bytes);
        assert_eq!(after.raw_response_bytes, before.raw_response_bytes);
        assert_eq!(after.decoded_frames, before.decoded_frames);
    }

    #[test]
    fn crlf_line_endings_are_tolerated() {
        for provider in ALL_PROVIDERS {
            let body = happy_body(provider).replace('\n', "\r\n");
            let expected = run(provider, &happy_body(provider));
            assert_eq!(run(provider, &body), expected, "{provider:?}");

            // Exercise the state retained specifically between CR and LF.
            let mut parser = StreamParser::new(provider);
            let mut events = Vec::new();
            for byte in body.as_bytes() {
                events.extend(parser.push(std::slice::from_ref(byte)));
            }
            events.extend(parser.finish());
            assert_eq!(events, expected, "{provider:?}");
        }
    }

    #[test]
    fn bare_cr_line_endings_are_tolerated() {
        for provider in ALL_PROVIDERS {
            let body = happy_body(provider).replace('\n', "\r");
            assert_eq!(
                run(provider, &body),
                run(provider, &happy_body(provider)),
                "{provider:?}"
            );
        }
    }

    #[test]
    fn sse_initial_utf8_bom_is_tolerated_even_across_chunks() {
        for provider in [Provider::Anthropic, Provider::OpenAiCompatible] {
            let body = format!("\u{feff}{}", happy_body(provider));
            let expected = run(provider, &happy_body(provider));

            let mut parser = StreamParser::new(provider);
            let mut events = Vec::new();
            for byte in body.as_bytes() {
                events.extend(parser.push(std::slice::from_ref(byte)));
            }
            events.extend(parser.finish());
            assert_eq!(events, expected, "{provider:?}");
        }
    }

    #[test]
    fn token_limit_frames_emit_reached_token_limit_once() {
        for provider in ALL_PROVIDERS {
            let events = run(provider, &limit_body(provider));
            let count = events
                .iter()
                .filter(|event| **event == StreamEvent::ReachedTokenLimit)
                .count();
            assert_eq!(count, 1, "{provider:?}");
            let folded = fold(&events);
            assert_eq!(folded.text, TEXT, "{provider:?}");
            assert!(folded.done, "{provider:?}");
            assert_eq!(folded.protocol, None, "{provider:?}");
        }
    }

    #[test]
    fn done_sentinels_make_the_parser_inert() {
        for provider in ALL_PROVIDERS {
            let body = happy_body(provider);
            let mut parser = StreamParser::new(provider);
            let folded = fold(&parser.push(body.as_bytes()));
            assert!(folded.done, "{provider:?}");
            // Trailing bytes after the completion frame are ignored.
            assert_eq!(parser.push(body.as_bytes()), vec![], "{provider:?}");
            assert_eq!(parser.finish(), vec![], "{provider:?}");
            assert_eq!(parser.finish(), vec![], "{provider:?}");
        }
    }

    #[test]
    fn empty_completed_streams_fail_like_non_streaming_responses() {
        let bodies = [
            (
                Provider::Anthropic,
                [
                    sse(
                        "message_delta",
                        &json!({"type": "message_delta",
                                "delta": {"stop_reason": "end_turn"}}),
                    ),
                    sse("message_stop", &json!({"type": "message_stop"})),
                ]
                .concat(),
            ),
            (
                Provider::OpenAiCompatible,
                [
                    openai_line(&json!({"choices": [
                        {"index": 0, "delta": {}, "finish_reason": "stop"},
                    ]})),
                    "data: [DONE]\n\n".to_string(),
                ]
                .concat(),
            ),
            (
                Provider::Ollama,
                ndjson_line(&json!({"message": {"content": ""}, "done": true})),
            ),
        ];

        for (provider, body) in bodies {
            assert_eq!(
                run(provider, &body),
                vec![StreamEvent::Protocol(
                    "the model returned an empty response".into()
                )],
                "{provider:?}"
            );
        }
    }

    #[test]
    fn malformed_json_fails_closed_and_goes_inert() {
        let bodies = [
            (
                Provider::Anthropic,
                "event: message_start\ndata: {broken\n\n",
            ),
            (Provider::OpenAiCompatible, "data: {broken\n\n"),
            (Provider::Ollama, "{broken\n"),
        ];
        for (provider, body) in bodies {
            let mut parser = StreamParser::new(provider);
            let events = parser.push(body.as_bytes());
            assert_eq!(
                events,
                vec![StreamEvent::Protocol(
                    "malformed JSON in stream frame".into()
                )],
                "{provider:?}"
            );
            // Inert: even a well-formed follow-up body is ignored.
            assert_eq!(
                parser.push(happy_body(provider).as_bytes()),
                vec![],
                "{provider:?}"
            );
            assert_eq!(parser.finish(), vec![], "{provider:?}");
        }
    }

    #[test]
    fn malformed_frame_shapes_fail_closed() {
        // Anthropic: a data frame with no type field.
        let events = run(Provider::Anthropic, "data: {\"foo\": 1}\n\n");
        assert!(matches!(&events[0], StreamEvent::Protocol(_)));

        // Anthropic: text_delta without its text.
        let body = sse(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0,
                    "delta": {"type": "text_delta"}}),
        );
        let events = run(Provider::Anthropic, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "text_delta frame carries no text".into()
            )]
        );

        // OpenAI: delta content that is not a string.
        let body = openai_line(&json!({"choices": [
            {"index": 0, "delta": {"content": 42}, "finish_reason": null},
        ]}));
        let events = run(Provider::OpenAiCompatible, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "delta content is not a string".into()
            )]
        );

        // Ollama: a frame that is valid JSON but not an object.
        let events = run(Provider::Ollama, "5\n");
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "stream frame is not a JSON object".into()
            )]
        );
    }

    #[test]
    fn provider_error_frames_fail_closed() {
        let body = sse(
            "error",
            &json!({"type": "error",
                    "error": {"type": "overloaded_error", "message": "Overloaded"}}),
        );
        let events = run(Provider::Anthropic, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol("provider error: Overloaded".into())]
        );

        let events = run(
            Provider::Ollama,
            &ndjson_line(&json!({"error": "model not found"})),
        );
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "provider error: model not found".into()
            )]
        );

        let events = run(
            Provider::OpenAiCompatible,
            &openai_line(&json!({"error": {"message": "quota exceeded"}})),
        );
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "provider error: quota exceeded".into()
            )]
        );

        // Ollama proxies sometimes retain the HTTP API's structured error
        // envelope even on an NDJSON transport.
        let events = run(
            Provider::Ollama,
            &ndjson_line(&json!({"error": {"message": "runner unavailable"}})),
        );
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "provider error: runner unavailable".into()
            )]
        );
    }

    #[test]
    fn agent_provider_errors_match_complete_response_diagnostics() {
        let detail = "synthetic echoed credential PASSWORD='fixture-token'";
        let body = json!({"type": "error", "error": {"message": detail}});
        for (provider, wire) in [
            (Provider::Anthropic, sse("error", &body)),
            (Provider::Anthropic, openai_line(&body)),
            (Provider::OpenAiCompatible, sse("error", &body)),
            (Provider::OpenAiCompatible, openai_line(&body)),
            (Provider::Ollama, ndjson_line(&body)),
        ] {
            for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
                let complete = AgentResponse::parse_value(provider, protocol, &body).unwrap_err();
                let mut streamed = AgentStream::new(provider, protocol);
                assert_eq!(
                    streamed.push(wire.as_bytes()),
                    [StreamEvent::Protocol(PROVIDER_RESPONSE_ERROR.into())]
                );
                assert_eq!(streamed.into_response().unwrap_err(), complete);
            }
            assert_eq!(
                run(provider, &wire),
                [StreamEvent::Protocol(format!("provider error: {detail}"))]
            );
        }
    }

    #[test]
    fn explicit_error_type_stops_openai_and_ollama_agent_payloads() {
        let text = r#"{"action":"say","message":"ready"}"#;
        for (provider, protocol, mut frame) in [
            (
                Provider::OpenAiCompatible,
                AgentProtocol::Text,
                json!({"choices": [{"delta": {"content": text}, "finish_reason": "stop"}]}),
            ),
            (
                Provider::OpenAiCompatible,
                AgentProtocol::NativeTools,
                json!({"choices": [{"delta": {"tool_calls": [{"index": 0,
                    "function": {"name": "say", "arguments": "{\"message\":\"ready\"}"}}]},
                    "finish_reason": "tool_calls"}]}),
            ),
            (
                Provider::Ollama,
                AgentProtocol::Text,
                json!({"message": {"content": text}, "done": true, "done_reason": "stop"}),
            ),
            (
                Provider::Ollama,
                AgentProtocol::NativeTools,
                json!({"message": {"tool_calls": [{"function": {"name": "say",
                    "arguments": {"message": "ready"}}}]}, "done": true, "done_reason": "stop"}),
            ),
        ] {
            let wire = |frame: &Value| {
                if provider == Provider::Ollama {
                    ndjson_line(frame)
                } else {
                    format!("{}data: [DONE]\n\n", openai_line(frame))
                }
            };
            frame["error"] = Value::Null;
            let mut control = AgentStream::new(provider, protocol);
            let events = control.push(wire(&frame).as_bytes());
            assert!(events.contains(&StreamEvent::Done));
            assert_eq!(
                control.into_response().unwrap().to_action(),
                Ok(crate::session::ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }),
            );

            frame["type"] = json!("error");
            let mut stream = AgentStream::new(provider, protocol);
            assert_eq!(
                stream.push(wire(&frame).as_bytes()),
                [StreamEvent::Protocol(PROVIDER_RESPONSE_ERROR.into())],
                "{provider:?}, {protocol:?}",
            );
            assert!(stream.finish().is_empty());
            assert!(!stream.is_complete());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(
                    PROVIDER_RESPONSE_ERROR.into()
                )),
            );
            assert_eq!(
                run(provider, &wire(&frame)),
                [StreamEvent::Protocol("provider error: unspecified".into())],
            );
        }
    }

    #[test]
    fn openai_agent_stream_rejects_complete_object_marker_before_text() {
        let text = r#"{"action":"say","message":"ready"}"#;
        let frame = json!({"choices": [{
            "index": 0, "delta": {"content": text}, "finish_reason": "stop"
        }]});
        for (object, role) in [
            (None, None),
            (Some(Value::Null), Some(Value::Null)),
            (
                Some(json!("chat.completion.chunk")),
                Some(json!("assistant")),
            ),
            (Some(json!("compatible.chunk")), None),
        ] {
            let mut sparse = frame.clone();
            if let Some(object) = object {
                sparse["object"] = object;
            }
            if let Some(role) = role {
                sparse["choices"][0]["delta"]["role"] = role;
            }
            let wire = format!("{}data: [DONE]\n\n", openai_line(&sparse));
            let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
            assert_eq!(
                stream.push(wire.as_bytes()),
                [StreamEvent::TextDelta(text.into()), StreamEvent::Done]
            );
            assert_eq!(
                stream.into_response().unwrap().to_action(),
                Ok(crate::session::ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }),
            );
        }

        let mut complete = frame;
        complete["object"] = json!("chat.completion");
        let wire = format!("{}data: [DONE]\n\n", openai_line(&complete));
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        let message = "OpenAI-compatible stream contains a complete response object";
        assert_eq!(
            stream.push(wire.as_bytes()),
            [StreamEvent::Protocol(message.into())]
        );
        assert!(stream.finish().is_empty());
        assert!(!stream.is_complete());
        assert_eq!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(message.into()))
        );
    }

    #[test]
    fn openai_agent_stream_rejects_complete_message_before_finalizing_tool() {
        let tool = openai_line(&json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
            "index": 0, "type": "function", "function": {
                "name": "say", "arguments": "{\"message\":\"ready\"}"
            }
        }]}}]}));
        let mut finish = json!({"choices": [{"index": 0, "finish_reason": "tool_calls"}]});
        let start_stream = || {
            let mut stream =
                AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
            assert!(stream.push(tool.as_bytes()).is_empty());
            stream
        };

        for message in [None, Some(Value::Null)] {
            if let Some(message) = message {
                finish["choices"][0]["message"] = message;
            }
            let wire = format!("{}data: [DONE]\n\n", openai_line(&finish));
            let mut stream = start_stream();
            assert!(matches!(
                stream.push(wire.as_bytes()).as_slice(),
                [StreamEvent::ToolCall(_), StreamEvent::Done]
            ));
            assert_eq!(
                stream.into_response().unwrap().to_action(),
                Ok(crate::session::ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }),
            );
        }

        for complete_message in [
            json!({"role": "assistant", "refusal": "synthetic declined"}),
            json!(false),
        ] {
            finish["choices"][0]["message"] = complete_message;
            finish["choices"][0]["delta"] = json!({"content": "same-frame text"});
            let wire = format!("{}data: [DONE]\n\n", openai_line(&finish));
            let mut stream = start_stream();
            let message = "OpenAI-compatible stream choice contains a complete response message";
            assert_eq!(
                stream.push(wire.as_bytes()),
                [StreamEvent::Protocol(message.into())]
            );
            assert!(stream.finish().is_empty());
            assert!(!stream.is_complete());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(message.into()))
            );
        }
    }

    #[test]
    fn openai_agent_stream_requires_a_tool_name_before_completion() {
        use crate::{AgentSession, AgentState};

        let provider = Provider::OpenAiCompatible;
        let protocol = AgentProtocol::NativeTools;
        let diagnostic = "tool call has no string name";
        for name in [None, Some(Value::Null)] {
            let mut function = json!({"arguments": r#"{"message":"ready"}"#});
            if let Some(name) = name {
                function["name"] = name;
            }
            let complete = AgentResponse::parse_value(
                provider,
                protocol,
                &json!({"choices":[{"message":{"tool_calls":[{"function":function}]},
                    "finish_reason":"tool_calls"}]}),
            );
            assert_eq!(
                complete,
                Err(ProviderError::MalformedResponse(diagnostic.into()))
            );

            let start = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
                {"index":0,"function":function}
            ]}, "finish_reason":"tool_calls"}]}));
            for has_marker in [true, false] {
                let mut stream = AgentStream::new(provider, protocol);
                assert!(stream.push(start.as_bytes()).is_empty());
                let events = if has_marker {
                    stream.push(b"data: [DONE]\n\n")
                } else {
                    stream.finish()
                };
                assert_eq!(events, [StreamEvent::Protocol(diagnostic.into())]);
                assert!(!stream.is_complete());
                assert!(stream.finish().is_empty());
                let streamed = stream.into_response();
                assert_eq!(streamed, complete);

                let mut session = AgentSession::new(1);
                session.submit_user("Review the fixture.").unwrap();
                let attempt = session.model_request_token().unwrap();
                session
                    .model_failed_for(&attempt, streamed.unwrap_err().to_string())
                    .unwrap();
                assert_eq!(session.state(), AgentState::Ready);
                assert_eq!(session.turns_used(), 0);
                assert!(session.can_retry_model());
            }
            assert_eq!(
                run(provider, &format!("{start}data: [DONE]\n\n")),
                [StreamEvent::Protocol(diagnostic.into())]
            );
        }
    }

    #[test]
    fn openai_agent_stream_preserves_empty_late_and_truncated_tool_names() {
        let provider = Provider::OpenAiCompatible;
        let protocol = AgentProtocol::NativeTools;
        let start = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
            {"index":0,"function":{"name":null,"arguments":r#"{"message":"ready"}"#}}
        ]}}]}));

        for (name, expected_action) in [
            (
                "",
                Err(crate::session::ParseError::UnknownAction(String::new())),
            ),
            (
                "say",
                Ok(crate::session::ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }),
            ),
        ] {
            let mut stream = AgentStream::new(provider, protocol);
            assert!(stream.push(start.as_bytes()).is_empty());
            let finish = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
                {"index":0,"function":{"name":name}}
            ]},"finish_reason":"tool_calls"}]}));
            assert!(matches!(
                stream.push(format!("{finish}data: [DONE]\n\n").as_bytes()).as_slice(),
                [StreamEvent::ToolCall(call), StreamEvent::Done] if call.name == name
            ));
            assert_eq!(stream.into_response().unwrap().to_action(), expected_action);
        }

        let mut stream = AgentStream::new(provider, protocol);
        assert!(stream.push(start.as_bytes()).is_empty());
        let finish = openai_line(&json!({"choices":[{"finish_reason":"length"}],
            "usage":{"completion_tokens":5}}));
        assert!(matches!(
            stream
                .push(format!("{finish}data: [DONE]\n\n").as_bytes())
                .as_slice(),
            [
                StreamEvent::ReachedTokenLimit,
                StreamEvent::Usage(_),
                StreamEvent::Done
            ]
        ));
        assert_eq!(
            stream.into_response().unwrap().to_action(),
            Err(crate::session::ParseError::TruncatedResponse)
        );
    }

    fn openai_tool_argument_frame(index: usize, arguments: &Value) -> String {
        openai_line(&json!({"choices":[{"delta":{"tool_calls":[
            {"index":index,"function":{"arguments":arguments}}
        ]}}]}))
    }

    #[test]
    fn openai_agent_stream_accepts_bounded_object_arguments() {
        let provider = Provider::OpenAiCompatible;
        let mode = AgentProtocol::NativeTools;
        let arguments = json!({"message":"ready"});
        let start = openai_tool_argument_frame(0, &arguments);
        let named = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
            {"index":0,"id":"fixture","function":{"name":"say","arguments":""}}
        ]}}]}));
        let stop = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
            {"index":0,"function":{"arguments":null}}
        ]},"finish_reason":"tool_calls"}]}));
        let expected = AgentResponse::parse_value(provider, mode, &json!({
            "choices":[{"message":{"tool_calls":[
                {"id":"fixture","type":"function","function":{"name":"say","arguments":arguments}}
            ]},"finish_reason":"tool_calls"}]
        })).unwrap();
        let mut stream = AgentStream::new(provider, mode);
        assert!(stream.push(start.as_bytes()).is_empty());
        assert_eq!(
            stream.progress().tool_argument_bytes,
            arguments.to_string().len()
        );
        assert!(stream.push(named.as_bytes()).is_empty());
        let events = stream.push(format!("{stop}data: [DONE]\n\n").as_bytes());
        assert!(matches!(
            events.as_slice(),
            [StreamEvent::ToolCall(_), StreamEvent::Done]
        ));
        assert_eq!(stream.into_response().unwrap(), expected);
        assert_eq!(
            expected.to_action(),
            Ok(crate::session::ParsedAction::Say {
                thought: None,
                message: "ready".into(),
            })
        );

        let mut text = AgentStream::new(provider, AgentProtocol::Text);
        assert_eq!(
            text.push(format!("{start}{named}{stop}data: [DONE]\n\n").as_bytes()),
            [StreamEvent::Protocol(
                TEXT_STREAM_CONTAINED_TOOL_CALL.into()
            )]
        );
        assert!(!text.is_complete());

        let mut limited = AgentStream::new(provider, mode);
        assert!(limited.push(start.as_bytes()).is_empty());
        let length = openai_line(&json!({"choices":[{"finish_reason":"length"}]}));
        assert_eq!(
            limited.push(format!("{length}data: [DONE]\n\n").as_bytes()),
            [StreamEvent::ReachedTokenLimit, StreamEvent::Done],
        );
        let response = limited.into_response().unwrap();
        assert_eq!(
            response.to_action(),
            Err(crate::session::ParseError::TruncatedResponse)
        );
        assert!(
            matches!(response, AgentResponse::NativeTools(tool_response) if tool_response.calls.is_empty())
        );
    }

    #[test]
    fn openai_agent_stream_rejects_duplicate_and_mixed_object_arguments() {
        for (first, second, diagnostic) in [
            (
                json!({}),
                json!({}),
                "OpenAI-compatible tool call repeats object arguments",
            ),
            (
                json!(r#"{"message":"#),
                json!({"message":"ready"}),
                "OpenAI-compatible tool call mixes string and object arguments",
            ),
            (
                json!({"message":"ready"}),
                json!(" "),
                "OpenAI-compatible tool call mixes string and object arguments",
            ),
        ] {
            let mut stream =
                AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
            let first = openai_tool_argument_frame(0, &first);
            assert!(stream.push(first.as_bytes()).is_empty());
            let accepted = stream.progress();
            let second = openai_tool_argument_frame(0, &second);
            assert_eq!(
                stream.push(format!("{second}data: [DONE]\n\n").as_bytes()),
                [StreamEvent::Protocol(diagnostic.into())]
            );
            assert_eq!(
                stream.progress().tool_argument_bytes,
                accepted.tool_argument_bytes
            );
            assert!(!stream.is_complete());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(diagnostic.into()))
            );
        }
    }

    #[test]
    fn openai_agent_stream_checks_object_argument_byte_budgets() {
        let provider = Provider::OpenAiCompatible;
        let mode = AgentProtocol::NativeTools;
        let overhead = r#"{"message":""}"#.len();
        let exact = json!({"message":"x".repeat(MAX_TOOL_ARGUMENTS_BYTES - overhead)});
        let extra = json!({"message":"x".repeat(MAX_TOOL_ARGUMENTS_BYTES + 1 - overhead)});
        let mut oversized = AgentStream::new(provider, mode);
        let terminal = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
            {"index":0,"function":{"arguments":extra}}
        ]},"finish_reason":"length"}]}));
        assert!(matches!(
            oversized.push(terminal.as_bytes()).as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("one tool call's arguments exceed")
        ));
        assert_eq!(oversized.progress().tool_argument_bytes, 0);
        assert!(!oversized.is_complete());

        let mut aggregate = AgentStream::new(provider, mode);
        for index in 0..MAX_MODEL_TEXT_BYTES / MAX_TOOL_ARGUMENTS_BYTES {
            assert!(aggregate
                .push(openai_tool_argument_frame(index, &exact).as_bytes())
                .is_empty());
        }
        assert_eq!(
            aggregate.progress().tool_argument_bytes,
            MAX_MODEL_TEXT_BYTES
        );
        let over =
            openai_tool_argument_frame(MAX_MODEL_TEXT_BYTES / MAX_TOOL_ARGUMENTS_BYTES, &json!({}));
        assert!(matches!(
            aggregate.push(over.as_bytes()).as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("streamed tool arguments exceed")
        ));
        assert_eq!(
            aggregate.progress().tool_argument_bytes,
            MAX_MODEL_TEXT_BYTES
        );
        assert!(!aggregate.is_complete());
    }

    #[test]
    fn openai_filtered_terminal_frame_discards_its_text_and_tool_fragments() {
        let accepted_text = "earlier text";
        let mut prefix = json!({"choices": [{"index": 0, "delta": {"content": accepted_text}}]});
        let filtered = openai_line(&json!({"choices": [{
            "index": 0,
            "delta": {
                "content": "filtered text",
                "tool_calls": [
                    {"index": 0, "function": {"arguments": r#"ready"}"#}},
                    {"index": 1, "function": {"name": "say", "arguments": r#"{"message":"also filtered"}"#}},
                ],
            },
            "finish_reason": "content_filter",
        }]}));
        let terminal = format!("{filtered}data: [DONE]\n\n");
        let message = "OpenAI-compatible provider filtered the response before completion";

        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            if protocol == AgentProtocol::NativeTools {
                prefix["choices"][0]["delta"]["tool_calls"] = json!([{
                    "index": 0, "function": {"name": "say", "arguments": r#"{"message":""#}
                }]);
            }
            let mut stream = AgentStream::new(Provider::OpenAiCompatible, protocol);
            assert_eq!(
                stream.push(openai_line(&prefix).as_bytes()),
                [StreamEvent::TextDelta(accepted_text.into())]
            );
            let accepted = stream.progress();
            assert_eq!(
                stream.push(terminal.as_bytes()),
                [StreamEvent::Protocol(message.into())],
                "{protocol:?}",
            );
            let rejected = stream.progress();
            assert_eq!(rejected.text_bytes, accepted.text_bytes);
            assert_eq!(rejected.tool_argument_bytes, accepted.tool_argument_bytes);
            assert_eq!(rejected.tool_calls, accepted.tool_calls);
            assert!(rejected.is_failed);
            assert!(!rejected.is_complete);
            assert!(stream.finish().is_empty());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(message.into()))
            );
        }
    }

    #[test]
    fn openai_model_length_matches_complete_truncation_at_sentinel_or_eof() {
        let provider = Provider::OpenAiCompatible;
        let usage = json!({"prompt_tokens": 11, "completion_tokens": 5});
        let draft = r#"{"action":"say","message":"draft"}"#;
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let mut message = json!({"content": draft});
            if protocol == AgentProtocol::NativeTools {
                message["tool_calls"] = json!([{"index": 0, "function": {
                    "name": "say", "arguments": r#"{"message":"#
                }}]);
            }
            let complete = AgentResponse::parse_value(
                provider,
                protocol,
                &json!({"choices": [{"message":message, "finish_reason":"model_length"}],
                    "usage":usage}),
            )
            .unwrap();
            let frame = openai_line(&json!({"choices": [{"delta":message,
                "finish_reason":"model_length"}], "usage":usage}));
            for suffix in ["", "\r\n\r\ndata: [DONE]\r\n\r\n"] {
                let body = format!("{}{suffix}", frame.trim_end());
                let mut stream = AgentStream::new(provider, protocol);
                let mut events = Vec::new();
                for chunk in body.as_bytes().chunks(1) {
                    events.extend(stream.push(chunk));
                }
                events.extend(stream.finish());
                assert_eq!(
                    events,
                    [
                        StreamEvent::TextDelta(draft.into()),
                        StreamEvent::ReachedTokenLimit,
                        StreamEvent::Usage(complete.usage().unwrap()),
                        StreamEvent::Done,
                    ]
                );
                let response = stream.into_response().unwrap();
                assert_eq!(response, complete);
                assert_eq!(
                    response.to_action(),
                    Err(crate::session::ParseError::TruncatedResponse)
                );
            }
        }
    }

    #[test]
    fn openai_rejects_invalid_finish_metadata_before_emitting_its_payload() {
        let call = json!([{"index": 0, "function": {"name": "say", "arguments": "{\"message\":\"ready\"}"}}]);
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            for (finish, calls, diagnostic) in [
                (
                    json!(false),
                    Value::Null,
                    "OpenAI-compatible finish_reason is not a string",
                ),
                (
                    json!("unknown-status"),
                    call.clone(),
                    "OpenAI response has an unknown finish_reason",
                ),
                (
                    json!("error"),
                    call.clone(),
                    "OpenAI-compatible provider reported a generation error",
                ),
                (
                    json!("function_call"),
                    call.clone(),
                    "legacy OpenAI-compatible function_call streaming is unsupported",
                ),
                (
                    json!("tool_calls"),
                    json!([]),
                    "OpenAI-compatible tool_calls finish has no tool call",
                ),
                (
                    json!("stop"),
                    call.clone(),
                    "OpenAI-compatible stream contains tool calls with stop finish reason",
                ),
                (json!("stop"), json!({}), "delta tool_calls is not an array"),
            ] {
                let prefix =
                    openai_line(&json!({"choices": [{"delta": {"content": "earlier text"}}]}));
                let terminal = openai_line(&json!({"choices": [{"delta": {
                    "content": [{"type": "text", "text": "rejected text"}],
                    "tool_calls": calls,
                }, "finish_reason": finish}], "usage": {"completion_tokens": 30}}));
                let mut stream = AgentStream::new(Provider::OpenAiCompatible, protocol);
                assert_eq!(
                    stream.push(prefix.as_bytes()),
                    [StreamEvent::TextDelta("earlier text".into())]
                );
                let accepted = stream.progress();
                assert_eq!(
                    stream.push(terminal.as_bytes()),
                    [StreamEvent::Protocol(diagnostic.into())],
                    "{protocol:?}, {finish}"
                );
                let rejected = stream.progress();
                assert_eq!(rejected.text_bytes, accepted.text_bytes);
                assert_eq!(rejected.tool_argument_bytes, accepted.tool_argument_bytes);
                assert_eq!(rejected.tool_calls, accepted.tool_calls);
                assert!(!stream.is_complete());
                assert!(stream.push(b"data: [DONE]\n\n").is_empty());
                assert_eq!(
                    stream.into_response(),
                    Err(ProviderError::MalformedResponse(diagnostic.into()))
                );
            }
        }
    }

    #[test]
    fn agent_diagnostics_omit_unrecognized_provider_discriminants() {
        let detail = "synthetic provider value PASSWORD='fixture-token'";
        for (provider, wire, complete) in [
            (
                Provider::Anthropic,
                anthropic_body(detail),
                json!({"content": [{"type": "text", "text": TEXT}], "stop_reason": detail}),
            ),
            (
                Provider::OpenAiCompatible,
                openai_body(detail),
                json!({"choices": [{"message": {"content": TEXT}, "finish_reason": detail}]}),
            ),
            (
                Provider::Ollama,
                ollama_body(detail),
                json!({"message": {"content": TEXT}, "done": true, "done_reason": detail}),
            ),
        ] {
            let complete =
                AgentResponse::parse_value(provider, AgentProtocol::Text, &complete).unwrap_err();
            let ProviderError::MalformedResponse(message) = &complete else {
                panic!("expected malformed response");
            };
            let mut streamed = AgentStream::new(provider, AgentProtocol::Text);
            assert_eq!(
                streamed.push(wire.as_bytes()).last(),
                Some(&StreamEvent::Protocol(message.clone()))
            );
            assert_eq!(streamed.into_response().unwrap_err(), complete);
            assert!(matches!(
                run(provider, &wire).last(),
                Some(StreamEvent::Protocol(message)) if message.contains(detail)
            ));
        }

        let invalid_delta = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0, "delta": {"type": detail}}),
            ),
        ]
        .concat();
        let mut streamed = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        assert_eq!(
            streamed.push(invalid_delta.as_bytes()),
            [StreamEvent::Protocol(
                "Anthropic content-block delta does not match the open block".into()
            )]
        );
    }

    #[test]
    fn named_sse_error_events_fail_before_publishing_body_content() {
        for (provider, body) in [
            (
                Provider::Anthropic,
                json!({"type": "content_block_start", "index": 0,
                       "content_block": {"type": "text", "text": "hello"}}),
            ),
            (
                Provider::OpenAiCompatible,
                json!({"choices": [{"delta": {"content": "hello"}, "finish_reason": "stop"}]}),
            ),
        ] {
            for end in ["\r\n\r\n", ""] {
                let response = format!("event: error\r\ndata: {body}{end}");
                let mut parser = StreamParser::new(provider);
                let mut events = Vec::new();
                for byte in response.as_bytes().chunks(1) {
                    events.extend(parser.push(byte));
                }
                events.extend(parser.finish());
                assert_eq!(
                    events,
                    vec![StreamEvent::Protocol("provider error: unspecified".into())],
                    "{provider:?}, end {end:?}",
                );
                assert_eq!(parser.progress().decoded_frames, 1);
            }
        }

        let body = openai_body("stop")
            .replace("data: [DONE]", "event: message\ndata: [DONE]\nevent: error");
        let folded = fold(&run(Provider::OpenAiCompatible, &body));
        assert_eq!(
            folded.protocol.as_deref(),
            Some("provider error: unspecified")
        );
        assert!(!folded.done);
    }

    #[test]
    fn anthropic_named_sse_events_must_match_their_payload_before_publishing() {
        let diagnostic = StreamEvent::Protocol(
            "Anthropic SSE event name does not match its payload type".into(),
        );
        let text = json!({"type": "content_block_start", "index": 0,
                          "content_block": {"type": "text", "text": "hello"}});
        let mut parser = StreamParser::new(Provider::Anthropic);
        assert_eq!(
            parser
                .push(sse("message_stop", &text).as_bytes())
                .as_slice(),
            std::slice::from_ref(&diagnostic)
        );
        assert!(parser.finish().is_empty());

        let body = anthropic_tool_body();
        let (prefix, _) = body.split_once("event: message_stop").unwrap();
        let mut parser = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
        let mut events = parser.push(prefix.as_bytes());
        let mismatch = sse("ping", &json!({"type": "message_stop"}));
        for byte in mismatch.as_bytes().chunks(1) {
            events.extend(parser.push(byte));
        }
        events.extend(parser.finish());
        assert_eq!(events.last(), Some(&diagnostic));
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));

        let expected = run(Provider::Anthropic, &body);
        assert!(expected
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_))));
        assert!(expected.contains(&StreamEvent::Done));
        for replacement in [
            "",
            "event: ping\n\n",
            "event: message\n",
            "event: ping\nevent: message_stop\n",
        ] {
            let variant = body.replace("event: message_stop\n", replacement);
            assert_eq!(run(Provider::Anthropic, &variant), expected);
        }
        let unknown = sse("future_event", &json!({"type": "future_event"}));
        assert_eq!(
            run(Provider::Anthropic, &format!("{unknown}{body}")),
            expected
        );
    }

    #[test]
    fn sse_event_type_uses_the_last_declaration_and_does_not_leak_between_frames() {
        let body = openai_body("stop");
        let expected = run(Provider::OpenAiCompatible, &body);
        for prefix in [
            "event: error\n\n",
            "event: error\nevent: message\n",
            "event: error\nevent\n",
        ] {
            assert_eq!(
                run(Provider::OpenAiCompatible, &format!("{prefix}{body}")),
                expected,
                "{prefix:?}",
            );
        }
        assert_eq!(
            run(Provider::OpenAiCompatible, "data:\n\n"),
            vec![StreamEvent::Protocol(
                "malformed JSON in stream frame".into()
            )],
        );
        assert_eq!(
            run(Provider::OpenAiCompatible, "event: error\ndata:\n\n"),
            vec![StreamEvent::Protocol("provider error: unspecified".into())],
        );
        assert_eq!(
            run(
                Provider::OpenAiCompatible,
                "event: error\ndata: {\"error\":\"gateway unavailable\"}\n\n",
            ),
            vec![StreamEvent::Protocol(
                "provider error: gateway unavailable".into()
            )],
        );
    }

    #[test]
    fn incomplete_or_refused_stop_reasons_never_complete_an_action() {
        let context_limited = run(
            Provider::Anthropic,
            &anthropic_body("model_context_window_exceeded"),
        );
        assert!(context_limited.contains(&StreamEvent::ReachedTokenLimit));
        assert!(context_limited.contains(&StreamEvent::Done));

        for (reason, expected) in [
            ("tool_use", "no completed tool call"),
            ("pause_turn", "paused"),
            ("refusal", "refused"),
            ("future_reason", "unsupported"),
        ] {
            let events = run(Provider::Anthropic, &anthropic_body(reason));
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains(expected)),
                "{reason}: {events:?}"
            );
            assert!(!events.contains(&StreamEvent::Done), "{reason}");
        }

        for (reason, expected) in [
            ("tool_calls", "no tool call"),
            ("content_filter", "filtered"),
            ("function_call", "legacy"),
            ("future_reason", "unsupported"),
        ] {
            let events = run(Provider::OpenAiCompatible, &openai_body(reason));
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains(expected)),
                "{reason}: {events:?}"
            );
            assert!(!events.contains(&StreamEvent::Done), "{reason}");
        }

        let events = run(Provider::Ollama, &ollama_body("future_reason"));
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("unsupported")),
            "{events:?}"
        );
        assert!(!events.contains(&StreamEvent::Done));

        let mismatched_tool = [
            openai_line(&json!({"choices": [{
                "index": 0,
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "run", "arguments": "{\"command\":\"pwd\"}"},
                }]},
                "finish_reason": "stop",
            }]})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        let events = run(Provider::OpenAiCompatible, &mismatched_tool);
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("with stop finish reason")),
            "{events:?}"
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    #[test]
    fn openai_choice_and_refusal_shapes_fail_closed() {
        let malformed = [
            (
                "multiple choices",
                json!({"choices": [
                    {"index": 0, "delta": {"content": "first"}},
                    {"index": 1, "delta": {"content": "second"}},
                ]}),
                "more than one choice",
            ),
            (
                "nonzero choice",
                json!({"choices": [{"index": 1, "delta": {"content": "wrong"}}]}),
                "choice index",
            ),
            (
                "null choice index",
                json!({"choices": [{"index": null, "delta": {"content": "wrong"}}]}),
                "choice index",
            ),
            (
                "scalar delta",
                json!({"choices": [{"index": 0, "delta": "wrong"}]}),
                "delta is not an object",
            ),
            (
                "refusal delta",
                json!({"choices": [{"index": 0, "delta": {"refusal": "denied"}}]}),
                "refused",
            ),
            (
                "legacy function call",
                json!({"choices": [{"index": 0, "delta": {
                    "function_call": {"name": "run", "arguments": "{}"}
                }}]}),
                "legacy",
            ),
            (
                "unknown tool type",
                json!({"choices": [{"index": 0, "delta": {"tool_calls": [{
                    "index": 0, "type": "custom", "function": {
                        "name": "run", "arguments": "{}"
                    }
                }]}}]}),
                "type",
            ),
        ];
        for (case, frame, expected) in malformed {
            let events = run(Provider::OpenAiCompatible, &openai_line(&frame));
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains(expected)),
                "{case}: {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)),
                "{case}"
            );
        }

        // An explicit null error is not an error envelope and is common in
        // proxy-normalized response shapes.
        let body = [
            openai_line(&json!({"error": null, "choices": [{
                "index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"
            }]})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        assert_eq!(
            run(Provider::OpenAiCompatible, &body),
            vec![StreamEvent::TextDelta("ok".into()), StreamEvent::Done]
        );
    }

    #[test]
    fn openai_agent_stream_accepts_mistral_typed_deltas() {
        let thinking = json!({"type": "thinking", "closed": false, "thinking": [
            {"type": "text", "text": "private fixture note"}
        ]});
        let initial = openai_line(&json!({"choices":[{"delta":{
            "role":"assistant", "content":[thinking]
        }}]}));
        let first = r#"{"action":"say","#;
        let second = r#""message":"#;
        let last = r#""ready"}"#;
        let action = format!("{first}{second}{last}");
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        assert!(stream.push(initial.as_bytes()).is_empty());
        assert_eq!(stream.progress().text_bytes, 0);
        let transition = openai_line(&json!({"choices":[{"delta":{"content":[
            {"type":"thinking", "closed":true, "thinking":[]},
            {"type":"text", "text":first},
            {"type":"reference", "reference_ids":[1], "text":"opaque metadata"},
            {"type":"text", "text":second},
        ]}}]}));
        assert_eq!(
            stream.push(transition.as_bytes()),
            [
                StreamEvent::TextDelta(first.into()),
                StreamEvent::TextDelta(second.into())
            ]
        );
        let terminal = openai_line(&json!({"choices":[{"delta":{"content":last},
            "finish_reason":"stop"}]}));
        assert_eq!(
            stream.push(format!("{terminal}data: [DONE]\n\n").as_bytes()),
            [StreamEvent::TextDelta(last.into()), StreamEvent::Done]
        );
        let complete = AgentResponse::parse_value(
            Provider::OpenAiCompatible,
            AgentProtocol::Text,
            &json!({"choices":[{"message":{"content":[thinking, {"type":"text", "text":action}]},
                "finish_reason":"stop"}]}),
        )
        .unwrap();
        let streamed = stream.into_response().unwrap();
        assert_eq!(streamed, complete);
        assert!(streamed.to_action().is_ok());

        let call = json!({"index":0, "id":"fixture", "type":"function", "function":{
            "name":"say", "arguments":r#"{"message":"ready"}"#,
        }});
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
        assert!(stream.push(initial.as_bytes()).is_empty());
        let terminal = openai_line(&json!({"choices":[{"delta":{"tool_calls":[call]},
            "finish_reason":"tool_calls"}]}));
        assert!(matches!(
            stream
                .push(format!("{terminal}data: [DONE]\n\n").as_bytes())
                .as_slice(),
            [StreamEvent::ToolCall(_), StreamEvent::Done],
        ));
        let complete = AgentResponse::parse_value(
            Provider::OpenAiCompatible,
            AgentProtocol::NativeTools,
            &json!({"choices":[{"message":{"content":[thinking], "tool_calls":[call]},
                "finish_reason":"tool_calls"}]}),
        )
        .unwrap();
        let streamed = stream.into_response().unwrap();
        assert_eq!(streamed, complete);
        assert!(streamed.to_action().is_ok());
    }

    #[test]
    fn openai_agent_stream_rejects_bad_typed_deltas_before_publishing_text() {
        for (chunk, diagnostic) in [
            (json!(false), "content chunk has no string type"),
            (
                json!({"text":"untyped"}),
                "content chunk has no string type",
            ),
            (json!({"type":""}), "content chunk has no string type"),
            (json!({"type":"text"}), "text chunk has no string text"),
            (
                json!({"type":"text", "text":123}),
                "text chunk has no string text",
            ),
            (
                json!({"type":"thinking", "thinking":false}),
                "thinking chunk is malformed",
            ),
            (
                json!({"type":"thinking", "thinking":[], "closed":123}),
                "thinking chunk is malformed",
            ),
            (
                json!({"type":"refusal", "refusal":"declined"}),
                "provider refused the response",
            ),
            (json!({"type":"refusal"}), "provider refused the response"),
        ] {
            let body = openai_line(&json!({"choices":[{"delta":{"content":[
                {"type":"text", "text":"same-frame payload"}, chunk,
            ]}, "finish_reason":"stop"}]}));
            let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
            let events = stream.push(format!("{body}data: [DONE]\n\n").as_bytes());
            assert!(
                matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains(diagnostic)),
                "{chunk}: {events:?}",
            );
            assert_eq!(stream.progress().text_bytes, 0);
            assert!(!stream.is_complete());
            assert!(matches!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn openai_agent_stream_applies_text_budget_to_whole_typed_delta() {
        let prefix = "x".repeat(MAX_MODEL_TEXT_BYTES / 2 - 4);
        let start = openai_line(&json!({"choices":[{"delta":{"content":prefix}}]}));
        for (last, fits) in [("5678", true), ("56789", false)] {
            let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
            for _ in 0..2 {
                assert!(matches!(
                    stream.push(start.as_bytes()).as_slice(),
                    [StreamEvent::TextDelta(_)],
                ));
            }
            let end = openai_line(&json!({"choices":[{"delta":{"content":[
                {"type":"text", "text":"1234"}, {"type":"text", "text":last},
            ]}, "finish_reason":"stop"}]}));
            let events = stream.push(format!("{end}data: [DONE]\n\n").as_bytes());
            if fits {
                assert_eq!(
                    events,
                    [
                        StreamEvent::TextDelta("1234".into()),
                        StreamEvent::TextDelta(last.into()),
                        StreamEvent::Done
                    ],
                );
                assert_eq!(
                    stream.into_response().unwrap().text().len(),
                    MAX_MODEL_TEXT_BYTES
                );
            } else {
                assert!(
                    matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("byte limit")),
                    "{events:?}",
                );
                assert_eq!(stream.progress().text_bytes, MAX_MODEL_TEXT_BYTES - 8);
                assert!(stream.into_response().is_err());
            }
        }
    }

    #[test]
    fn anthropic_text_block_start_requires_string_text() {
        for content_block in [json!({"type": "text"}), json!({"type": "text", "text": 7})] {
            let body = sse(
                "content_block_start",
                &json!({
                    "type": "content_block_start",
                    "index": 0,
                    "content_block": content_block,
                }),
            );
            assert_eq!(
                run(Provider::Anthropic, &body),
                vec![StreamEvent::Protocol(
                    "text content block carries no string text".into()
                )]
            );
        }
    }

    fn anthropic_text_block(index: u64, text: &str) -> [String; 3] {
        [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": index,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "text_delta", "text": text}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": index}),
            ),
        ]
    }

    fn anthropic_text_completion() -> String {
        [
            sse(
                "message_delta",
                &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat()
    }

    #[test]
    fn anthropic_text_block_join_is_budgeted_before_publishing_the_separator() {
        let text = "x".repeat(MAX_MODEL_TEXT_BYTES / 2 - 2);
        let [start, delta, stop] = anthropic_text_block(0, &text);
        let prefix = [start, delta.clone(), delta, stop].concat();
        for (last, fits) in [("好", true), ("好!", false)] {
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
            stream.push(prefix.as_bytes());
            assert_eq!(stream.progress().text_bytes, MAX_MODEL_TEXT_BYTES - 4);
            let next = sse(
                "content_block_start",
                &json!({
                    "type":"content_block_start", "index":1,
                    "content_block":{"type":"text","text":last}
                }),
            );
            let events = stream.push(next.as_bytes());
            if fits {
                assert_eq!(
                    events,
                    [
                        StreamEvent::TextDelta("\n".into()),
                        StreamEvent::TextDelta(last.into()),
                    ]
                );
                assert_eq!(stream.progress().text_bytes, MAX_MODEL_TEXT_BYTES);
            } else {
                assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
                assert_eq!(stream.progress().text_bytes, MAX_MODEL_TEXT_BYTES - 4);
                assert!(stream.finish().is_empty());
            }
        }
    }

    #[test]
    fn anthropic_agent_text_blocks_reject_overlap_before_any_second_block_text() {
        let left = r#"{"action":"say","message":"left "#;
        let right = r#"right"}"#;
        let first = anthropic_text_block(3, left);
        let second = anthropic_text_block(9, right);
        let terminal = anthropic_text_completion();
        let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        let sequential = [first.concat(), second.concat(), terminal.clone()].concat();
        assert_eq!(
            stream.push(sequential.as_bytes()).last(),
            Some(&StreamEvent::Done)
        );
        let sequential = stream.into_response().unwrap();
        assert_eq!(sequential.text(), format!("{left}\n{right}"));
        assert!(sequential.to_action().is_err());

        let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        assert!(stream.push(first[0].as_bytes()).is_empty());
        let diagnostic = "Anthropic text blocks overlap";
        assert_eq!(
            stream.push(second[0].as_bytes()),
            [StreamEvent::Protocol(diagnostic.into())]
        );
        let tail = [&first[1], &second[1], &first[2], &second[2], &terminal];
        assert!(stream
            .push(tail.map(String::as_str).concat().as_bytes())
            .is_empty());
        assert!(!stream.is_complete());
        assert_eq!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(diagnostic.into()))
        );
    }

    #[test]
    fn anthropic_agent_text_blocks_follow_ascending_sparse_indexes() {
        let first = r#"{"action":"#;
        let second = r#""say","message":"ready"}"#;
        let terminal = anthropic_text_completion();
        let ascending = [
            anthropic_text_block(3, first).concat(),
            anthropic_text_block(9, second).concat(),
            terminal.clone(),
        ]
        .concat();
        let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        assert_eq!(
            stream.push(ascending.as_bytes()).last(),
            Some(&StreamEvent::Done)
        );
        assert_eq!(
            stream.into_response().unwrap().to_action(),
            Ok(crate::session::ParsedAction::Say {
                thought: None,
                message: "ready".into(),
            })
        );

        let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        let earlier = anthropic_text_block(9, first).concat();
        assert_eq!(
            stream.push(earlier.as_bytes()),
            [StreamEvent::TextDelta(first.into())]
        );
        let later = anthropic_text_block(3, second).concat();
        let diagnostic = "Anthropic text block indexes are out of order";
        assert_eq!(
            stream.push(format!("{later}{terminal}").as_bytes()),
            [StreamEvent::Protocol(diagnostic.into())]
        );
        assert!(!stream.is_complete());
        assert_eq!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(diagnostic.into()))
        );
    }

    #[test]
    fn oversized_line_fails_closed_and_goes_inert() {
        let mut parser = StreamParser::new(Provider::Ollama);
        let events = parser.push(&vec![b'a'; MAX_MODEL_TEXT_BYTES + 1]);
        assert_eq!(events.len(), 1);
        assert!(
            matches!(&events[0], StreamEvent::Protocol(message) if message.contains("byte limit"))
        );
        assert_eq!(parser.push(b"\n"), vec![]);
        assert_eq!(parser.finish(), vec![]);
    }

    #[test]
    fn direct_and_fragmented_lines_enforce_the_same_exact_byte_budget() {
        let prefix = "{\"message\":{\"content\":\"";
        let suffix = "\"},\"done\":true}";
        let padding = MAX_MODEL_TEXT_BYTES - prefix.len() - suffix.len();
        for extra in [0, 1] {
            let body = format!("{prefix}{}{suffix}\n", "x".repeat(padding + extra));
            for split in [0, 1, MAX_MODEL_TEXT_BYTES - 1, MAX_MODEL_TEXT_BYTES] {
                let mut parser = StreamParser::new(Provider::Ollama);
                let mut events = parser.push(&body.as_bytes()[..split]);
                events.extend(parser.push(&body.as_bytes()[split..]));
                if extra == 0 {
                    assert!(
                        matches!(events.as_slice(), [StreamEvent::TextDelta(text), StreamEvent::Done] if text.len() == padding)
                    );
                    assert_eq!(parser.progress().raw_response_bytes, body.len());
                } else {
                    assert!(
                        matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("stream frame exceeds"))
                    );
                    assert_eq!(
                        parser.progress().raw_response_bytes,
                        MAX_MODEL_TEXT_BYTES + 1
                    );
                    assert_eq!(parser.progress().text_bytes, 0);
                }
            }
        }
    }

    #[test]
    fn multiline_sse_budget_counts_the_join_before_appending() {
        let payload =
            json!({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}).to_string();
        for extra in [0, 1] {
            let padding = " ".repeat(MAX_MODEL_TEXT_BYTES - payload.len() - 1 + extra);
            let body = format!("data: {padding}\ndata: {payload}\n\ndata: [DONE]\n\n");
            let events = run(Provider::OpenAiCompatible, &body);
            if extra == 0 {
                assert_eq!(
                    events,
                    vec![StreamEvent::TextDelta("ok".into()), StreamEvent::Done]
                );
            } else {
                assert!(
                    matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("stream frame exceeds"))
                );
            }
        }
    }

    #[test]
    fn duplicate_stream_frame_members_fail_before_any_delta_is_published() {
        // Keeping the last finish_reason would hide the provider's filtered
        // status. No text or completion event may escape the ambiguous frame.
        let body = concat!(
            "data: {\"choices\":[{\"index\":0,",
            "\"delta\":{\"content\":\"valid-looking action\"},",
            "\"finish_reason\":\"content_filter\",",
            "\"finish_reason\":\"stop\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let events = run(Provider::OpenAiCompatible, body);
        assert!(matches!(
            events.as_slice(),
            [StreamEvent::Protocol(message)]
                if message == "malformed JSON in stream frame"
        ));
    }

    #[test]
    fn raw_stream_envelope_accepts_its_limit_and_rejects_the_next_byte() {
        let final_frame = ndjson_line(&json!({
            "message": {"content": "ok"},
            "done": true,
        }));
        let padding_len = MAX_STREAM_RESPONSE_BYTES - final_frame.len();

        let mut exact = vec![b'\n'; padding_len];
        exact.extend_from_slice(final_frame.as_bytes());
        let mut parser = StreamParser::new(Provider::Ollama);
        assert_eq!(
            parser.push(&exact),
            vec![StreamEvent::TextDelta("ok".into()), StreamEvent::Done]
        );

        let mut oversized = vec![b'\n'; padding_len + 1];
        oversized.extend_from_slice(final_frame.as_bytes());
        let mut parser = StreamParser::new(Provider::Ollama);
        let events = parser.push(&oversized);
        assert!(matches!(
            events.as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("stream response")
        ));
        assert_eq!(parser.finish(), vec![]);
    }

    #[test]
    fn tiny_irrelevant_frames_have_an_independent_count_budget() {
        let ignored = openai_line(&json!({}));
        let mut parser = StreamParser::new(Provider::OpenAiCompatible);
        assert!(parser
            .push(ignored.repeat(MAX_STREAM_FRAMES).as_bytes())
            .is_empty());

        let events = parser.push(ignored.as_bytes());
        assert!(matches!(
            events.as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("decoded frames")
        ));
        assert_eq!(parser.push(ignored.as_bytes()), vec![]);
        assert_eq!(parser.finish(), vec![]);
    }

    #[test]
    fn cumulative_text_over_budget_fails_closed() {
        // Each frame is comfortably under the per-line bound; only the
        // accumulated text exceeds MAX_MODEL_TEXT_BYTES.
        let delta = "a".repeat(100 * 1024);
        let frame = ndjson_line(&json!({"message": {"content": delta}, "done": false}));
        let mut parser = StreamParser::new(Provider::Ollama);
        let mut events = Vec::new();
        for _ in 0..3 {
            events.extend(parser.push(frame.as_bytes()));
        }
        let text_deltas = events
            .iter()
            .filter(|event| matches!(event, StreamEvent::TextDelta(_)))
            .count();
        assert_eq!(text_deltas, 2);
        assert!(matches!(
            events.last(),
            Some(StreamEvent::Protocol(message)) if message.contains("byte limit")
        ));
        assert_eq!(parser.finish(), vec![]);
    }

    #[test]
    fn invalid_utf8_frame_fails_closed() {
        let mut parser = StreamParser::new(Provider::Ollama);
        let events = parser.push(&[0xff, 0xfe, b'\n']);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "stream frame is not valid UTF-8".into()
            )]
        );
        assert_eq!(parser.push(b"{}\n"), vec![]);
    }

    #[test]
    fn finish_on_truncated_stream_reports_truncation() {
        for provider in ALL_PROVIDERS {
            let body = happy_body(provider);
            // Cut the stream in the middle of the text, before any
            // stop reason or completion frame.
            let cut = body.len() / 2;
            let mut parser = StreamParser::new(provider);
            parser.push(&body.as_bytes()[..cut]);
            let events = parser.finish();
            let folded = fold(&events);
            assert!(!folded.done, "{provider:?}");
            assert!(folded.protocol.is_some(), "{provider:?}");
        }
    }

    #[test]
    fn finish_completes_a_message_whose_end_was_signaled_without_a_sentinel() {
        // Some OpenAI-compatible servers omit the trailing `data: [DONE]`.
        // A received finish_reason means the message is complete, so EOF is
        // not truncation.
        let body = openai_body("stop");
        let body = body.strip_suffix("data: [DONE]\n\n").unwrap();
        let events = run(Provider::OpenAiCompatible, body);
        let folded = fold(&events);
        assert_eq!(folded.text, TEXT);
        assert!(folded.done);
        assert_eq!(folded.usage, Some(happy_usage(Provider::OpenAiCompatible)));
        assert_eq!(folded.protocol, None);

        // Same for an Anthropic stream cut after message_delta.
        let body = anthropic_body("end_turn");
        let body = body.strip_suffix("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n");
        let events = run(Provider::Anthropic, body.unwrap());
        let folded = fold(&events);
        assert!(folded.done);
        assert_eq!(folded.usage, Some(happy_usage(Provider::Anthropic)));
    }

    #[test]
    fn finish_flushes_a_final_line_without_a_trailing_newline() {
        let body = ollama_body("stop");
        let body = body.strip_suffix('\n').unwrap();
        let folded = fold(&run(Provider::Ollama, body));
        assert!(folded.done);
        assert_eq!(folded.usage, Some(happy_usage(Provider::Ollama)));

        let body = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\
                    \"finish_reason\":null}]}\n\ndata: [DONE]";
        let folded = fold(&run(Provider::OpenAiCompatible, body));
        assert_eq!(folded.text, "hi");
        assert!(folded.done);
    }

    #[test]
    fn sse_comments_unknown_fields_and_unknown_events_are_ignored() {
        let noise = ": keep-alive\nid: 3\nretry: 100\nnoise\n\
                     event: block_heartbeat\ndata: {\"type\": \"block_heartbeat\"}\n\n";
        let body = format!("{noise}{}", anthropic_body("end_turn"));
        assert_eq!(
            run(Provider::Anthropic, &body),
            run(Provider::Anthropic, &anthropic_body("end_turn"))
        );

        // Blank lines between NDJSON frames are tolerated.
        let body = ollama_body("stop").replace('\n', "\n\n");
        assert_eq!(
            run(Provider::Ollama, &body),
            run(Provider::Ollama, &ollama_body("stop"))
        );
    }

    #[test]
    fn streaming_accumulation_matches_non_streaming_parse() {
        // Anthropic: two text blocks (joined with "\n" when non-streaming)
        // plus an ignored thinking block, ending at the token limit.
        let streaming = [
            sse(
                "message_start",
                &json!({"type": "message_start", "message": {
                    "usage": {"input_tokens": 25, "output_tokens": 1}}}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "thinking", "thinking": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "thinking_delta", "thinking": "hmm"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 1,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 1,
                        "delta": {"type": "text_delta", "text": "first"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 1}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 2,
                        "content_block": {"type": "text", "text": "sec"}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 2,
                        "delta": {"type": "text_delta", "text": "ond"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 2}),
            ),
            sse(
                "message_delta",
                &json!({"type": "message_delta",
                        "delta": {"stop_reason": "max_tokens"},
                        "usage": {"output_tokens": 15}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();
        let non_streaming = json!({
            "content": [
                {"type": "thinking", "thinking": "hmm"},
                {"type": "text", "text": "first"},
                {"type": "text", "text": "second"},
            ],
            "stop_reason": "max_tokens",
            "usage": {"input_tokens": 25, "output_tokens": 15},
        });
        assert_stream_matches_parse(Provider::Anthropic, &streaming, &non_streaming);

        let non_streaming = json!({
            "choices": [{"message": {"content": TEXT}, "finish_reason": "length"}],
            "usage": {"prompt_tokens": 9, "completion_tokens": 12},
        });
        assert_stream_matches_parse(
            Provider::OpenAiCompatible,
            &openai_body("length"),
            &non_streaming,
        );

        let non_streaming = json!({
            "message": {"content": TEXT},
            "done": true,
            "done_reason": "length",
            "prompt_eval_count": 26,
            "eval_count": 298,
        });
        assert_stream_matches_parse(Provider::Ollama, &ollama_body("length"), &non_streaming);
    }

    /// An Anthropic tool_use block whose JSON arguments arrive in fragments,
    /// after a prose preamble in a separate text block.
    fn anthropic_tool_body() -> String {
        [
            sse(
                "message_start",
                &json!({"type": "message_start", "message": {
                    "usage": {"input_tokens": 25, "output_tokens": 1}}}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "text_delta", "text": "Checking 编译 first."}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 1,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": "{\"comm"}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": "and\": \"ls "}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta", "partial_json": "-la\"}"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 1}),
            ),
            sse(
                "message_delta",
                &json!({"type": "message_delta",
                        "delta": {"stop_reason": "tool_use"},
                        "usage": {"output_tokens": 15}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat()
    }

    /// The OpenAI-compatible equivalent: index-keyed `tool_calls` deltas whose
    /// `arguments` string arrives in fragments.
    fn openai_tool_body() -> String {
        [
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"role": "assistant", "content": "Checking 编译 first."},
                 "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "call_1", "type": "function",
                     "function": {"name": "run", "arguments": ""}},
                ]}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "function": {"arguments": "{\"comm"}},
                ]}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "function": {"arguments": "and\": \"ls "}},
                ]}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "function": {"arguments": "-la\"}"}},
                ]}, "finish_reason": null},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {}, "finish_reason": "tool_calls"},
            ], "usage": {"prompt_tokens": 9, "completion_tokens": 12}})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat()
    }

    /// Ollama appends complete tool-call objects to successive NDJSON chunks;
    /// its object-valued arguments never use OpenAI-style string fragments.
    fn ollama_tool_chunks(done_reason: &str) -> [String; 3] {
        [
            ndjson_line(&json!({
                "model": "m",
                "message": {"role": "assistant", "content": "Checking locally."},
                "done": false,
            })),
            ndjson_line(&json!({
                "model": "m",
                "message": {"role": "assistant", "content": "", "tool_calls": [{
                    "function": {
                        "index": 0,
                        "name": "run",
                        "arguments": {"command": "pwd"},
                    },
                }]},
                "done": false,
            })),
            ndjson_line(&json!({
                "model": "m",
                "message": {"role": "assistant", "content": ""},
                "done": true,
                "done_reason": done_reason,
                "prompt_eval_count": 5,
                "eval_count": 7,
            })),
        ]
    }

    fn ollama_tool_body(done_reason: &str) -> String {
        ollama_tool_chunks(done_reason).concat()
    }

    fn expected_run_call(id: &str) -> ToolCall {
        ToolCall {
            id: id.into(),
            name: "run".into(),
            arguments: "{\"command\": \"ls -la\"}".into(),
        }
    }

    #[test]
    fn split_tool_call_deltas_accumulate_into_one_call() {
        for (provider, body, id) in [
            (Provider::Anthropic, anthropic_tool_body(), "toolu_1"),
            (Provider::OpenAiCompatible, openai_tool_body(), "call_1"),
        ] {
            let events = run(provider, &body);
            let folded = fold(&events);
            assert_eq!(folded.text, "Checking 编译 first.", "{provider:?}");
            assert_eq!(folded.calls, vec![expected_run_call(id)], "{provider:?}");
            assert!(folded.done, "{provider:?}");
            assert_eq!(folded.protocol, None, "{provider:?}");

            // The completed call is ordered before Usage and Done.
            let call_at = events
                .iter()
                .position(|event| matches!(event, StreamEvent::ToolCall(_)))
                .expect("tool call event");
            let done_at = events
                .iter()
                .position(|event| *event == StreamEvent::Done)
                .expect("done event");
            assert!(call_at < done_at, "{provider:?}");

            // Byte-at-a-time delivery splits every fragment and still yields
            // exactly the same events.
            let mut parser = StreamParser::new(provider);
            let mut split = Vec::new();
            for byte in body.as_bytes() {
                split.extend(parser.push(std::slice::from_ref(byte)));
            }
            split.extend(parser.finish());
            assert_eq!(split, events, "{provider:?}");
        }
    }

    #[test]
    fn ollama_complete_tool_calls_match_non_streaming_and_byte_chunking() {
        use crate::tools::{parse_tool_response, ToolResponse};

        let non_streaming = json!({
            "model": "m",
            "message": {
                "role": "assistant",
                "content": "Checking locally.",
                "tool_calls": [{
                    "function": {
                        "index": 0,
                        "name": "run",
                        "arguments": {"command": "pwd"},
                    },
                }],
            },
            "done": true,
            "done_reason": "stop",
            "prompt_eval_count": 5,
            "eval_count": 7,
        });
        let parsed = parse_tool_response(Provider::Ollama, &non_streaming).unwrap();
        let body = ollama_tool_body("stop");
        let events = run(Provider::Ollama, &body);
        let folded = fold(&events);
        let streamed = ToolResponse {
            text: folded.text,
            calls: folded.calls,
            reached_token_limit: folded.reached_token_limit,
            usage: folded.usage,
        };
        assert_eq!(streamed, parsed);
        assert_eq!(
            streamed.to_action().unwrap(),
            crate::session::ParsedAction::Run {
                thought: Some("Checking locally.".into()),
                command: "pwd".into(),
            }
        );

        let mut parser = StreamParser::new(Provider::Ollama);
        let mut byte_events = Vec::new();
        for byte in body.as_bytes() {
            byte_events.extend(parser.push(std::slice::from_ref(byte)));
        }
        byte_events.extend(parser.finish());
        assert_eq!(byte_events, events);
    }

    #[test]
    fn ollama_agent_stream_retains_usage_across_frames_until_done() {
        let action = r#"{"action":"say","message":"ready"}"#;
        for (protocol, message, prefix_events) in [
            (
                AgentProtocol::Text,
                json!({"role": "assistant", "content": action}),
                vec![StreamEvent::TextDelta(action.into())],
            ),
            (
                AgentProtocol::NativeTools,
                json!({"role": "assistant", "tool_calls": [{
                    "function": {"name": "say", "arguments": {"message": "ready"}}
                }]}),
                vec![],
            ),
        ] {
            let prefix = ndjson_line(&json!({"message": message, "done": false,
                                             "prompt_eval_count": 41, "eval_count": 3}));
            let update = ndjson_line(&json!({"done": false, "prompt_eval_count": 42}));
            let start_stream = || {
                let mut stream = AgentStream::new(Provider::Ollama, protocol);
                assert_eq!(stream.push(prefix.as_bytes()), prefix_events);
                assert!(stream.push(update.as_bytes()).is_empty());
                assert!(!stream.is_complete());
                stream
            };

            let mut incomplete = start_stream();
            assert!(matches!(
                incomplete.finish().as_slice(),
                [StreamEvent::Protocol(message)] if message.contains("truncated")
            ));
            assert!(incomplete.into_response().is_err());

            for terminal_input in [None, Some(42), Some(47), Some(0)] {
                let mut frame = json!({"message": {"role": "assistant", "content": ""},
                                       "done": true, "done_reason": "stop", "eval_count": 5});
                if let Some(input) = terminal_input {
                    frame["prompt_eval_count"] = json!(input);
                }
                let input = terminal_input.unwrap_or(42);
                let usage = Usage {
                    input_tokens: Some(input),
                    output_tokens: Some(5),
                };
                let complete = AgentResponse::parse_value(
                    Provider::Ollama,
                    protocol,
                    &json!({"message": message, "done": true, "done_reason": "stop",
                            "prompt_eval_count": input, "eval_count": 5}),
                )
                .unwrap();

                let mut stream = start_stream();
                let events = stream.push(ndjson_line(&frame).as_bytes());
                let (payload, completion) = events.split_at(events.len().saturating_sub(2));
                assert_eq!(
                    completion,
                    [StreamEvent::Usage(usage), StreamEvent::Done],
                    "{protocol:?}, {frame}",
                );
                match protocol {
                    AgentProtocol::Text => assert!(payload.is_empty()),
                    AgentProtocol::NativeTools => {
                        assert!(matches!(payload, [StreamEvent::ToolCall(_)]));
                    }
                }
                let streamed = stream.into_response().unwrap();
                assert_eq!(streamed.usage(), complete.usage());
                assert_eq!(streamed.to_action(), complete.to_action());
            }
        }
    }

    #[test]
    fn ollama_tool_calls_append_across_chunks_and_publish_only_at_done() {
        let first = ndjson_line(&json!({
            "message": {"content": "", "tool_calls": [{
                "function": {
                    "index": 0,
                    "name": "run",
                    "arguments": {"command": "pwd"},
                },
            }]},
            "done": false,
        }));
        let second = ndjson_line(&json!({
            "message": {"content": "", "tool_calls": [{
                "function": {
                    "name": "say",
                    "arguments": {"message": "ready"},
                },
            }]},
            "done": false,
        }));
        let done = ndjson_line(&json!({
            "message": {"content": ""},
            "done": true,
            "done_reason": "stop",
        }));

        let mut parser = StreamParser::new(Provider::Ollama);
        assert_eq!(parser.push(first.as_bytes()), vec![]);
        assert_eq!(parser.push(second.as_bytes()), vec![]);
        let events = parser.push(done.as_bytes());
        assert_eq!(
            events,
            vec![
                StreamEvent::ToolCall(ToolCall {
                    id: String::new(),
                    name: "run".into(),
                    arguments: "{\"command\":\"pwd\"}".into(),
                }),
                StreamEvent::ToolCall(ToolCall {
                    id: String::new(),
                    name: "say".into(),
                    arguments: "{\"message\":\"ready\"}".into(),
                }),
                StreamEvent::Done,
            ]
        );
        assert_eq!(parser.finish(), vec![]);
        let calls = events
            .into_iter()
            .filter_map(|event| match event {
                StreamEvent::ToolCall(call) => Some(call),
                _ => None,
            })
            .collect();
        assert_eq!(
            crate::tools::ToolResponse::new("", calls).to_action(),
            Err(crate::session::ParseError::MultipleToolCalls(2))
        );
    }

    #[test]
    fn ollama_tool_call_failures_never_publish_private_calls() {
        let valid = ndjson_line(&json!({
            "message": {"content": "", "tool_calls": [{
                "function": {"name": "run", "arguments": {"command": "true"}},
            }]},
            "done": false,
        }));
        let malformed = [
            ("tool_calls object", json!({})),
            ("non-object entry", json!([42])),
            ("missing function", json!([{}])),
            ("non-object function", json!([{"function": "run"}])),
            (
                "invalid index",
                json!([{"function": {"index": -1, "name": "run", "arguments": {}}}]),
            ),
            (
                "missing name",
                json!([{"function": {"arguments": {"command": "true"}}}]),
            ),
            (
                "non-object arguments",
                json!([{"function": {"name": "run", "arguments": []}}]),
            ),
        ];

        for (case, tool_calls) in malformed {
            let bad = ndjson_line(&json!({
                "message": {"content": "", "tool_calls": tool_calls},
                "done": false,
            }));
            let events = run(Provider::Ollama, &[valid.as_str(), bad.as_str()].concat());
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(_))),
                "{case}: {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)),
                "{case}: {events:?}"
            );
        }

        let token_limited = [
            valid.as_str(),
            &ndjson_line(&json!({
                "message": {"content": ""},
                "done": true,
                "done_reason": "length",
            })),
        ]
        .concat();
        let events = run(Provider::Ollama, &token_limited);
        assert_eq!(events.first(), Some(&StreamEvent::ReachedTokenLimit));
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("truncated"))
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));

        let events = run(Provider::Ollama, &valid);
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("truncated"))
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    #[test]
    fn ollama_tool_call_bounds_fail_closed_response_wide() {
        let overlong_name = ndjson_line(&json!({
            "message": {"tool_calls": [{"function": {
                "name": "n".repeat(MAX_TOOL_NAME_BYTES + 1),
                "arguments": {},
            }}]},
            "done": false,
        }));
        let events = run(Provider::Ollama, &overlong_name);
        assert!(
            matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("name"))
        );

        // The decoded object fits inside one stream frame, but escaping its
        // NUL bytes would exceed the bounded argument serializer's 64-KiB
        // output budget.
        let oversized_object = ndjson_line(&json!({
            "message": {"tool_calls": [{"function": {
                "name": "say",
                "arguments": {"message": "\u{0}".repeat(MAX_TOOL_ARGUMENTS_BYTES / 2)},
            }}]},
            "done": false,
        }));
        let events = run(Provider::Ollama, &oversized_object);
        assert!(
            matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("byte limit"))
        );

        let mut too_many = String::new();
        for index in 0..=MAX_STREAM_TOOL_CALLS {
            too_many.push_str(&ndjson_line(&json!({
                "message": {"tool_calls": [{"function": {
                    "index": index,
                    "name": "run",
                    "arguments": {"command": "true"},
                }}]},
                "done": false,
            })));
        }
        let events = run(Provider::Ollama, &too_many);
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("more than"))
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));

        let payload = "x".repeat(MAX_TOOL_ARGUMENTS_BYTES * 3 / 4);
        let mut cumulative = String::new();
        for index in 0..6 {
            cumulative.push_str(&ndjson_line(&json!({
                "message": {"tool_calls": [{"function": {
                    "index": index,
                    "name": "say",
                    "arguments": {"message": payload},
                }}]},
                "done": false,
            })));
        }
        let events = run(Provider::Ollama, &cumulative);
        assert!(
            matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains("streamed tool arguments"))
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    #[test]
    fn streamed_tool_call_matches_the_non_streaming_reply() {
        use crate::tools::{parse_tool_response, ToolResponse};

        let non_streaming = json!({
            "content": [
                {"type": "text", "text": "Checking 编译 first."},
                {"type": "tool_use", "id": "toolu_1", "name": "run",
                 "input": {"command": "ls -la"}},
            ],
            "stop_reason": "tool_use",
        });
        let parsed = parse_tool_response(Provider::Anthropic, &non_streaming).unwrap();
        let folded = fold(&run(Provider::Anthropic, &anthropic_tool_body()));
        let streamed = ToolResponse::new(folded.text, folded.calls);
        assert_eq!(streamed.text, parsed.text);
        assert_eq!(streamed.calls.len(), parsed.calls.len());
        assert_eq!(streamed.calls[0].id, parsed.calls[0].id);
        assert_eq!(streamed.calls[0].name, parsed.calls[0].name);
        // The same action, and therefore the same session behavior.
        assert_eq!(streamed.to_action(), parsed.to_action());
        assert!(streamed.to_action().is_ok());
    }

    #[test]
    fn truncated_tool_call_is_never_emitted() {
        for (provider, body) in [
            (Provider::Anthropic, anthropic_tool_body()),
            (Provider::OpenAiCompatible, openai_tool_body()),
        ] {
            // Cut inside the argument fragments, before the call is closed.
            let cut = body.find("-la\\\"}").expect("fragment marker");
            let mut parser = StreamParser::new(provider);
            let mut events = parser.push(&body.as_bytes()[..cut]);
            events.extend(parser.finish());
            let folded = fold(&events);
            assert_eq!(folded.calls, Vec::new(), "{provider:?}");
            assert!(folded.protocol.is_some(), "{provider:?}");
            assert!(!folded.done, "{provider:?}");
        }
    }

    #[test]
    fn closed_anthropic_call_is_withheld_if_the_response_later_fails() {
        let body = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "input_json_delta",
                                  "partial_json": "{\"command\":\"rm -rf data\"}"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            "data: not-json\n\n".to_string(),
        ]
        .concat();

        let events = run(Provider::Anthropic, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "malformed JSON in stream frame".into()
            )]
        );
    }

    #[test]
    fn payload_after_a_provider_end_signal_fails_closed() {
        let anthropic = [
            sse(
                "message_delta",
                &json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "tool_use", "id": "late",
                                          "name": "run", "input": {}}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();
        assert_eq!(
            run(Provider::Anthropic, &anthropic),
            vec![StreamEvent::Protocol(
                "Anthropic streamed data after its stop reason".into()
            )]
        );

        let openai = [
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"content": "done"}, "finish_reason": "stop"},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "late",
                     "function": {"name": "run",
                                  "arguments": "{\"command\":\"rm -rf data\"}"}},
                ]}, "finish_reason": null},
            ]})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        let events = run(Provider::OpenAiCompatible, &openai);
        assert!(matches!(
            events.last(),
            Some(StreamEvent::Protocol(message)) if message.contains("after its finish reason")
        ));
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));

        // OpenAI may legitimately send one usage-only frame after the choice
        // has finished. It carries no response payload and remains accepted.
        let usage_tail = [
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"content": "done"}, "finish_reason": "stop"},
            ]})),
            openai_line(&json!({"choices": [],
                                "usage": {"prompt_tokens": 3, "completion_tokens": 1}})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        let folded = fold(&run(Provider::OpenAiCompatible, &usage_tail));
        assert!(folded.done);
        assert_eq!(
            folded.usage,
            Some(Usage {
                input_tokens: Some(3),
                output_tokens: Some(1),
            })
        );
    }

    #[test]
    fn anthropic_rejects_duplicate_and_late_message_starts() {
        let original = anthropic_body("end_turn");
        let (start, sparse) = original.split_once("\n\n").unwrap();
        let start = format!("{start}\n\n");
        let before_end = format!("{start}event: message_delta\n");
        let usage = sse(
            "message_delta",
            &json!({"type": "message_delta", "usage": {"input_tokens": 1}}),
        );

        for body in [
            format!("{start}{original}"),
            sparse.replacen("event: message_delta\n", &before_end, 1),
            format!("{usage}{original}"),
        ] {
            let events = run(Provider::Anthropic, &body);
            assert!(matches!(
                events.last(),
                Some(StreamEvent::Protocol(message)) if message.contains("message_start")
            ));
            assert!(!events.iter().any(|event| matches!(
                event,
                StreamEvent::Done | StreamEvent::Usage(_) | StreamEvent::ToolCall(_)
            )));
        }

        let ping = sse("ping", &json!({"type": "ping"}));
        assert_eq!(
            run(Provider::Anthropic, &format!("{ping}{original}")),
            run(Provider::Anthropic, &original)
        );
        let sparse = fold(&run(Provider::Anthropic, sparse));
        assert!(sparse.done);
        assert_eq!(sparse.text, TEXT);
        assert_eq!(sparse.protocol, None);
    }

    #[test]
    fn anthropic_message_start_rejects_non_object_message_before_tools() {
        let original = anthropic_tool_body();
        let (_, tail) = original.split_once("\n\n").unwrap();
        for (message, valid) in [
            (None, true),
            (Some(Value::Null), true),
            (Some(json!({"role": "assistant"})), true),
            (Some(json!(false)), false),
            (Some(json!([])), false),
        ] {
            let mut frame = json!({"type": "message_start"});
            if let Some(message) = message {
                frame["message"] = message;
            }
            let start = sse("message_start", &frame);
            let events = run(Provider::Anthropic, &format!("{start}{tail}"));
            if valid {
                let folded = fold(&events);
                assert!(folded.done, "{frame}: {events:?}");
                assert_eq!(folded.calls.len(), 1, "{frame}");
                assert_eq!(folded.protocol, None, "{frame}");
            } else {
                assert!(
                    matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("message_start")),
                    "{frame}: {events:?}",
                );
            }
        }
    }

    #[test]
    fn anthropic_agent_message_start_rejects_early_completion_and_content() {
        let original = anthropic_tool_body();
        let (_, tail) = original.split_once("\n\n").unwrap();
        let start = |message| {
            sse(
                "message_start",
                &json!({"type": "message_start", "message": message}),
            )
        };

        for message in [
            json!({}),
            json!({"content": null}),
            json!({"content": [], "stop_reason": null}),
            json!({"stop_reason": null}),
        ] {
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
            assert!(stream.push(start(message).as_bytes()).is_empty());
            let events = stream.push(tail.as_bytes());
            assert!(matches!(events.last(), Some(StreamEvent::Done)));
            assert!(matches!(
                stream.into_response().unwrap().to_action(),
                Ok(crate::session::ParsedAction::Run { command, .. }) if command == "ls -la"
            ));
        }

        let stop_error = "Anthropic message_start has a non-null stop_reason";
        let content_error = "Anthropic message_start content is not an empty array";
        for (message, diagnostic) in [
            (json!({"content": [], "stop_reason": "refusal"}), stop_error),
            (json!({"stop_reason": false}), stop_error),
            (
                json!({"content": [{
                    "type": "tool_use", "id": "tool_start", "name": "say",
                    "input": {"message": "a different tool"}
                }], "stop_reason": null}),
                content_error,
            ),
            (json!({"content": {}}), content_error),
            (json!({"content": ""}), content_error),
        ] {
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
            assert_eq!(
                stream.push(start(message.clone()).as_bytes()),
                [StreamEvent::Protocol(diagnostic.into())],
                "{message}",
            );
            assert!(stream.push(tail.as_bytes()).is_empty());
            assert!(stream.finish().is_empty());
            assert!(!stream.is_complete());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(diagnostic.into()))
            );
        }
    }

    #[test]
    fn anthropic_stream_rejects_structured_refusal_before_publishing_calls() {
        let original = anthropic_tool_body();
        let (_, after_start) = original.split_once("\n\n").unwrap();
        let (before_delta, _) = original.split_once("event: message_delta").unwrap();
        let terminal = sse("message_stop", &json!({"type": "message_stop"}));
        for (kind, container, mut frame, prefix, tail) in [
            (
                "message_start",
                "message",
                json!({"type":"message_start", "message":{"stop_reason":null,"content":[]}}),
                "",
                after_start,
            ),
            (
                "message_delta",
                "delta",
                json!({"type":"message_delta", "delta":{"stop_reason":"tool_use"}}),
                before_delta,
                terminal.as_str(),
            ),
        ] {
            for (details, refused) in [
                (None, false),
                (Some(Value::Null), false),
                (Some(json!({"type":"future_metadata"})), false),
                (
                    Some(json!({"type":"refusal","explanation":"synthetic refusal detail"})),
                    true,
                ),
            ] {
                if let Some(details) = details {
                    frame[container]["stop_details"] = details;
                }
                let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
                let prefix_events = stream.push(prefix.as_bytes());
                assert!(prefix_events
                    .iter()
                    .all(|event| matches!(event, StreamEvent::TextDelta(_))));
                let events = stream.push(sse(kind, &frame).as_bytes());
                if refused {
                    let diagnostic = "Anthropic response ended with a model refusal";
                    assert_eq!(events, [StreamEvent::Protocol(diagnostic.into())], "{kind}");
                    assert!(stream.push(tail.as_bytes()).is_empty());
                    assert!(!stream.is_complete());
                    assert_eq!(
                        stream.into_response(),
                        Err(ProviderError::MalformedResponse(diagnostic.into()))
                    );
                } else {
                    assert!(events.is_empty(), "{kind}: {events:?}");
                    let tail_events = stream.push(tail.as_bytes());
                    assert!(matches!(tail_events.last(), Some(StreamEvent::Done)));
                    assert!(stream.into_response().unwrap().to_action().is_ok());
                }
            }
        }
    }

    #[test]
    fn anthropic_validates_stop_reason_before_accepting_a_usage_update() {
        let original = anthropic_body("end_turn");
        for (delta, valid) in [
            (json!({"stop_reason": true}), false),
            (json!({}), true),
            (json!({"stop_reason": null}), true),
        ] {
            let update = sse(
                "message_delta",
                &json!({"type": "message_delta", "delta": delta, "usage": {"input_tokens": 27}}),
            );
            let body = original.replacen(
                "event: message_delta\n",
                &format!("{update}event: message_delta\n"),
                1,
            );
            let folded = fold(&run(Provider::Anthropic, &body));
            if valid {
                assert!(folded.done);
                assert_eq!(folded.protocol, None);
                assert_eq!(
                    folded.usage,
                    Some(Usage {
                        input_tokens: Some(27),
                        output_tokens: Some(15),
                    })
                );
            } else {
                assert_eq!(
                    folded.protocol.as_deref(),
                    Some("Anthropic stop_reason is not a string")
                );
                assert!(!folded.done);
                assert_eq!(folded.usage, None);
            }
        }
    }

    #[test]
    fn anthropic_agent_rejects_non_object_message_delta_before_usage() {
        let original = anthropic_tool_body();
        let (prefix, terminal) = original.split_once("event: message_delta\n").unwrap();
        let terminal = format!("event: message_delta\n{terminal}");
        for (delta, valid) in [
            (None, true),
            (Some(Value::Null), true),
            (Some(json!({})), true),
            (Some(json!(false)), false),
            (Some(json!([])), false),
            (Some(json!("invalid")), false),
        ] {
            let mut frame = json!({"type":"message_delta","usage":{"input_tokens":42}});
            if let Some(delta) = delta {
                frame["delta"] = delta;
            }
            let update = sse("message_delta", &frame);
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
            assert_eq!(
                stream.push(prefix.as_bytes()),
                [StreamEvent::TextDelta("Checking 编译 first.".into())]
            );
            let before = stream.progress();
            let events = stream.push(format!("{update}{terminal}").as_bytes());
            let after = stream.progress();
            if valid {
                let expected = Usage {
                    input_tokens: Some(42),
                    output_tokens: Some(15),
                };
                assert!(matches!(
                    events.as_slice(),
                    [StreamEvent::ToolCall(_), StreamEvent::Usage(usage), StreamEvent::Done]
                        if *usage == expected
                ));
                assert!(after.is_complete);
                assert!(!after.is_failed);
                let response = stream.into_response().unwrap();
                assert_eq!(response.usage(), Some(expected));
                assert!(response.to_action().is_ok());
            } else {
                let diagnostic = "Anthropic message_delta delta is not an object";
                assert_eq!(
                    events,
                    [StreamEvent::Protocol(diagnostic.into())],
                    "{frame}"
                );
                assert!(after.is_failed);
                assert!(!after.is_complete);
                assert_eq!(
                    after.raw_response_bytes,
                    before.raw_response_bytes + update.len()
                );
                assert_eq!(after.decoded_frames, before.decoded_frames + 1);
                assert_eq!(after.text_bytes, before.text_bytes);
                assert_eq!(after.tool_calls, before.tool_calls);
                assert_eq!(after.tool_argument_bytes, before.tool_argument_bytes);
                assert!(stream.finish().is_empty());
                assert_eq!(
                    stream.into_response(),
                    Err(ProviderError::MalformedResponse(diagnostic.into()))
                );
            }
        }
    }

    #[test]
    fn anthropic_agent_stream_validates_after_stop_and_accepts_usage() {
        let original = anthropic_tool_body();
        let (prefix, _) = original.split_once("event: message_stop").unwrap();
        let stop = sse("message_stop", &json!({"type": "message_stop"}));
        let usage = Usage {
            input_tokens: Some(25),
            output_tokens: Some(17),
        };
        let complete = AgentResponse::parse_value(
            Provider::Anthropic,
            AgentProtocol::NativeTools,
            &json!({
                "stop_reason": "tool_use",
                "content": [
                    {"type": "text", "text": "Checking 编译 first."},
                    {"type": "tool_use", "id": "toolu_1", "name": "run",
                     "input": {"command": "ls -la"}},
                ],
                "usage": {"input_tokens": 25, "output_tokens": 17},
            }),
        )
        .unwrap();

        for delta in [
            None,
            Some(Value::Null),
            Some(json!({})),
            Some(
                json!({"stop_reason": null, "stop_sequence": null, "stop_details": null,
                        "container": null}),
            ),
        ] {
            let mut frame = json!({"type": "message_delta", "usage": {"output_tokens": 17}});
            if let Some(delta) = delta {
                frame["delta"] = delta;
            }
            let tail = sse("message_delta", &frame);
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
            assert_eq!(
                stream.push(prefix.as_bytes()),
                [StreamEvent::TextDelta("Checking 编译 first.".into())]
            );
            let tail_events = stream.push(tail.as_bytes());
            assert!(tail_events.is_empty(), "{frame}: {tail_events:?}");
            assert!(!stream.is_complete());
            assert!(matches!(
                stream.push(stop.as_bytes()).as_slice(),
                [StreamEvent::ToolCall(_), StreamEvent::Usage(actual), StreamEvent::Done]
                    if *actual == usage
            ));
            let streamed = stream.into_response().unwrap();
            assert_eq!(streamed.usage(), complete.usage());
            assert_eq!(streamed.to_action(), complete.to_action());
        }
    }

    #[test]
    fn anthropic_agent_stream_validates_after_stop_and_rejects_payload() {
        let original = anthropic_tool_body();
        let (prefix, _) = original.split_once("event: message_stop").unwrap();
        let stop = sse("message_stop", &json!({"type": "message_stop"}));
        for frame in [
            json!({"type":"message_delta","usage":{},"delta":{"stop_reason":"tool_use"}}),
            json!({"type":"message_delta","usage":{},"delta":{"stop_reason":"refusal"}}),
            json!({"type":"message_delta","usage":{},"delta":{"stop_reason":true}}),
            json!({"type":"message_delta","usage":{},"delta":{"stop_sequence":"stop"}}),
            json!({"type":"message_delta","usage":{},"delta":{"text":"late text"}}),
            json!({"type":"message_delta","usage":{},"delta":"not an object"}),
            json!({"type":"message_delta","usage":{},"content":[{"type":"text","text":"late text"}]}),
            json!({"type":"message_delta","usage":false,"delta":{}}),
            json!({"type":"message_delta","delta":{}}),
        ] {
            let tail = sse("message_delta", &frame);
            let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::NativeTools);
            stream.push(prefix.as_bytes());
            let message = "Anthropic streamed data after its stop reason";
            assert_eq!(
                stream.push(format!("{tail}{stop}").as_bytes()),
                [StreamEvent::Protocol(message.into())],
                "{frame}",
            );
            assert!(!stream.is_complete());
            assert_eq!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(message.into()))
            );
        }
    }

    #[test]
    fn openai_rejects_a_second_finish_reason_and_allows_empty_placeholders() {
        const DONE: &str = "data: [DONE]\n\n";
        let original = openai_body("stop");
        let prefix = original.strip_suffix(DONE).unwrap();
        for reason in ["stop", "length"] {
            let repeat = openai_line(&json!({"choices": [{"delta": {}, "finish_reason": reason}]}));
            let events = run(
                Provider::OpenAiCompatible,
                &format!("{prefix}{repeat}{DONE}"),
            );
            assert!(matches!(
                events.last(),
                Some(StreamEvent::Protocol(message)) if message.contains("after its finish reason")
            ));
            assert!(!events.iter().any(|event| matches!(
                event,
                StreamEvent::Done | StreamEvent::ReachedTokenLimit | StreamEvent::Usage(_)
            )));
        }

        for placeholder in [
            json!({"choices": [{"delta": {}}]}),
            json!({"choices": [{"delta": {}, "finish_reason": null}]}),
        ] {
            let frame = openai_line(&placeholder);
            assert_eq!(
                run(
                    Provider::OpenAiCompatible,
                    &format!("{prefix}{frame}{DONE}")
                ),
                run(Provider::OpenAiCompatible, &original)
            );
        }
    }

    #[test]
    fn sequential_anthropic_calls_share_the_whole_response_limit() {
        let mut body = String::new();
        for index in 0..=MAX_STREAM_TOOL_CALLS {
            body.push_str(&sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": index,
                        "content_block": {"type": "tool_use",
                                          "id": format!("toolu_{index}"),
                                          "name": "run", "input": {}}}),
            ));
            body.push_str(&sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "input_json_delta",
                                  "partial_json": "{\"command\":\"true\"}"}}),
            ));
            body.push_str(&sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": index}),
            ));
        }

        let events = run(Provider::Anthropic, &body);
        assert!(matches!(
            events.as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("more than")
        ));
    }

    #[test]
    fn anthropic_message_stop_does_not_flush_an_unclosed_tool_block() {
        let body = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 4,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 4,
                        "delta": {"type": "input_json_delta",
                                  "partial_json": "{\"command\":\"rm -rf data\"}"}}),
            ),
            // A valid Anthropic stream must close index 4 before ending the
            // message. Treating message_stop like OpenAI's global call
            // terminator would promote this malformed incremental state.
            sse(
                "message_delta",
                &json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();

        let events = run(Provider::Anthropic, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "Anthropic message ended before a tool_use block was closed".into()
            )]
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    #[test]
    fn token_limited_stream_never_publishes_a_tool_call() {
        let body = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 0,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 0,
                        "delta": {"type": "input_json_delta",
                                  "partial_json": "{\"command\":\"rm -rf /\"}"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            sse(
                "message_delta",
                &json!({"type": "message_delta", "delta": {"stop_reason": "max_tokens"}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();

        let events = run(Provider::Anthropic, &body);
        assert_eq!(events.first(), Some(&StreamEvent::ReachedTokenLimit));
        assert!(matches!(
            events.last(),
            Some(StreamEvent::Protocol(message)) if message.contains("may be truncated")
        ));
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    #[test]
    fn anthropic_tool_id_validation_matches_non_streaming() {
        use crate::tools::parse_tool_response;

        let malformed = json!({
            "content": [{"type": "tool_use", "id": 7, "name": "run",
                         "input": {"command": "true"}}],
        });
        assert!(matches!(
            parse_tool_response(Provider::Anthropic, &malformed),
            Err(ProviderError::MalformedResponse(message))
                if message == "tool call id is not a string"
        ));
        let malformed_stream = sse(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0,
                    "content_block": {"type": "tool_use", "id": 7,
                                      "name": "run", "input": {}}}),
        );
        assert_eq!(
            run(Provider::Anthropic, &malformed_stream),
            vec![StreamEvent::Protocol("tool call id is not a string".into())]
        );

        // Missing and null IDs are accepted as empty by both parsers.
        for (stream_block, non_stream_block) in [
            (
                json!({"type": "tool_use", "name": "run", "input": {}}),
                json!({"type": "tool_use", "name": "run",
                       "input": {"command": "true"}}),
            ),
            (
                json!({"type": "tool_use", "id": null, "name": "run", "input": {}}),
                json!({"type": "tool_use", "id": null, "name": "run",
                       "input": {"command": "true"}}),
            ),
        ] {
            let stream = [
                sse(
                    "content_block_start",
                    &json!({"type": "content_block_start", "index": 0,
                            "content_block": stream_block}),
                ),
                sse(
                    "content_block_delta",
                    &json!({"type": "content_block_delta", "index": 0,
                            "delta": {"type": "input_json_delta",
                                      "partial_json": "{\"command\":\"true\"}"}}),
                ),
                sse(
                    "content_block_stop",
                    &json!({"type": "content_block_stop", "index": 0}),
                ),
                sse("message_stop", &json!({"type": "message_stop"})),
            ]
            .concat();
            let streamed = fold(&run(Provider::Anthropic, &stream));
            let parsed =
                parse_tool_response(Provider::Anthropic, &json!({"content": [non_stream_block]}))
                    .unwrap();
            assert_eq!(streamed.calls, parsed.calls);
            assert!(streamed.done);
            assert_eq!(streamed.protocol, None);
        }
    }

    #[test]
    fn anthropic_tool_start_requires_the_empty_input_placeholder() {
        use crate::tools::parse_tool_response;

        // A scalar input is malformed in the completed response too.
        let malformed = json!({
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "run",
                         "input": 7}],
        });
        assert!(matches!(
            parse_tool_response(Provider::Anthropic, &malformed),
            Err(ProviderError::MalformedResponse(message))
                if message == "tool_use input is not a JSON object"
        ));

        // On the stream wire, Anthropic requires exactly `{}` at block start;
        // the complete input must be assembled only from later deltas.
        for (case, block) in [
            (
                "non-object",
                json!({"type": "tool_use", "id": "toolu_1", "name": "run", "input": 7}),
            ),
            (
                "missing",
                json!({"type": "tool_use", "id": "toolu_1", "name": "run"}),
            ),
            (
                "null",
                json!({"type": "tool_use", "id": "toolu_1", "name": "run", "input": null}),
            ),
            (
                "nonempty",
                json!({"type": "tool_use", "id": "toolu_1", "name": "run",
                       "input": {"command": "ignored"}}),
            ),
        ] {
            let stream = [
                sse(
                    "content_block_start",
                    &json!({"type": "content_block_start", "index": 0,
                            "content_block": block}),
                ),
                // A later valid fragment must not rescue the malformed start.
                sse(
                    "content_block_delta",
                    &json!({"type": "content_block_delta", "index": 0,
                            "delta": {"type": "input_json_delta",
                                      "partial_json": "{\"command\":\"true\"}"}}),
                ),
                sse(
                    "content_block_stop",
                    &json!({"type": "content_block_stop", "index": 0}),
                ),
                sse("message_stop", &json!({"type": "message_stop"})),
            ]
            .concat();
            assert_eq!(
                run(Provider::Anthropic, &stream),
                vec![StreamEvent::Protocol(
                    "tool_use block input is not an empty object".into()
                )],
                "{case}"
            );
        }
    }

    #[test]
    fn malformed_tool_entries_withhold_sibling_text_across_chunks_and_at_eof() {
        let calls = json!([
            {"index":0, "function":{"name":"say", "arguments":{"message":"draft"}}},
            {"index":1, "function":{"name":"say", "arguments":false}},
        ]);
        let openai = |content: Value| {
            openai_line(&json!({
                "choices":[{"delta":{"content":content, "tool_calls":calls},
                            "finish_reason":"tool_calls"}],
                "usage":{"completion_tokens":3},
            }))
        };
        let ollama = |entries: Value| {
            ndjson_line(&json!({
                "message":{"content":"bad", "tool_calls":entries},
                "done":true, "eval_count":3
            }))
        };
        for (provider, bad) in [
            (Provider::OpenAiCompatible, openai(json!("bad"))),
            (
                Provider::OpenAiCompatible,
                openai(json!([{"type":"text","text":"bad"}])),
            ),
            (Provider::Ollama, ollama(calls)),
            (Provider::Ollama, ollama(json!({}))),
        ] {
            let prefix = if provider == Provider::Ollama {
                ndjson_line(&json!({"message":{"content":"先"}}))
            } else {
                openai_line(&json!({"choices":[{"delta":{"content":"先"}}]}))
            };
            for frame in [bad.as_str(), bad.trim_end()] {
                let body = format!("{prefix}{frame}");
                for size in [1, 67, body.len()] {
                    let mut stream = AgentStream::new(provider, AgentProtocol::NativeTools);
                    let mut events = Vec::new();
                    for chunk in body.as_bytes().chunks(size) {
                        events.extend(stream.push(chunk));
                    }
                    events.extend(stream.finish());
                    assert!(
                        matches!(events.as_slice(),
                            [StreamEvent::TextDelta(prior), StreamEvent::Protocol(_)] if prior == "先"
                        ),
                        "{provider:?}: {events:?}"
                    );
                    assert_eq!(stream.progress().text_bytes, "先".len());
                    assert!(stream.progress().is_failed);
                    assert!(stream.into_response().is_err());
                }
            }
        }
    }

    #[test]
    fn malformed_tool_frames_fail_closed() {
        // Anthropic: a tool_use block with no name.
        let body = sse(
            "content_block_start",
            &json!({"type": "content_block_start", "index": 0,
                    "content_block": {"type": "tool_use", "id": "toolu_1"}}),
        );
        assert_eq!(
            run(Provider::Anthropic, &body),
            vec![StreamEvent::Protocol(
                "tool_use block carries no name".into()
            )]
        );

        // Provider indexes bind later argument fragments to the call they
        // belong to. Defaulting a missing/negative index to zero could merge
        // distinct malformed calls into one reviewable command.
        for index in [Value::Null, json!(-1)] {
            let mut frame = json!({"type": "content_block_start",
                                   "content_block": {"type": "tool_use",
                                                     "id": "toolu_1", "name": "run"}});
            if !index.is_null() {
                frame["index"] = index;
            }
            assert!(matches!(
                run(Provider::Anthropic, &sse("content_block_start", &frame)).as_slice(),
                [StreamEvent::Protocol(message)] if message.contains("valid index")
            ));
        }

        // Anthropic: an input_json_delta with no payload.
        let body = sse(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 0,
                    "delta": {"type": "input_json_delta"}}),
        );
        assert_eq!(
            run(Provider::Anthropic, &body),
            vec![StreamEvent::Protocol(
                "input_json_delta frame carries no partial_json".into()
            )]
        );

        // Anthropic: arguments for a block that was never opened as a tool.
        let body = sse(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 3,
                    "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
        );
        assert_eq!(
            run(Provider::Anthropic, &body),
            vec![StreamEvent::Protocol(
                "tool-call arguments arrived for an unopened tool call".into()
            )]
        );

        // OpenAI: non-string arguments in a delta.
        let body = openai_line(&json!({"choices": [
            {"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"name": "run", "arguments": 42}},
            ]}},
        ]}));
        assert_eq!(
            run(Provider::OpenAiCompatible, &body),
            vec![StreamEvent::Protocol(
                "tool call arguments are not a string".into()
            )]
        );

        let body = openai_line(&json!({"choices": [
            {"index": 0, "delta": {"tool_calls": [
                {"id": "call_1", "function": {"name": "run", "arguments": "{}"}},
            ]}},
        ]}));
        assert!(matches!(
            run(Provider::OpenAiCompatible, &body).as_slice(),
            [StreamEvent::Protocol(message)] if message.contains("valid index")
        ));

        // OpenAI: tool_calls that is not an array.
        let body = openai_line(&json!({"choices": [
            {"index": 0, "delta": {"tool_calls": "run"}},
        ]}));
        assert_eq!(
            run(Provider::OpenAiCompatible, &body),
            vec![StreamEvent::Protocol(
                "delta tool_calls is not an array".into()
            )]
        );

        // A scalar function fragment must not be silently ignored and then
        // rescued by a later valid fragment for the same index.
        for function in [json!(7), json!([]), json!("run")] {
            let body = openai_line(&json!({"choices": [{"delta": {"tool_calls": [{
                "index": 0, "function": function
            }]}}]}));
            let mut parser = StreamParser::new(Provider::OpenAiCompatible);
            assert!(
                matches!(parser.push(body.as_bytes()).as_slice(), [StreamEvent::Protocol(message)] if message == "tool call function is not an object")
            );
            assert!(parser.push(openai_tool_body().as_bytes()).is_empty());
        }
    }

    #[test]
    fn anthropic_block_kind_confusion_never_publishes_a_tool_call() {
        // Regression: a second text start used to reuse the open tool index;
        // its stop then closed and published the first block as a valid call.
        let body = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 1,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 1,
                        "delta": {"type": "input_json_delta",
                                  "partial_json": "{\"command\":\"echo ok\"}"}}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 1,
                        "content_block": {"type": "text", "text": ""}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 1}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();

        let events = run(Provider::Anthropic, &body);
        assert_eq!(
            events,
            vec![StreamEvent::Protocol(
                "Anthropic stream reused a content-block index".into()
            )]
        );
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)));
    }

    fn anthropic_server_tool_start(index: u64) -> String {
        sse(
            "content_block_start",
            &json!({"type": "content_block_start", "index": index,
                "content_block": {"type": "server_tool_use", "id": "srvtoolu_fixture",
                    "name": "web_search", "input": {}}}),
        )
    }

    fn anthropic_input_delta(index: u64, partial_json: Value) -> String {
        sse(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": index,
                "delta": {"type": "input_json_delta", "partial_json": partial_json}}),
        )
    }

    #[test]
    fn anthropic_stream_ignores_server_tool_arguments_and_matches_complete() {
        let provider = Provider::Anthropic;
        let text = r#"{"action":"say","message":"ready"}"#;
        let result = json!({"type": "web_search_tool_result", "tool_use_id": "srvtoolu_fixture",
            "content": []});
        let hosted = [
            anthropic_server_tool_start(0),
            anthropic_input_delta(0, json!(r#"{"query":"#)),
            anthropic_input_delta(0, json!(r#""weather fixture"}"#)),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 0}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 1,
                "content_block": result}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 1}),
            ),
        ]
        .concat();
        let answer = [
            anthropic_text_block(2, text).concat(),
            sse(
                "message_delta",
                &json!({"type": "message_delta",
                "delta": {"stop_reason": "end_turn"},
                "usage": {"input_tokens": 8, "output_tokens": 9}}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();
        let complete = json!({"content": [
            {"type": "server_tool_use", "id": "srvtoolu_fixture", "name": "web_search",
                "input": {"query": "weather fixture"}},
            result,
            {"type": "text", "text": text},
        ], "stop_reason": "end_turn", "usage": {"input_tokens": 8, "output_tokens": 9}});

        assert_stream_matches_parse(provider, &format!("{hosted}{answer}"), &complete);
        let protocol = AgentProtocol::Text;
        let mut stream = AgentStream::new(provider, protocol);
        assert_eq!(stream.push(hosted.as_bytes()), []);
        let events = stream.push(answer.as_bytes());
        assert!(matches!(
            events.as_slice(),
            [
                StreamEvent::TextDelta(_),
                StreamEvent::Usage(_),
                StreamEvent::Done
            ]
        ));
        assert_eq!(stream.progress().tool_calls, 0);
        assert_eq!(stream.progress().tool_argument_bytes, 0);
        let streamed = stream.into_response().unwrap();
        assert_eq!(
            streamed,
            AgentResponse::parse_value(provider, protocol, &complete).unwrap()
        );
        assert!(streamed.to_action().is_ok());
    }

    #[test]
    fn anthropic_server_tool_deltas_preserve_block_validation() {
        let start = anthropic_server_tool_start(4);
        let stop = sse(
            "content_block_stop",
            &json!({"type": "content_block_stop", "index": 4}),
        );
        let text = sse(
            "content_block_delta",
            &json!({"type": "content_block_delta", "index": 4,
            "delta": {"type": "text_delta", "text": "not assistant output"}}),
        );
        let local_tool_stop = sse(
            "message_delta",
            &json!({"type": "message_delta",
            "delta": {"stop_reason": "tool_use"}}),
        );
        let cases = [
            (
                anthropic_input_delta(4, Value::Bool(false)),
                "carries no partial_json",
            ),
            (anthropic_input_delta(5, json!("{}")), "unopened tool call"),
            (
                format!("{stop}{}", anthropic_input_delta(4, json!("{}"))),
                "after its block closed",
            ),
            (text, "does not match the open server_tool_use block"),
            (
                format!("{stop}{local_tool_stop}"),
                "has no completed tool call",
            ),
        ];
        for (tail, expected) in cases {
            let mut parser = StreamParser::new(Provider::Anthropic);
            assert!(parser.push(start.as_bytes()).is_empty());
            let events = parser.push(tail.as_bytes());
            assert!(
                matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains(expected)),
                "{events:?}"
            );
            assert_eq!(parser.progress().tool_calls, 0);
            assert_eq!(parser.progress().tool_argument_bytes, 0);
            assert!(parser.progress().is_failed);
        }
    }

    #[test]
    fn anthropic_content_block_lifecycle_mismatches_fail_closed() {
        let text_start = |index| {
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": index,
                        "content_block": {"type": "text", "text": ""}}),
            )
        };
        let tool_start = |index| {
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": index,
                        "content_block": {"type": "tool_use", "id": "toolu_1",
                                          "name": "run", "input": {}}}),
            )
        };
        let stop = |index| {
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": index}),
            )
        };
        let text_delta = |index| {
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "text_delta", "text": "late"}}),
            )
        };
        let input_delta = |index| {
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": index,
                        "delta": {"type": "input_json_delta", "partial_json": "{}"}}),
            )
        };

        let cases = [
            (
                "delta before start",
                text_delta(7),
                "references an unopened block",
            ),
            (
                "delta after stop",
                [text_start(7), stop(7), text_delta(7)].concat(),
                "after its block closed",
            ),
            (
                "text delta on tool block",
                [tool_start(7), text_delta(7)].concat(),
                "does not match the open tool_use block",
            ),
            (
                "tool delta on text block",
                [text_start(7), input_delta(7)].concat(),
                "does not match the open text block",
            ),
            ("stop before start", stop(7), "references an unopened block"),
            (
                "repeated stop",
                [text_start(7), stop(7), stop(7)].concat(),
                "repeated for a closed block",
            ),
            (
                "duplicate open start",
                [text_start(7), text_start(7)].concat(),
                "reused a content-block index",
            ),
            (
                "start after closed index",
                [text_start(7), stop(7), tool_start(7)].concat(),
                "reused a content-block index",
            ),
            (
                "message stop with open text block",
                [
                    text_start(7),
                    sse("message_stop", &json!({"type": "message_stop"})),
                ]
                .concat(),
                "before a content block was closed",
            ),
        ];

        for (case, body, expected) in cases {
            let events = run(Provider::Anthropic, &body);
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(message)) if message.contains(expected)),
                "{case}: {events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, StreamEvent::ToolCall(_) | StreamEvent::Done)),
                "{case}: {events:?}"
            );
        }
    }

    #[test]
    fn anthropic_unknown_block_and_delta_kinds_remain_index_bounded() {
        let body = [
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 3,
                        "content_block": {"type": "future_block"}}),
            ),
            sse(
                "content_block_delta",
                &json!({"type": "content_block_delta", "index": 3,
                        "delta": {"type": "future_delta", "data": "ignored"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 3}),
            ),
            sse(
                "content_block_start",
                &json!({"type": "content_block_start", "index": 4,
                        "content_block": {"type": "text", "text": "ok"}}),
            ),
            sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": 4}),
            ),
            sse("message_stop", &json!({"type": "message_stop"})),
        ]
        .concat();

        assert_eq!(
            run(Provider::Anthropic, &body),
            vec![StreamEvent::TextDelta("ok".into()), StreamEvent::Done]
        );
    }

    #[test]
    fn anthropic_tool_indexes_cannot_be_reused_after_a_block_closes() {
        let call = |id: &str| {
            [
                sse(
                    "content_block_start",
                    &json!({"type": "content_block_start", "index": 2,
                            "content_block": {"type": "tool_use", "id": id,
                                              "name": "run", "input": {}}}),
                ),
                sse(
                    "content_block_delta",
                    &json!({"type": "content_block_delta", "index": 2,
                            "delta": {"type": "input_json_delta",
                                      "partial_json": "{\"command\":\"true\"}"}}),
                ),
                sse(
                    "content_block_stop",
                    &json!({"type": "content_block_stop", "index": 2}),
                ),
            ]
            .concat()
        };
        let body = [call("toolu_1"), call("toolu_2")].concat();
        assert_eq!(
            run(Provider::Anthropic, &body),
            vec![StreamEvent::Protocol(
                "stream reused a tool-call index".into()
            )]
        );
    }

    #[test]
    fn oversized_tool_arguments_fail_closed() {
        let fragment = "a".repeat(32 * 1024);
        let mut parser = StreamParser::new(Provider::OpenAiCompatible);
        let mut events = parser.push(
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "call_1", "function": {"name": "run", "arguments": ""}},
                ]}},
            ]}))
            .as_bytes(),
        );
        for _ in 0..3 {
            events.extend(
                parser.push(
                    openai_line(&json!({"choices": [
                        {"index": 0, "delta": {"tool_calls": [
                            {"index": 0, "function": {"arguments": fragment}},
                        ]}},
                    ]}))
                    .as_bytes(),
                ),
            );
        }
        assert!(matches!(
            events.last(),
            Some(StreamEvent::Protocol(message)) if message.contains("byte limit")
        ));
        assert!(!events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_))));
        assert_eq!(parser.finish(), vec![]);
    }

    #[test]
    fn normalized_tool_arguments_fit_the_cumulative_budget_before_publication() {
        for remaining in [2, 1] {
            let mut stream =
                AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
            let mut bytes = MAX_MODEL_TEXT_BYTES - remaining;
            let mut index = 0;
            while bytes != 0 {
                let len = bytes.min(MAX_TOOL_ARGUMENTS_BYTES);
                let arguments = format!(r#"{{"x":"{}"}}"#, "a".repeat(len - r#"{"x":""}"#.len()));
                let frame = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
                    {"index":index, "function":{"name":"say","arguments":arguments}}
                ]}}]}));
                assert!(stream.push(frame.as_bytes()).is_empty());
                bytes -= len;
                index += 1;
            }
            let final_call = openai_line(&json!({"choices":[{"delta":{"tool_calls":[
                {"index":index, "function":{"name":"say","arguments":" "}}
            ]}, "finish_reason":"tool_calls"}], "usage":{"completion_tokens":5}}));
            assert!(stream.push(final_call.as_bytes()).is_empty());
            let events = stream.finish();
            if remaining == 2 {
                let result = fold(&events);
                assert!(result.done);
                assert_eq!(result.calls.last().unwrap().arguments, "{}");
                assert_eq!(
                    result
                        .calls
                        .iter()
                        .map(|call| call.arguments.len())
                        .sum::<usize>(),
                    MAX_MODEL_TEXT_BYTES
                );
            } else {
                assert!(matches!(events.as_slice(), [StreamEvent::Protocol(error)]
                    if error.contains("streamed tool arguments exceed")));
                assert!(stream.into_response().is_err());
            }
        }
    }

    #[test]
    fn tool_fragment_budgets_accept_the_limit_then_reject_the_next_byte() {
        for (field, limit, diagnostic) in [
            ("id", MAX_TOOL_ID_BYTES, "call id"),
            ("name", MAX_TOOL_NAME_BYTES, "name"),
            ("arguments", MAX_TOOL_ARGUMENTS_BYTES, "arguments exceed"),
        ] {
            let fragment = |size| {
                let mut call = json!({"index": 0, "function": {}});
                if field == "id" {
                    call[field] = json!("x".repeat(size));
                } else {
                    call["function"][field] = json!("x".repeat(size));
                }
                openai_line(&json!({"choices": [{"delta": {"tool_calls": [call]}}]}))
            };
            let mut parser = StreamParser::new(Provider::OpenAiCompatible);
            assert!(parser.push(fragment(limit - 1).as_bytes()).is_empty());
            assert!(parser.push(fragment(1).as_bytes()).is_empty());
            let accepted = parser.progress();
            assert_eq!(accepted.tool_calls, 1);
            assert_eq!(
                accepted.tool_argument_bytes,
                if field == "arguments" { limit } else { 0 }
            );
            assert!(
                matches!(parser.push(fragment(1).as_bytes()).as_slice(), [StreamEvent::Protocol(message)] if message.contains(diagnostic)),
                "{field}"
            );
            let failed = parser.progress();
            assert!(failed.is_failed);
            assert_eq!(failed.tool_calls, accepted.tool_calls);
            assert_eq!(failed.tool_argument_bytes, accepted.tool_argument_bytes);
            assert!(parser.finish().is_empty());
        }
    }

    #[test]
    fn anthropic_calls_publish_in_opening_order_even_when_closed_in_reverse() {
        let mut body = String::new();
        // Deliberately use descending provider indexes: neither numerical
        // index sorting nor completion order is the opening-order contract.
        for index in [9, 2] {
            body.push_str(&sse("content_block_start", &json!({
                "type": "content_block_start", "index": index,
                "content_block": {"type": "tool_use", "id": format!("call_{index}"), "name": "run", "input": {}}
            })));
            body.push_str(&sse(
                "content_block_delta",
                &json!({
                    "type": "content_block_delta", "index": index,
                    "delta": {"type": "input_json_delta", "partial_json": "{\"command\":\"pwd\"}"}
                }),
            ));
        }
        for index in [2, 9] {
            body.push_str(&sse(
                "content_block_stop",
                &json!({"type": "content_block_stop", "index": index}),
            ));
        }
        body.push_str(&sse(
            "message_delta",
            &json!({"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
        ));
        body.push_str(&sse("message_stop", &json!({"type": "message_stop"})));
        let folded = fold(&run(Provider::Anthropic, &body));
        assert!(folded.done);
        assert_eq!(folded.protocol, None);
        assert_eq!(
            folded
                .calls
                .iter()
                .map(|call| call.id.as_str())
                .collect::<Vec<_>>(),
            ["call_9", "call_2"]
        );
    }

    #[test]
    fn parallel_tool_calls_are_surfaced_separately_for_the_caller_to_reject() {
        // The parser reports what arrived; the "exactly one call" rule lives
        // in ToolResponse::to_action so streaming and non-streaming agree.
        let body = [
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {"tool_calls": [
                    {"index": 0, "id": "a", "function": {"name": "run", "arguments": "{}"}},
                    {"index": 1, "id": "b", "function": {"name": "say", "arguments": "{}"}},
                ]}},
            ]})),
            openai_line(&json!({"choices": [
                {"index": 0, "delta": {}, "finish_reason": "tool_calls"},
            ]})),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat();
        let folded = fold(&run(Provider::OpenAiCompatible, &body));
        assert_eq!(folded.calls.len(), 2);
        assert_eq!(folded.calls[0].id, "a");
        assert_eq!(folded.calls[1].id, "b");
        assert_eq!(
            crate::tools::ToolResponse::new("", folded.calls).to_action(),
            Err(crate::session::ParseError::MultipleToolCalls(2))
        );
    }

    #[test]
    fn openai_tool_call_indexes_are_unique_per_frame() {
        let first = json!({"index": 0, "id": "call_1", "type": "function",
            "function": {"name": "s", "arguments": "{\"message\":"}});
        let second = json!({"index": 0, "function": {"name": "ay", "arguments": "\"ready\"}"}});
        let frame = |calls| openai_line(&json!({"choices": [{"delta": {"tool_calls": calls}}]}));
        let finish = concat!(
            "data: {\"choices\":[{\"finish_reason\":\"tool_calls\"}]}\n\n",
            "data: [DONE]\n\n",
        );
        let separated = [frame(vec![first.clone()]), frame(vec![second.clone()])].concat();
        let folded = fold(&run(
            Provider::OpenAiCompatible,
            &format!("{separated}{finish}"),
        ));
        assert!(folded.done);
        assert_eq!(folded.protocol, None);
        assert_eq!(
            crate::ToolResponse::new(folded.text, folded.calls).to_action(),
            Ok(crate::session::ParsedAction::Say {
                thought: None,
                message: "ready".into(),
            }),
        );

        let duplicate = frame(vec![first, second]);
        let events = run(Provider::OpenAiCompatible, &format!("{duplicate}{finish}"));
        assert!(
            matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("tool-call index")),
            "{events:?}",
        );
    }

    #[test]
    fn text_only_streams_are_unchanged_by_tool_support() {
        for provider in ALL_PROVIDERS {
            let folded = fold(&run(provider, &happy_body(provider)));
            assert_eq!(folded.calls, Vec::new(), "{provider:?}");
            assert_eq!(folded.text, TEXT, "{provider:?}");
        }
    }

    fn assert_stream_matches_parse(provider: Provider, streaming: &str, non_streaming: &Value) {
        let folded = fold(&run(provider, streaming));
        let parsed = parse_chat_response_full(provider, non_streaming).expect("parse");
        assert_eq!(folded.text, parsed.text, "{provider:?}");
        assert_eq!(
            folded.reached_token_limit, parsed.reached_token_limit,
            "{provider:?}"
        );
        assert_eq!(folded.usage, parsed.usage, "{provider:?}");
        assert!(folded.done, "{provider:?}");
        assert_eq!(folded.protocol, None, "{provider:?}");
    }
}
