//! Protocol-aware, provider-neutral response handling.
//!
//! [`AgentResponse`] is the common high-level result for non-streaming and
//! streaming agent traffic. It keeps the selected [`AgentProtocol`] attached
//! to the corresponding response shape, so integrations do not need to pair
//! text parsing with [`ChatResponse`] or native-tool parsing with
//! [`ToolResponse`] by hand.
//!
//! [`AgentStream`] folds [`StreamEvent`] values into an [`AgentResponse`].
//! It validates provider completion metadata and the selected protocol before
//! publishing calls or [`StreamEvent::Done`].

use crate::provider::{
    decode_response_value, parse_agent_chat_response, validate_agent_response_envelope,
    ChatResponse, Provider, ProviderError, Usage,
};
use crate::session::{parse_action, ParseError, ParsedAction};
use crate::stream::{StreamEvent, StreamParser, StreamProgress};
use crate::tools::{parse_tool_response, AgentProtocol, ToolCall, ToolResponse};
use serde_json::Value;

const TEXT_RESPONSE_CONTAINED_TOOL_CALLS: &str =
    "text protocol response contained native tool calls";
const STREAM_NOT_COMPLETE: &str = "stream did not reach a completion event";

/// One complete agent response in the wire protocol selected for its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentResponse {
    /// A JSON-in-text protocol response.
    Text(ChatResponse),
    /// A provider-native tool-calling response.
    NativeTools(ToolResponse),
}

impl AgentResponse {
    /// Parse one bounded encoded response according to `protocol`.
    ///
    /// The encoded body is decoded exactly once. The resulting [`Value`] is
    /// then handed to the matching protocol parser, preserving the shared
    /// pre-allocation response-envelope limit.
    pub fn parse_bytes(
        provider: Provider,
        protocol: AgentProtocol,
        body: &[u8],
    ) -> Result<Self, ProviderError> {
        let value = decode_response_value(body)?;
        Self::parse_value(provider, protocol, &value)
    }

    /// Parse an already decoded, trusted or transport-bounded response value
    /// according to `protocol`.
    ///
    /// Text mode explicitly rejects provider-native calls rather than
    /// extracting adjacent prose and silently discarding an action.
    pub fn parse_value(
        provider: Provider,
        protocol: AgentProtocol,
        value: &Value,
    ) -> Result<Self, ProviderError> {
        validate_agent_response_envelope(provider, value)?;
        match protocol {
            AgentProtocol::Text => {
                ensure_text_response_has_no_tool_calls(provider, value)?;
                parse_agent_chat_response(provider, value).map(Self::Text)
            }
            AgentProtocol::NativeTools => {
                let mut response = parse_tool_response(provider, value)?;
                if response.reached_token_limit {
                    response.calls.clear();
                }
                Ok(Self::NativeTools(response))
            }
        }
    }

    /// Resolve this response to the single action consumed by an
    /// [`crate::session::AgentSession`].
    ///
    /// A text response stopped at a provider generation bound is never parsed
    /// as an action, even when its partial text happens to be valid JSON.
    pub fn to_action(&self) -> Result<ParsedAction, ParseError> {
        match self {
            Self::Text(response) => {
                if response.reached_token_limit {
                    return Err(ParseError::TruncatedResponse);
                }
                parse_action(&response.text)
            }
            Self::NativeTools(response) => response.to_action(),
        }
    }

    /// Assistant prose carried by this response.
    pub fn text(&self) -> &str {
        match self {
            Self::Text(response) => &response.text,
            Self::NativeTools(response) => &response.text,
        }
    }

    /// Whether the provider stopped at a generation bound that may have
    /// truncated the reply (an output-token or reported context-window limit).
    pub fn reached_token_limit(&self) -> bool {
        match self {
            Self::Text(response) => response.reached_token_limit,
            Self::NativeTools(response) => response.reached_token_limit,
        }
    }

    /// Provider-reported token usage, when available.
    pub fn usage(&self) -> Option<Usage> {
        match self {
            Self::Text(response) => response.usage,
            Self::NativeTools(response) => response.usage,
        }
    }

    /// Wire protocol this response was decoded with.
    pub fn protocol(&self) -> AgentProtocol {
        match self {
            Self::Text(_) => AgentProtocol::Text,
            Self::NativeTools(_) => AgentProtocol::NativeTools,
        }
    }
}

/// A protocol-aware stream parser and accumulator.
///
/// Render text deltas as they arrive, and call [`Self::into_response`] after
/// observing [`StreamEvent::Done`] to obtain the normalized response.
/// Debug output omits all model content and raw transport data.
pub struct AgentStream {
    parser: StreamParser,
    protocol: AgentProtocol,
    text: String,
    calls: Vec<ToolCall>,
    reached_token_limit: bool,
    usage: Option<Usage>,
    failure: Option<String>,
}

impl std::fmt::Debug for AgentStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentStream")
            .field("parser", &self.parser)
            .finish_non_exhaustive()
    }
}

impl AgentStream {
    /// Start parsing one streaming response for `provider` and `protocol`.
    pub fn new(provider: Provider, protocol: AgentProtocol) -> Self {
        Self {
            parser: StreamParser::for_agent(provider, protocol),
            protocol,
            text: String::new(),
            calls: Vec::new(),
            reached_token_limit: false,
            usage: None,
            failure: None,
        }
    }

    /// Wire protocol selected for this accumulator.
    pub fn protocol(&self) -> AgentProtocol {
        self.protocol
    }

    /// Whether the parser emitted [`StreamEvent::Done`] after validating the
    /// response envelope. Action parsing happens after [`Self::into_response`].
    pub fn is_complete(&self) -> bool {
        self.parser.progress().is_complete
    }

    /// Content-free progress for a UI or transport diagnostic.
    pub fn progress(&self) -> StreamProgress {
        self.parser.progress()
    }

    /// Feed the next raw response-body chunk and return the parser's events.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<StreamEvent> {
        let events = self.parser.push(bytes);
        self.retain_events(&events);
        events
    }

    /// Signal EOF and return the parser's terminal events.
    pub fn finish(&mut self) -> Vec<StreamEvent> {
        let events = self.parser.finish();
        self.retain_events(&events);
        events
    }

    // SessionResponse has no event consumer. Transfer each payload directly
    // into the accumulator, including events emitted only at transport EOF.
    pub(crate) fn push_without_events(&mut self, bytes: &[u8]) {
        for event in self.parser.push(bytes) {
            self.accumulate(event);
        }
    }

    pub(crate) fn finish_without_events(&mut self) {
        for event in self.parser.finish() {
            self.accumulate(event);
        }
    }

    /// Convert a successfully completed stream into its protocol-specific
    /// high-level response.
    ///
    /// A low-level protocol error, a stream that has not emitted
    /// [`StreamEvent::Done`], missing provider completion metadata, or a tool
    /// call observed in text mode is returned as
    /// [`ProviderError::MalformedResponse`]. A normally completed blank text
    /// response returns [`ProviderError::EmptyResponse`]. A provider generation
    /// limit is retained as response metadata even when no text was emitted.
    pub fn into_response(self) -> Result<AgentResponse, ProviderError> {
        if self.protocol == AgentProtocol::Text && self.parser.is_empty_completion() {
            return Err(ProviderError::EmptyResponse);
        }
        if let Some(message) = self.failure {
            return Err(ProviderError::MalformedResponse(message));
        }
        if !self.parser.progress().is_complete {
            return Err(ProviderError::MalformedResponse(
                STREAM_NOT_COMPLETE.to_string(),
            ));
        }
        match self.protocol {
            AgentProtocol::Text => Ok(AgentResponse::Text(ChatResponse {
                text: self.text,
                reached_token_limit: self.reached_token_limit,
                usage: self.usage,
            })),
            AgentProtocol::NativeTools => Ok(AgentResponse::NativeTools(ToolResponse {
                text: self.text,
                calls: self.calls,
                reached_token_limit: self.reached_token_limit,
                usage: self.usage,
            })),
        }
    }

    fn retain_events(&mut self, events: &[StreamEvent]) {
        for event in events {
            // Append borrowed text without allocating a temporary String
            // for every delta on the public event-returning path.
            if let StreamEvent::TextDelta(delta) = event {
                self.text.push_str(delta);
            } else {
                self.accumulate(event.clone());
            }
        }
    }

    fn accumulate(&mut self, event: StreamEvent) {
        match event {
            StreamEvent::TextDelta(delta) if self.text.is_empty() => self.text = delta,
            StreamEvent::TextDelta(delta) => self.text.push_str(&delta),
            StreamEvent::ReachedTokenLimit => self.reached_token_limit = true,
            StreamEvent::ToolCall(call) => self.calls.push(call),
            StreamEvent::Usage(usage) => self.usage = Some(usage),
            StreamEvent::Done => {}
            StreamEvent::Protocol(message) => {
                self.failure.get_or_insert(message);
            }
        }
    }
}

fn ensure_text_response_has_no_tool_calls(
    provider: Provider,
    response: &Value,
) -> Result<(), ProviderError> {
    let has_calls = match provider {
        Provider::Anthropic => response
            .get("content")
            .and_then(Value::as_array)
            .is_some_and(|parts| {
                parts
                    .iter()
                    .any(|part| part.get("type").and_then(Value::as_str) == Some("tool_use"))
            }),
        Provider::OpenAiCompatible => {
            nonempty_tool_calls(response.pointer("/choices/0/message/tool_calls"))?
        }
        Provider::Ollama => nonempty_tool_calls(response.pointer("/message/tool_calls"))?,
    };
    if has_calls {
        return Err(ProviderError::MalformedResponse(
            TEXT_RESPONSE_CONTAINED_TOOL_CALLS.to_string(),
        ));
    }
    Ok(())
}

fn nonempty_tool_calls(value: Option<&Value>) -> Result<bool, ProviderError> {
    match value {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Array(calls)) => Ok(!calls.is_empty()),
        Some(_) => Err(ProviderError::MalformedResponse(
            "native tool_calls field is not an array".to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::parse_chat_response_full;
    use crate::session::ParsedAction;
    use crate::stream::{STREAM_MISSING_COMPLETION_REASON, TEXT_STREAM_CONTAINED_TOOL_CALL};
    use serde_json::json;

    fn usage(input: u64, output: u64) -> Usage {
        Usage {
            input_tokens: Some(input),
            output_tokens: Some(output),
        }
    }

    #[test]
    fn text_bytes_parse_to_an_action_and_expose_metadata() {
        let body = json!({
            "content": [{
                "type": "text",
                "text": "{\"action\":\"say\",\"message\":\"hello\"}",
            }],
            "stop_reason": "end_turn",
            "usage": {"input_tokens": 7, "output_tokens": 9},
        })
        .to_string();

        let response =
            AgentResponse::parse_bytes(Provider::Anthropic, AgentProtocol::Text, body.as_bytes())
                .unwrap();
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Say {
                thought: None,
                message: "hello".into(),
            }
        );
        assert_eq!(
            response.text(),
            "{\"action\":\"say\",\"message\":\"hello\"}"
        );
        assert!(!response.reached_token_limit());
        assert_eq!(response.usage(), Some(usage(7, 9)));
        assert_eq!(response.protocol(), AgentProtocol::Text);
        assert!(matches!(response, AgentResponse::Text(_)));
    }

    #[test]
    fn text_token_limit_precedes_action_parsing() {
        let value = json!({
            "choices": [{
                "message": {"content": "{\"action\":\"done\",\"message\":\"looks complete\"}"},
                "finish_reason": "length",
            }],
            "usage": {"prompt_tokens": 2, "completion_tokens": 3},
        });
        let response =
            AgentResponse::parse_value(Provider::OpenAiCompatible, AgentProtocol::Text, &value)
                .unwrap();

        assert!(response.reached_token_limit());
        assert_eq!(response.usage(), Some(usage(2, 3)));
        assert_eq!(response.to_action(), Err(ParseError::TruncatedResponse));
    }

    #[test]
    fn anthropic_context_window_limit_is_truncated_too() {
        let value = json!({
            "content": [{
                "type": "text",
                "text": "{\"action\":\"run\",\"command\":\"rm -rf important\"}",
            }],
            "stop_reason": "model_context_window_exceeded",
        });
        let response =
            AgentResponse::parse_value(Provider::Anthropic, AgentProtocol::Text, &value).unwrap();

        assert!(response.reached_token_limit());
        assert_eq!(response.to_action(), Err(ParseError::TruncatedResponse));
    }

    #[test]
    fn native_bytes_parse_once_into_a_tool_response() {
        let body = json!({
            "content": [
                {"type": "text", "text": "Inspecting first."},
                {
                    "type": "tool_use",
                    "id": "toolu_1",
                    "name": "run",
                    "input": {"command": "pwd"},
                },
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 11, "output_tokens": 13},
        })
        .to_string();

        let response = AgentResponse::parse_bytes(
            Provider::Anthropic,
            AgentProtocol::NativeTools,
            body.as_bytes(),
        )
        .unwrap();
        assert!(matches!(response, AgentResponse::NativeTools(_)));
        assert_eq!(response.protocol(), AgentProtocol::NativeTools);
        assert_eq!(response.text(), "Inspecting first.");
        assert_eq!(response.usage(), Some(usage(11, 13)));
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Run {
                thought: Some("Inspecting first.".into()),
                command: "pwd".into(),
            }
        );
    }

    #[test]
    fn text_mode_rejects_native_tool_calls_for_every_provider_shape() {
        let fixtures = [
            (
                Provider::Anthropic,
                json!({
                    "content": [
                        {"type": "text", "text": "prose"},
                        {"type": "tool_use", "name": "run", "input": {"command": "pwd"}},
                    ],
                    "stop_reason": "tool_use",
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{"message": {
                        "content": "prose",
                        "tool_calls": [{"function": {"name": "run", "arguments": "{}"}}],
                    }, "finish_reason": "tool_calls"}],
                }),
            ),
            (
                Provider::Ollama,
                json!({
                    "message": {
                        "content": "prose",
                        "tool_calls": [{"function": {"name": "run", "arguments": {}}}],
                    },
                    "done": true,
                    "done_reason": "stop",
                }),
            ),
        ];

        for (provider, value) in fixtures {
            assert!(matches!(
                AgentResponse::parse_value(provider, AgentProtocol::Text, &value),
                Err(ProviderError::MalformedResponse(message))
                    if message == TEXT_RESPONSE_CONTAINED_TOOL_CALLS
            ));
        }
    }

    #[test]
    fn text_mode_accepts_an_explicitly_empty_tool_call_array() {
        let value = json!({
            "choices": [{
                "message": {
                    "content": "{\"action\":\"done\",\"message\":\"ok\"}",
                    "tool_calls": [],
                },
                "finish_reason": "stop",
            }],
        });
        let response =
            AgentResponse::parse_value(Provider::OpenAiCompatible, AgentProtocol::Text, &value)
                .unwrap();
        assert!(matches!(
            response.to_action(),
            Ok(ParsedAction::Done { .. })
        ));
    }

    #[test]
    fn non_streaming_agent_envelopes_fail_closed_before_action_parsing() {
        let valid_looking_action = "{\"action\":\"run\",\"command\":\"rm -rf important\"}";
        let malformed = [
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 0,
                        "message": {"content": valid_looking_action},
                        "finish_reason": "content_filter",
                    }],
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "error": {"message": "request failed"},
                    "choices": [{
                        "index": 0,
                        "message": {"content": valid_looking_action},
                        "finish_reason": "stop",
                    }],
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 0,
                        "message": {
                            "content": valid_looking_action,
                            "refusal": "I cannot complete this request",
                        },
                        "finish_reason": "stop",
                    }],
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 0,
                        "message": {
                            "content": null,
                            "function_call": {"name": "run", "arguments": "{}"},
                        },
                        "finish_reason": "function_call",
                    }],
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 1,
                        "message": {"content": valid_looking_action},
                        "finish_reason": "stop",
                    }],
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [
                        {"message": {"content": valid_looking_action}, "finish_reason": "stop"},
                        {"message": {"content": valid_looking_action}, "finish_reason": "stop"},
                    ],
                }),
            ),
            (
                Provider::Anthropic,
                json!({
                    "content": [{"type": "text", "text": valid_looking_action}],
                    "stop_reason": "pause_turn",
                }),
            ),
            (
                Provider::Anthropic,
                json!({
                    "content": [{"type": "text", "text": valid_looking_action}],
                    "stop_reason": "tool_use",
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 0,
                        "message": {"content": valid_looking_action},
                        "finish_reason": "tool_calls",
                    }],
                }),
            ),
            (
                Provider::Ollama,
                json!({
                    "message": {"content": valid_looking_action},
                    "done": false,
                }),
            ),
            (
                Provider::Ollama,
                json!({
                    "error": "request failed",
                    "message": {"content": valid_looking_action},
                    "done": true,
                    "done_reason": "stop",
                }),
            ),
        ];

        for (provider, value) in malformed {
            assert!(matches!(
                AgentResponse::parse_value(provider, AgentProtocol::Text, &value),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn encoded_response_rejects_ambiguous_duplicate_completion_members() {
        // A last-value-wins decoder would discard `content_filter` and turn
        // this same envelope into a valid-looking command proposal. The
        // byte-oriented response boundary must not choose an interpretation.
        let body = br#"{
            "choices": [{
                "index": 0,
                "message": {
                    "content": "{\"action\":\"run\",\"command\":\"pwd\"}"
                },
                "finish_reason": "content_filter",
                "finish_reason": "stop"
            }]
        }"#;

        assert!(matches!(
            AgentResponse::parse_bytes(
                Provider::OpenAiCompatible,
                AgentProtocol::Text,
                body,
            ),
            Err(ProviderError::MalformedResponse(message))
                if message.contains("duplicate JSON object member")
                    && !message.contains("finish_reason")
        ));
    }

    #[test]
    fn native_completion_reason_must_match_the_tool_payload() {
        let fixtures = [
            (
                Provider::Anthropic,
                json!({
                    "content": [{
                        "type": "tool_use",
                        "id": "toolu_1",
                        "name": "run",
                        "input": {"command": "pwd"},
                    }],
                    "stop_reason": "end_turn",
                }),
            ),
            (
                Provider::OpenAiCompatible,
                json!({
                    "choices": [{
                        "index": 0,
                        "message": {"content": null, "tool_calls": [{
                            "id": "call_1",
                            "type": "function",
                            "function": {"name": "run", "arguments": "{\"command\":\"pwd\"}"},
                        }]},
                        "finish_reason": "stop",
                    }],
                }),
            ),
        ];

        for (provider, value) in fixtures {
            assert!(matches!(
                AgentResponse::parse_value(provider, AgentProtocol::NativeTools, &value),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn openai_complete_rejects_legacy_call_alongside_native_tools() {
        let mut envelope = json!({
            "choices": [{
                "message": {
                    "content": null,
                    "function_call": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "say", "arguments": "{\"message\":\"modern\"}"},
                    }],
                },
                "finish_reason": "tool_calls",
            }],
        });
        let body = envelope.to_string();
        let response = AgentResponse::parse_bytes(
            Provider::OpenAiCompatible,
            AgentProtocol::NativeTools,
            body.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Say {
                thought: None,
                message: "modern".into(),
            }
        );

        envelope["choices"][0]["message"]["function_call"] =
            json!({"name": "say", "arguments": "{\"message\":\"legacy\"}"});
        let body = envelope.to_string();
        assert!(matches!(
            AgentResponse::parse_bytes(
                Provider::OpenAiCompatible,
                AgentProtocol::NativeTools,
                body.as_bytes()
            ),
            Err(ProviderError::MalformedResponse(_))
        ));
    }

    #[test]
    fn openai_complete_rejects_malformed_content_alongside_native_tools() {
        let call = json!({
            "id": "call_1",
            "type": "function",
            "function": {"name": "say", "arguments": "{\"message\":\"ready\"}"},
        });
        let complete = json!({"choices": [{
            "message": {"role": "assistant", "tool_calls": [call]},
            "finish_reason": "tool_calls",
        }]});
        let mut streamed_call = call;
        streamed_call["index"] = json!(0);
        let frame = json!({"choices": [{
            "delta": {"role": "assistant", "tool_calls": [streamed_call]},
            "finish_reason": null,
        }]});
        for (content, expected_text) in [
            (None, Some("")),
            (Some(Value::Null), Some("")),
            (Some(json!("preamble")), Some("preamble")),
            (
                Some(
                    json!([{"type": "text", "text": "first"}, {"type": "text", "text": "second"}]),
                ),
                Some("first\nsecond"),
            ),
            (Some(json!(123)), None),
            (Some(json!(true)), None),
            (Some(json!({"text": "unexpected object"})), None),
        ] {
            let mut complete = complete.clone();
            let mut frame = frame.clone();
            if let Some(content) = content {
                frame["choices"][0]["delta"]["content"] = if content.is_array() {
                    json!(expected_text.unwrap())
                } else {
                    content.clone()
                };
                complete["choices"][0]["message"]["content"] = content;
            }
            let provider = Provider::OpenAiCompatible;
            let protocol = AgentProtocol::NativeTools;
            let response =
                AgentResponse::parse_bytes(provider, protocol, complete.to_string().as_bytes());
            let mut stream = AgentStream::new(provider, protocol);
            let events = stream.push(format!(
                "data: {frame}\n\ndata: {{\"choices\":[{{\"finish_reason\":\"tool_calls\"}}]}}\n\ndata: [DONE]\n\n"
            ).as_bytes());
            if let Some(text) = expected_text {
                let response = response.unwrap();
                assert_eq!(response.text(), text);
                assert_eq!(response, stream.into_response().unwrap());
            } else {
                assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
                assert!(matches!(
                    stream.into_response(),
                    Err(ProviderError::MalformedResponse(_))
                ));
                assert!(
                    matches!(response, Err(ProviderError::MalformedResponse(_))),
                    "{response:?}"
                );
            }
            assert!(parse_tool_response(provider, &complete)
                .unwrap()
                .to_action()
                .is_ok());
        }
    }

    #[test]
    fn openai_complete_validates_optional_response_ids() {
        let provider = Provider::OpenAiCompatible;
        for (id, accepted) in [
            (None, true),
            (Some(Value::Null), true),
            (Some(json!("response-1")), true),
            (Some(json!("é".repeat(128))), true),
            (Some(json!(9)), false),
            (Some(json!("")), false),
            (Some(json!("  ")), false),
            (Some(json!("response\n1")), false),
            (Some(json!(format!("{}x", "é".repeat(128)))), false),
        ] {
            let mut complete = json!({"choices": [{
                "message": {"content": "ready"}, "finish_reason": "stop",
            }]});
            if let Some(id) = id {
                complete["id"] = id;
            }
            let body = complete.to_string();
            for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
                let response = AgentResponse::parse_bytes(provider, protocol, body.as_bytes());
                if accepted {
                    assert_eq!(response.unwrap().text(), "ready");
                } else {
                    assert!(
                        matches!(&response, Err(ProviderError::MalformedResponse(message)) if message.contains("response id")),
                        "{response:?}"
                    );
                }
            }
            assert!(parse_chat_response_full(provider, &complete).is_ok());
            assert!(parse_tool_response(provider, &complete).is_ok());
        }
    }

    #[test]
    fn non_streaming_agent_envelopes_require_completion_metadata() {
        let fixtures = [
            (
                Provider::Anthropic,
                json!({"content": [{"type": "text", "text": "hello"}]}),
            ),
            (
                Provider::OpenAiCompatible,
                json!({"choices": [{"message": {"content": "hello"}}]}),
            ),
            (Provider::Ollama, json!({"message": {"content": "hello"}})),
        ];

        for (provider, value) in fixtures {
            assert!(matches!(
                AgentResponse::parse_value(provider, AgentProtocol::Text, &value),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn complete_agent_responses_validate_explicit_assistant_roles() {
        let action = r#"{"action":"say","message":"hello"}"#;
        for (provider, envelope, message_path) in [
            (
                Provider::Anthropic,
                json!({"content": [{"type": "text", "text": action}], "stop_reason": "end_turn"}),
                "",
            ),
            (
                Provider::OpenAiCompatible,
                json!({"choices": [{"message": {"content": action}, "finish_reason": "stop"}]}),
                "/choices/0/message",
            ),
            (
                Provider::Ollama,
                json!({"message": {"content": action}, "done": true}),
                "/message",
            ),
        ] {
            for (role, accepted) in [
                (None, true),
                (Some(Value::Null), true),
                (Some(json!("assistant")), true),
                (Some(json!("user")), false),
                (Some(json!(true)), false),
            ] {
                let mut envelope = envelope.clone();
                if let Some(role) = role {
                    envelope.pointer_mut(message_path).unwrap()["role"] = role;
                }
                let body = envelope.to_string();
                for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
                    let response = AgentResponse::parse_bytes(provider, protocol, body.as_bytes());
                    if accepted {
                        let response = response.unwrap();
                        if protocol == AgentProtocol::Text {
                            assert!(matches!(response.to_action(), Ok(ParsedAction::Say { .. })));
                        }
                    } else {
                        assert!(
                            matches!(&response, Err(ProviderError::MalformedResponse(message)) if message.contains("role")),
                            "{provider:?} {protocol:?}: {response:?}",
                        );
                    }
                }
                assert!(parse_chat_response_full(provider, &envelope).is_ok());
            }
        }
    }

    fn text_stream_body(finish_reason: &str) -> String {
        let frame = |value: Value| format!("data: {value}\n\n");
        [
            frame(json!({
                "choices": [{
                    "delta": {"content": "{\"action\":\"done\","},
                    "finish_reason": null,
                }],
            })),
            frame(json!({
                "choices": [{
                    "delta": {"content": "\"message\":\"complete\"}"},
                    "finish_reason": null,
                }],
            })),
            frame(json!({
                "choices": [{"delta": {}, "finish_reason": finish_reason}],
                "usage": {"prompt_tokens": 17, "completion_tokens": 19},
            })),
            "data: [DONE]\n\n".to_string(),
        ]
        .concat()
    }

    fn tool_stream_body() -> String {
        concat!(
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"function\":{\"name\":\"run\",\"arguments\":\"{\\\"command\\\":\\\"\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"pwd\\\"}\"}}]},\"finish_reason\":null}]}\n\n",
            "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":23,\"completion_tokens\":29}}\n\n",
            "data: [DONE]\n\n"
        )
        .to_string()
    }

    fn anthropic_tool_stream_body(stop_reason: Option<&str>) -> String {
        let frames = [
            json!({"type": "content_block_start", "index": 0, "content_block": {
                "type": "tool_use", "id": "call_1", "name": "run", "input": {},
            }}),
            json!({"type": "content_block_delta", "index": 0, "delta": {
                "type": "input_json_delta", "partial_json": r#"{"command":"pwd"}"#,
            }}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "message_delta", "delta": {"stop_reason": stop_reason},
                "usage": {"input_tokens": 23, "output_tokens": 29}}),
            json!({"type": "message_stop"}),
        ];
        frames
            .iter()
            .map(|frame| format!("data: {frame}\n\n"))
            .collect()
    }

    #[test]
    fn owned_events_reuse_first_text_and_tool_argument_buffers() {
        let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::NativeTools);
        let text = "a".repeat(32 * 1024);
        let arguments = "b".repeat(crate::tools::MAX_TOOL_ARGUMENTS_BYTES);
        let text_buffer = text.as_ptr();
        let argument_buffer = arguments.as_ptr();
        stream.accumulate(StreamEvent::TextDelta(text));
        stream.accumulate(StreamEvent::ToolCall(ToolCall {
            arguments,
            ..ToolCall::default()
        }));
        assert_eq!(stream.text.as_ptr(), text_buffer);
        assert_eq!(stream.calls[0].arguments.as_ptr(), argument_buffer);
    }

    #[test]
    fn silent_stream_matches_display_events_progress_and_response_even_at_eof() {
        use AgentProtocol::{NativeTools, Text};
        use Provider::{Anthropic, Ollama, OpenAiCompatible};
        let tool_at_eof = tool_stream_body().replace("data: [DONE]\n\n", "");
        let cases = [
            (OpenAiCompatible, Text, text_stream_body("stop")),
            (OpenAiCompatible, Text, text_stream_body("model_length")),
            (OpenAiCompatible, NativeTools, tool_stream_body()),
            (OpenAiCompatible, NativeTools, tool_at_eof.clone()),
            (OpenAiCompatible, NativeTools, tool_at_eof + "data: {bad"),
            (
                Anthropic,
                NativeTools,
                anthropic_tool_stream_body(Some("tool_use")),
            ),
            (Anthropic, NativeTools, anthropic_tool_stream_body(None)),
            (
                Ollama,
                Text,
                r#"{"message":{"content":"编译🙂"},"done":true}"#.into(),
            ),
            (
                Ollama,
                Text,
                r#"{"message":{"content":" "},"done":true}"#.into(),
            ),
        ];
        for (provider, protocol, body) in cases {
            for size in [1, 67, body.len()] {
                let mut parser = StreamParser::for_agent(provider, protocol);
                let mut display = AgentStream::new(provider, protocol);
                let mut silent = AgentStream::new(provider, protocol);
                for chunk in body.as_bytes().chunks(size) {
                    assert_eq!(display.push(chunk), parser.push(chunk));
                    silent.push_without_events(chunk);
                    assert_eq!(silent.progress(), display.progress());
                }
                assert_eq!(display.finish(), parser.finish());
                silent.finish_without_events();
                assert_eq!(silent.progress(), display.progress());
                assert_eq!(silent.into_response(), display.into_response());
            }
        }
    }

    #[test]
    fn stream_returns_low_level_events_unchanged_while_folding_text() {
        let body = text_stream_body("stop");
        let split = body.len() / 2;
        let chunks = [&body.as_bytes()[..split], &body.as_bytes()[split..]];

        let mut direct = StreamParser::new(Provider::OpenAiCompatible);
        let mut expected = Vec::new();
        expected.extend(direct.push(chunks[0]));
        expected.extend(direct.push(chunks[1]));

        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        assert_eq!(stream.protocol(), AgentProtocol::Text);
        assert!(!stream.is_complete());
        let mut actual = Vec::new();
        actual.extend(stream.push(chunks[0]));
        actual.extend(stream.push(chunks[1]));
        assert_eq!(actual, expected);
        assert!(actual.contains(&StreamEvent::Done));
        assert!(stream.is_complete());

        let response = stream.into_response().unwrap();
        assert_eq!(response.usage(), Some(usage(17, 19)));
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Done {
                thought: None,
                message: "complete".into(),
            }
        );
    }

    #[test]
    fn openai_stream_binds_an_explicit_response_id_across_sparse_frames() {
        let data = json!({"choices": [{"delta": {"content":
            r#"{"action":"say","message":"ready"}"#}}], "id": null});
        let body = format!(
            "data: {{\"id\":\"response-1\",\"choices\":[]}}\n\ndata: {data}\n\n\
             data: {{\"id\":\"response-1\",\"choices\":[{{\"finish_reason\":\"stop\"}}]}}\n\n\
             data: {{\"choices\":[],\"usage\":{{\"completion_tokens\":9}}}}\n\ndata: [DONE]\n\n"
        );
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        for chunk in body.as_bytes().chunks(7) {
            stream.push(chunk);
        }
        let response = stream.into_response().unwrap();
        assert_eq!(response.usage().unwrap().output_tokens, Some(9));
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Say {
                thought: None,
                message: "ready".into()
            }
        );
    }

    #[test]
    fn openai_stream_rejects_changed_or_invalid_response_ids_before_emitting_payload() {
        for (id, bind_existing) in [
            (json!("foreign"), true),
            (json!(7), false),
            (json!(""), false),
            (json!("  "), false),
            (json!("response\n1"), false),
            (json!("x".repeat(257)), false),
        ] {
            let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
            let opener = b"data: {\"id\":\"response-1\",\"choices\":[]}\n\n";
            if bind_existing {
                assert!(stream.push(opener).is_empty());
            }
            let frame = json!({"id": id, "choices": [{"delta": {"content":
                r#"{"action":"say","message":"ready"}"#}, "finish_reason": "stop"}]});
            let events = stream.push(format!("data: {frame}\n\ndata: [DONE]\n\n").as_bytes());
            assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
            assert!(matches!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn openai_stream_does_not_publish_tool_calls_after_foreign_usage() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
        let tool = json!({"id": "response-1", "choices": [{"delta": {"tool_calls": [{
            "index": 0, "id": "tool-1", "type": "function",
            "function": {"name": "say", "arguments": "{\"message\":\"ready\"}"}
        }]}}]});
        let end = json!({"id": "response-1", "choices": [{"finish_reason": "tool_calls"}]});
        assert!(stream
            .push(format!("data: {tool}\n\ndata: {end}\n\n").as_bytes())
            .is_empty());
        let events = stream.push(
            b"data: {\"id\":\"foreign\",\"choices\":[],\"usage\":{\"completion_tokens\":9}}\n\ndata: [DONE]\n\n",
        );
        assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
        assert!(matches!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(_))
        ));
    }

    #[test]
    fn anthropic_stream_rejects_errors_before_emitting_content_from_the_same_frame() {
        let start = json!({
            "type": "content_block_start",
            "index": 0,
            "content_block": {
                "type": "text",
                "text": r#"{"action":"say","message":"ready"}"#,
            },
            "error": {"message": "provider failed"},
        });
        let body = format!(
            "data: {start}\n\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
             data: {{\"type\":\"message_delta\",\"delta\":{{\"stop_reason\":\"end_turn\"}}}}\n\n\
             data: {{\"type\":\"message_stop\"}}\n\n"
        );
        let mut stream = AgentStream::new(Provider::Anthropic, AgentProtocol::Text);
        let events = stream.push(body.as_bytes());
        assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
        assert!(matches!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(_))
        ));
    }

    #[test]
    fn agent_streams_validate_explicit_assistant_roles_before_emitting_text() {
        let action = r#"{"action":"say","message":"hello"}"#;
        let anthropic_tail = [
            json!({"type": "content_block_start", "index": 0,
                   "content_block": {"type": "text", "text": action}}),
            json!({"type": "content_block_stop", "index": 0}),
            json!({"type": "message_delta", "delta": {"stop_reason": "end_turn"}}),
            json!({"type": "message_stop"}),
        ]
        .iter()
        .map(|frame| format!("data: {frame}\n\n"))
        .collect::<String>();
        for (provider, frame, message_path) in [
            (
                Provider::Anthropic,
                json!({"type": "message_start", "message": {}}),
                "/message",
            ),
            (
                Provider::OpenAiCompatible,
                json!({"choices": [{"delta": {"content": action}, "finish_reason": "stop"}]}),
                "/choices/0/delta",
            ),
            (
                Provider::Ollama,
                json!({"message": {"content": action}, "done": true}),
                "/message",
            ),
        ] {
            for (role, accepted) in [
                (None, true),
                (Some(Value::Null), true),
                (Some(json!("assistant")), true),
                (Some(json!("user")), false),
                (Some(json!(true)), false),
            ] {
                let mut frame = frame.clone();
                if let Some(role) = role {
                    frame.pointer_mut(message_path).unwrap()["role"] = role;
                }
                let body = match provider {
                    Provider::Anthropic => format!("data: {frame}\n\n{anthropic_tail}"),
                    Provider::OpenAiCompatible => format!("data: {frame}\n\ndata: [DONE]\n\n"),
                    Provider::Ollama => format!("{frame}\n"),
                };
                let mut stream = AgentStream::new(provider, AgentProtocol::Text);
                let events = stream.push(body.as_bytes());
                if accepted {
                    assert!(
                        events.contains(&StreamEvent::Done),
                        "{provider:?}: {events:?}"
                    );
                    assert!(matches!(
                        stream.into_response().unwrap().to_action(),
                        Ok(ParsedAction::Say { .. })
                    ));
                } else {
                    assert!(
                        matches!(events.as_slice(), [StreamEvent::Protocol(message)] if message.contains("role")),
                        "{provider:?}: {events:?}",
                    );
                    assert!(matches!(
                        stream.into_response(),
                        Err(ProviderError::MalformedResponse(_))
                    ));
                }
            }
        }
    }

    #[test]
    fn streamed_text_at_the_token_limit_never_becomes_an_action() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        let events = stream.push(text_stream_body("length").as_bytes());
        assert!(events.contains(&StreamEvent::ReachedTokenLimit));
        assert!(events.contains(&StreamEvent::Done));

        let response = stream.into_response().unwrap();
        assert!(response.reached_token_limit());
        assert_eq!(response.to_action(), Err(ParseError::TruncatedResponse));
    }

    #[test]
    fn text_completion_matches_streaming_with_empty_output() {
        for text in ["", " \n\t"] {
            for limited in [false, true] {
                let openai_reason = if limited { "length" } else { "stop" };
                let anthropic_reason = if limited { "max_tokens" } else { "end_turn" };
                let openai_delta = json!({"choices": [{"delta": {"content": text},
                    "finish_reason": openai_reason}], "usage": {"prompt_tokens": 7, "completion_tokens": 0}});
                let anthropic_start = json!({"type": "content_block_start", "index": 0,
                    "content_block": {"type": "text", "text": text}});
                let anthropic_delta = json!({"type": "message_delta",
                    "delta": {"stop_reason": anthropic_reason},
                    "usage": {"input_tokens": 7, "output_tokens": 0}});
                let ollama = json!({"message": {"content": text}, "done": true,
                    "done_reason": openai_reason, "prompt_eval_count": 7, "eval_count": 0});
                for (provider, complete, body) in [
                    (
                        Provider::OpenAiCompatible,
                        json!({"choices": [{"message": {"content": text},
                            "finish_reason": openai_reason}], "usage": {"prompt_tokens": 7, "completion_tokens": 0}}),
                        format!("data: {openai_delta}\n\ndata: [DONE]\n\n"),
                    ),
                    (
                        Provider::Anthropic,
                        json!({"content": [{"type": "text", "text": text}], "stop_reason": anthropic_reason,
                            "usage": {"input_tokens": 7, "output_tokens": 0}}),
                        format!("data: {anthropic_start}\n\ndata: {{\"type\":\"content_block_stop\",\"index\":0}}\n\n\
                            data: {anthropic_delta}\n\ndata: {{\"type\":\"message_stop\"}}\n\n"),
                    ),
                    (Provider::Ollama, ollama.clone(), format!("{ollama}\n")),
                ] {
                    if !limited && text.is_empty() {
                        let complete =
                            AgentResponse::parse_value(provider, AgentProtocol::NativeTools, &complete)
                                .unwrap();
                        let mut stream = AgentStream::new(provider, AgentProtocol::NativeTools);
                        assert!(stream.push(body.as_bytes()).contains(&StreamEvent::Done));
                        assert_eq!(stream.into_response().unwrap(), complete);
                        assert_eq!(complete.to_action(), Err(ParseError::NoToolCall));
                    }
                    let complete = AgentResponse::parse_value(provider, AgentProtocol::Text, &complete);
                    let mut stream = AgentStream::new(provider, AgentProtocol::Text);
                    assert_eq!(
                        stream.push(body.as_bytes()).contains(&StreamEvent::Done),
                        limited,
                        "{provider:?}"
                    );
                    assert_eq!(stream.progress().is_failed, !limited, "{provider:?}");
                    let streamed = stream.into_response();
                    if limited {
                        let complete = complete.unwrap();
                        assert_eq!(complete, streamed.unwrap());
                        assert_eq!(complete.text(), text);
                        assert_eq!(complete.usage(), Some(usage(7, 0)));
                        assert_eq!(complete.to_action(), Err(ParseError::TruncatedResponse));
                        let mut session = crate::session::AgentSession::new(1);
                        session.submit_user("Summarize the result").unwrap();
                        let token = session.model_request_token().unwrap();
                        assert!(matches!(
                            session.accept_agent_response_for(&token, &complete),
                            Err(crate::session::ModelRequestError::Session(
                                crate::session::SessionError::Protocol(ParseError::TruncatedResponse)
                            ))
                        ));
                        assert_eq!(session.turns_used(), 1);
                    } else {
                        assert!(matches!(complete, Err(ProviderError::EmptyResponse)));
                        assert!(matches!(streamed, Err(ProviderError::EmptyResponse)));
                    }
                }
            }
        }
    }

    #[test]
    fn native_stream_folds_tool_calls_and_metadata() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::NativeTools);
        let events = stream.push(tool_stream_body().as_bytes());
        assert!(events
            .iter()
            .any(|event| matches!(event, StreamEvent::ToolCall(_))));
        assert!(events.contains(&StreamEvent::Done));

        let response = stream.into_response().unwrap();
        assert!(matches!(response, AgentResponse::NativeTools(_)));
        assert_eq!(response.usage(), Some(usage(23, 29)));
        assert_eq!(
            response.to_action().unwrap(),
            ParsedAction::Run {
                thought: None,
                command: "pwd".into(),
            }
        );
    }

    #[test]
    fn native_streams_discard_limited_calls_and_preserve_generation_metadata() {
        let anthropic = json!({"content": [{"type": "tool_use", "id": "call_1", "name": "run",
            "input": {"command": "pwd"}}], "stop_reason": "max_tokens",
            "usage": {"input_tokens": 23, "output_tokens": 29}});
        let openai = json!({"choices": [{"message": {"tool_calls": [{"id": "call_1",
            "function": {"name": "run", "arguments": r#"{"command":"pwd"}"#}}]},
            "finish_reason": "length"}], "usage": {"prompt_tokens": 23, "completion_tokens": 29}});
        let ollama = json!({"message": {"tool_calls": [
            {"function": {"name": "run", "arguments": {"command": "pwd"}}},
        ]}, "done": true, "done_reason": "length", "prompt_eval_count": 23, "eval_count": 29});
        for (provider, complete, body) in [
            (
                Provider::Anthropic,
                anthropic,
                anthropic_tool_stream_body(Some("max_tokens")),
            ),
            (
                Provider::OpenAiCompatible,
                openai,
                tool_stream_body().replace(
                    "\"finish_reason\":\"tool_calls\"",
                    "\"finish_reason\":\"length\"",
                ),
            ),
            (Provider::Ollama, ollama.clone(), format!("{ollama}\n")),
        ] {
            let mut stream = AgentStream::new(provider, AgentProtocol::NativeTools);
            let mut events = Vec::new();
            for chunk in body.as_bytes().chunks(7) {
                events.extend(stream.push(chunk));
            }
            events.extend(stream.finish());
            assert_eq!(
                events,
                [
                    StreamEvent::ReachedTokenLimit,
                    StreamEvent::Usage(usage(23, 29)),
                    StreamEvent::Done
                ],
                "{provider:?}"
            );
            assert_eq!(stream.progress().tool_calls, 1);
            let response = stream.into_response().unwrap();
            assert_eq!(
                response,
                AgentResponse::parse_value(provider, AgentProtocol::NativeTools, &complete)
                    .unwrap()
            );
            assert_eq!(response.usage(), Some(usage(23, 29)));
            assert!(
                matches!(&response, AgentResponse::NativeTools(reply) if reply.calls.is_empty())
            );

            let mut session = crate::session::AgentSession::new(1);
            session.submit_user("Show the current directory").unwrap();
            let request = session.model_request_token().unwrap();
            assert!(matches!(
                session.accept_agent_response_for(&request, &response),
                Err(crate::session::ModelRequestError::Session(
                    crate::session::SessionError::Protocol(ParseError::TruncatedResponse)
                ))
            ));
            assert_eq!(session.turns_used(), 1);
            assert!(session.pending_proposal().is_none());
        }
    }

    #[test]
    fn native_streams_never_publish_calls_without_completion_metadata() {
        for (provider, body) in [
            (Provider::Anthropic, anthropic_tool_stream_body(None)),
            (
                Provider::OpenAiCompatible,
                tool_stream_body()
                    .replace("\"finish_reason\":\"tool_calls\"", "\"finish_reason\":null"),
            ),
        ] {
            let mut direct = StreamParser::new(provider);
            assert!(direct
                .push(body.as_bytes())
                .iter()
                .any(|event| matches!(event, StreamEvent::ToolCall(_))));
            let mut agent = AgentStream::new(provider, AgentProtocol::NativeTools);
            assert!(
                matches!(
                    agent.push(body.as_bytes()).as_slice(),
                    [StreamEvent::Protocol(_)]
                ),
                "{provider:?}"
            );
            assert!(agent.progress().is_failed);
            assert!(!agent.is_complete());
            assert!(matches!(
                agent.into_response(),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn text_stream_with_a_tool_call_fails_closed() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        let events = stream.push(tool_stream_body().as_bytes());
        assert_eq!(
            events,
            [StreamEvent::Protocol(
                TEXT_STREAM_CONTAINED_TOOL_CALL.into()
            )]
        );
        let progress = stream.progress();
        assert!(!progress.is_complete);
        assert!(progress.is_failed);
        assert_eq!(progress.tool_calls, 1);
        assert!(matches!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(message))
                if message == TEXT_STREAM_CONTAINED_TOOL_CALL
        ));
    }

    #[test]
    fn ollama_rejects_misplaced_tool_calls_in_both_delivery_modes() {
        let action = r#"{"action":"say","message":"hello"}"#;
        let call = json!({"function": {"name": "say", "arguments": {"message": "hello"}}});
        for (protocol, message) in [
            (AgentProtocol::Text, json!({"content": action})),
            (AgentProtocol::NativeTools, json!({"tool_calls": [call]})),
        ] {
            let mut frame = json!({"message": message, "done": true, "done_reason": "stop"});
            for tool_calls in [json!([call]), call.clone()] {
                frame["tool_calls"] = tool_calls;
                let body = format!("{frame}\n");
                assert!(matches!(
                    AgentResponse::parse_bytes(Provider::Ollama, protocol, body.as_bytes()),
                    Err(ProviderError::MalformedResponse(_))
                ));
                let mut stream = AgentStream::new(Provider::Ollama, protocol);
                let events = stream.push(body.as_bytes());
                assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
                assert!(matches!(
                    stream.into_response(),
                    Err(ProviderError::MalformedResponse(_))
                ));
            }

            for tool_calls in [Value::Null, json!([])] {
                frame["tool_calls"] = tool_calls;
                let body = format!("{frame}\n");
                let complete =
                    AgentResponse::parse_bytes(Provider::Ollama, protocol, body.as_bytes())
                        .unwrap();
                let mut stream = AgentStream::new(Provider::Ollama, protocol);
                assert!(stream.push(body.as_bytes()).contains(&StreamEvent::Done));
                assert_eq!(stream.into_response().unwrap(), complete);
                assert_eq!(
                    complete.to_action().unwrap(),
                    ParsedAction::Say {
                        thought: None,
                        message: "hello".into()
                    }
                );
            }
        }
    }

    #[test]
    fn ollama_validates_optional_native_function_indexes_in_both_delivery_modes() {
        let mut frame = json!({
            "message": {"role": "assistant", "tool_calls": [{
                "function": {"name": "say", "arguments": {"message": "ready"}},
            }]},
            "done": true,
            "done_reason": "stop",
        });
        let target = "/message/tool_calls/0/function";
        let protocol = AgentProtocol::NativeTools;
        for index in [None, Some(Value::Null), Some(json!(0)), Some(json!(9))] {
            let function = frame.pointer_mut(target).unwrap().as_object_mut().unwrap();
            if let Some(index) = index {
                function.insert("index".into(), index);
            } else {
                function.remove("index");
            }
            let body = format!("{frame}\n");
            let complete =
                AgentResponse::parse_bytes(Provider::Ollama, protocol, body.as_bytes()).unwrap();
            let mut stream = AgentStream::new(Provider::Ollama, protocol);
            assert!(stream.push(body.as_bytes()).contains(&StreamEvent::Done));
            assert_eq!(stream.into_response().unwrap(), complete);
            assert_eq!(
                complete.to_action().unwrap(),
                ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }
            );
        }

        let diagnostic = "Ollama tool call index is not a nonnegative integer";
        for index in [json!(-1), json!(1.5), json!("0"), json!(false), json!({})] {
            frame.pointer_mut(target).unwrap()["index"] = index;
            let body = format!("{frame}\n");
            let error = ProviderError::MalformedResponse(diagnostic.into());
            assert_eq!(
                AgentResponse::parse_bytes(Provider::Ollama, protocol, body.as_bytes()),
                Err(error.clone())
            );
            let mut stream = AgentStream::new(Provider::Ollama, protocol);
            assert_eq!(
                stream.push(body.as_bytes()),
                [StreamEvent::Protocol(diagnostic.into())]
            );
            assert_eq!(stream.into_response(), Err(error));
        }
    }

    #[test]
    fn ollama_stream_rejects_malformed_message_and_done_before_emitting_payload() {
        let content = r#"{"action":"say","message":"ready"}"#;
        for malformed_frame in [
            json!({"message": {"content": content}, "done": "false"}),
            json!({"message": {"content": content}, "done": null}),
            json!({"message": "invalid", "done": true}),
            json!({"message": [], "done": false}),
            json!({"message": null, "done": true}),
        ] {
            let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
            let prior = json!({"message": {"content": content}, "done": false});
            assert!(matches!(
                stream.push(format!("{prior}\n").as_bytes()).as_slice(),
                [StreamEvent::TextDelta(_)]
            ));
            let events = stream.push(format!("{malformed_frame}\n").as_bytes());
            assert!(matches!(events.as_slice(), [StreamEvent::Protocol(_)]));
            assert!(stream.push(b"{\"done\":true}\n").is_empty());
            assert!(matches!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn ollama_stream_rejects_invalid_done_reasons_before_emitting_payload() {
        let content = r#"{"action":"say","message":"ready"}"#;
        let message = json!({"content": content});
        for malformed_frame in [
            json!({"message": message, "done": false, "done_reason": "length"}),
            json!({"message": message, "done_reason": "stop"}),
            json!({"message": message, "done": false, "done_reason": false}),
            json!({"message": message, "done": true, "done_reason": "unsupported"}),
            json!({"message": message, "done": true, "done_reason": false}),
        ] {
            let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
            let body = format!("{malformed_frame}\n{{\"done\":true,\"done_reason\":\"stop\"}}\n");
            let events = stream.push(body.as_bytes());
            assert!(
                matches!(events.as_slice(), [StreamEvent::Protocol(_)]),
                "{malformed_frame}: {events:?}"
            );
            assert!(matches!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(_))
            ));
        }
    }

    #[test]
    fn ollama_stream_allows_sparse_frames_and_optional_done_reason() {
        let first = json!({"message": {"content": r#"{"action":"say","message":"ready"}"#}});
        let sparse = json!({"done": false, "done_reason": null});
        for terminal in [
            json!({"done": true, "eval_count": 9}),
            json!({"done": true, "done_reason": null, "eval_count": 9}),
        ] {
            let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
            assert!(stream
                .push(format!("{first}\n{sparse}\n{terminal}\n").as_bytes())
                .contains(&StreamEvent::Done));
            let response = stream.into_response().unwrap();
            assert_eq!(response.usage().unwrap().output_tokens, Some(9));
            assert_eq!(
                response.to_action().unwrap(),
                ParsedAction::Say {
                    thought: None,
                    message: "ready".into(),
                }
            );
        }
    }

    #[test]
    fn ollama_complete_and_streaming_accept_a_null_done_reason() {
        let action = r#"{"action":"say","message":"hello"}"#;
        for (protocol, message) in [
            (AgentProtocol::Text, json!({"content": action})),
            (
                AgentProtocol::NativeTools,
                json!({"tool_calls": [{"function": {
                    "name": "say", "arguments": {"message": "hello"},
                }}]}),
            ),
        ] {
            let mut frame = json!({"message": message, "done": true, "eval_count": 9});
            let omitted = AgentResponse::parse_value(Provider::Ollama, protocol, &frame).unwrap();
            frame["done_reason"] = Value::Null;
            let body = format!("{frame}\n");
            let complete = AgentResponse::parse_bytes(Provider::Ollama, protocol, body.as_bytes())
                .expect("null done_reason should be equivalent to omission");
            let mut stream = AgentStream::new(Provider::Ollama, protocol);
            assert!(stream.push(body.as_bytes()).contains(&StreamEvent::Done));
            assert_eq!(stream.into_response().unwrap(), complete);
            assert_eq!(complete, omitted);
            assert_eq!(
                complete.to_action().unwrap(),
                ParsedAction::Say {
                    thought: None,
                    message: "hello".into(),
                },
            );
        }
    }

    #[test]
    fn ollama_agent_text_only_uses_chat_message_content() {
        let chat_action = r#"{"action":"say","message":"hello from chat"}"#;
        let legacy_action = r#"{"action":"say","message":"hello from generate"}"#;
        let mut frame = json!({"message": {"role": "assistant"}, "response": legacy_action,
                               "done": true, "done_reason": "stop"});
        for (content, malformed) in [
            (None, false),
            (Some(Value::Null), false),
            (Some(json!(true)), true),
        ] {
            if let Some(content) = content {
                frame["message"]["content"] = content;
            }
            assert_eq!(
                parse_chat_response_full(Provider::Ollama, &frame)
                    .unwrap()
                    .text,
                legacy_action
            );

            let body = format!("{frame}\n");
            let complete =
                AgentResponse::parse_bytes(Provider::Ollama, AgentProtocol::Text, body.as_bytes());
            if malformed {
                assert!(
                    matches!(complete, Err(ProviderError::MalformedResponse(message)) if message.contains("content is not a string"))
                );
                assert!(matches!(
                    AgentResponse::parse_value(Provider::Ollama, AgentProtocol::NativeTools, &frame),
                    Err(ProviderError::MalformedResponse(message)) if message.contains("content is not a string")
                ));
            } else {
                assert!(matches!(complete, Err(ProviderError::EmptyResponse)));
            }
            let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
            assert!(matches!(
                stream.push(body.as_bytes()).as_slice(),
                [StreamEvent::Protocol(_)]
            ));
            let streamed = stream.into_response();
            if malformed {
                assert!(matches!(streamed, Err(ProviderError::MalformedResponse(_))));
            } else {
                assert!(matches!(streamed, Err(ProviderError::EmptyResponse)));
            }
        }

        frame["message"]["content"] = json!(chat_action);
        let complete =
            AgentResponse::parse_value(Provider::Ollama, AgentProtocol::Text, &frame).unwrap();
        let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
        assert!(stream
            .push(format!("{frame}\n").as_bytes())
            .contains(&StreamEvent::Done));
        assert_eq!(stream.into_response().unwrap(), complete);
        assert_eq!(complete.text(), chat_action);
    }

    #[test]
    fn ollama_terminal_length_preserves_text_and_usage_without_authorizing_action() {
        let content = r#"{"action":"say","message":"ready"}"#;
        let terminal = json!({
            "message": {"content": content},
            "done": true,
            "done_reason": "length",
            "prompt_eval_count": 7,
            "eval_count": 9,
        });
        let mut stream = AgentStream::new(Provider::Ollama, AgentProtocol::Text);
        assert_eq!(
            stream.push(format!("{terminal}\n").as_bytes()),
            vec![
                StreamEvent::TextDelta(content.into()),
                StreamEvent::ReachedTokenLimit,
                StreamEvent::Usage(usage(7, 9)),
                StreamEvent::Done,
            ]
        );
        let response = stream.into_response().unwrap();
        assert_eq!(response.to_action(), Err(ParseError::TruncatedResponse));
    }

    #[test]
    fn progress_reports_response_validation_without_exposing_content() {
        let body = text_stream_body("stop");
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        assert_eq!(stream.progress().raw_response_bytes, 0);
        stream.push(body.as_bytes());
        let progress = stream.progress();
        assert!(progress.is_complete);
        assert!(!progress.is_failed);
        assert_eq!(progress.raw_response_bytes, body.len());
        assert_eq!(progress.decoded_frames, 4);
        assert_eq!(progress.tool_calls, 0);
        assert_eq!(progress.tool_argument_bytes, 0);
        assert!(!format!("{progress:?}").contains("complete\""));
        let response = stream.into_response().unwrap();
        assert_eq!(progress.text_bytes, response.text().len());

        let mut missing_reason = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        missing_reason.push(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\ndata: [DONE]\n\n",
        );
        assert!(!missing_reason.progress().is_complete);
        assert!(missing_reason.progress().is_failed);
        assert!(missing_reason.into_response().is_err());
    }

    #[test]
    fn protocol_error_and_unfinished_streams_do_not_produce_responses() {
        let mut malformed = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        let events = malformed.push(b"data: {not json}\n\n");
        assert!(events
            .iter()
            .any(|event| matches!(event, StreamEvent::Protocol(_))));
        assert!(matches!(
            malformed.into_response(),
            Err(ProviderError::MalformedResponse(_))
        ));

        let mut unfinished = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        let events = unfinished.push(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"},\"finish_reason\":null}]}\n\n",
        );
        assert_eq!(events, vec![StreamEvent::TextDelta("partial".into())]);
        assert!(matches!(
            unfinished.into_response(),
            Err(ProviderError::MalformedResponse(message)) if message == STREAM_NOT_COMPLETE
        ));
    }

    #[test]
    fn high_level_stream_requires_provider_completion_metadata() {
        let fixtures = [
            (
                Provider::OpenAiCompatible,
                concat!(
                    "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},",
                    "\"finish_reason\":null}]}\n\n",
                    "data: [DONE]\n\n",
                ),
            ),
            (
                Provider::Anthropic,
                concat!(
                    "event: content_block_start\n",
                    "data: {\"type\":\"content_block_start\",\"index\":0,",
                    "\"content_block\":{\"type\":\"text\",\"text\":\"ok\"}}\n\n",
                    "event: content_block_stop\n",
                    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
                    "event: message_stop\n",
                    "data: {\"type\":\"message_stop\"}\n\n",
                ),
            ),
        ];

        for (provider, body) in fixtures {
            let mut stream = AgentStream::new(provider, AgentProtocol::Text);
            let events = stream.push(body.as_bytes());
            assert!(
                matches!(events.last(), Some(StreamEvent::Protocol(message))
                if message == STREAM_MISSING_COMPLETION_REASON),
                "{provider:?}"
            );
            assert!(!events.contains(&StreamEvent::Done), "{provider:?}");
            assert!(matches!(
                stream.into_response(),
                Err(ProviderError::MalformedResponse(message))
                    if message == STREAM_MISSING_COMPLETION_REASON
            ));
        }
    }

    #[test]
    fn finish_events_are_folded_before_conversion() {
        let mut stream = AgentStream::new(Provider::OpenAiCompatible, AgentProtocol::Text);
        stream.push(
            b"data: {\"choices\":[{\"delta\":{\"content\":\"partial\"},\"finish_reason\":null}]}\n\n",
        );
        let events = stream.finish();
        assert!(events
            .iter()
            .any(|event| matches!(event, StreamEvent::Protocol(_))));
        assert!(matches!(
            stream.into_response(),
            Err(ProviderError::MalformedResponse(_))
        ));
    }
}
