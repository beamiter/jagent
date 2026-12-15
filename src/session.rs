//! Pure Agent-session protocol and state machine.
//!
//! The model may only propose commands. Approval returns an ApprovedCommand
//! value to the caller; this module has no PTY, shell, process, or UI access and
//! therefore cannot execute a command by itself.

mod context;
mod observation;
mod prepare;
mod receive;
mod repetition;
pub use context::{SessionPrompt, SessionPromptReport};
pub use observation::{ObservationReport, ObservationStream};
pub use prepare::{PrepareTurnError, PreparedSessionTurn, SessionTurnSpec, TokenBudgetError};
pub use receive::{FinishTurnError, ResponseStatus, SessionResponse, SessionResponseReport};
pub use repetition::Repetition;

use crate::provider::json_string_contents_len;
use crate::redact::{redact_plain_secrets_cow, redact_private_keys_outside};
use crate::safety::{is_dangerous, validate_command_text, CommandTextError, MAX_COMMAND_BYTES};
use crate::text::elide_middle;
use crate::tools::{
    AgentProtocol, ToolResponse, MAX_TOOL_ARGUMENTS_BYTES, MAX_TOOL_NAME_BYTES, TOOL_DONE,
    TOOL_RUN, TOOL_SAY,
};
use serde::de::{self, DeserializeSeed, Deserializer, VariantAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::borrow::Cow;
use std::fmt::Write;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Hard cap on a rendered session replay before environment and block composition.
pub const MAX_SESSION_REPLAY_BYTES: usize = 32 * 1024;
const MAX_STORED_TRANSCRIPT_BYTES: usize = 128 * 1024;
const MAX_STORED_TRANSCRIPT_ENTRIES: usize = 128;
/// Maximum retained output or execution failure detail per approved proposal.
pub const MAX_OBSERVATION_BYTES: usize = 4 * 1024;
const MAX_MESSAGE_BYTES: usize = 16 * 1024;
const PROMPT_SEPARATOR: &str = "\n\n";
const TEXT_PROMPT_CLOSING: &str =
    "Reply with exactly one JSON object from the protocol; no markdown.";
const NATIVE_PROMPT_CLOSING: &str = "Continue by calling exactly one tool: run, say, or done.";
const STORED_HISTORY_OMITTED: &str =
    "[older Agent activity was omitted by the in-memory safety budget]";
const PROMPT_HISTORY_OMITTED: &str = "[Agent activity was omitted by the prompt byte budget]";
pub(crate) const MAX_THOUGHT_BYTES: usize = 4 * 1024;
// Reserve the last counter accepted by version-1 restore and its consumers.
const EXHAUSTED_PROPOSAL_COUNTER: u64 = u64::MAX - 1;
const COMMAND_EXECUTION_DIAGNOSTIC_PREFIX: &str = "command execution for proposal #";
const LEGACY_EXECUTION_DIAGNOSTIC_PREFIX: &str = "the application exited before proposal #";
/// Maximum model turns in one task. Construction and snapshot restoration
/// share this bound so every session created through the public API remains
/// restorable while persisted data cannot inject an effectively unbounded
/// agent loop.
pub const MAX_SESSION_TURNS: u32 = 1_000;
/// Byte cap applied before parsing one JSON-in-text model action. This is
/// large enough for every bounded decoded field even under JSON escaping,
/// while preventing an unknown field from making `serde_json` allocate an
/// arbitrarily large value before the action schema rejects it.
pub const MAX_ACTION_JSON_BYTES: usize = 128 * 1024;

/// Allocation-free identifier atom used by the session snapshot schema.
///
/// Deserialization only reconstructs the numeric atom. It does not prove that
/// an id belongs to a live pending proposal; approval APIs and snapshot restore
/// enforce that contextual binding.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Hash, Serialize)]
pub struct ProposalId(u64);

impl ProposalId {
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Allocation-free proposal-status atom used by the bounded snapshot decoder.
/// A decoded status is not a validated proposal lifecycle by itself.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
    ManualReview,
}

/// One retained turn in an [`AgentSession`] transcript.
///
/// This type is serialize-only. It owns attacker-influenced strings and is not
/// an independent wire format; persisted transcripts must enter through
/// [`AgentSessionSnapshot::from_json`], whose private seeds enforce entry,
/// per-field, and cumulative budgets before allocating retained turns.
///
/// ```compile_fail
/// let _: jagent::Turn = serde_json::from_str(r#"{"User":"hello"}"#).unwrap();
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Turn {
    User(String),
    AssistantThought(String),
    AssistantSay(String),
    AssistantProposed {
        id: ProposalId,
        command: String,
        status: ProposalStatus,
    },
    Observation {
        proposal_id: ProposalId,
        exit_code: i32,
        output_sample: String,
    },
    /// A bounded diagnostic from a failed protocol, provider, model,
    /// transport, or command-execution turn.
    ///
    /// The variant name is retained for snapshot compatibility; the contents
    /// are deliberately broader than JSON parser failures.
    ProtocolError(String),
}

// Keep the original JSON transcript for caller-managed histories. A live
// native-tool request uses labeled, JSON-quoted values so the history does
// not demonstrate the other protocol's action syntax. The same framing is
// used for rendering, exact budget accounting and decoded-field redaction.
#[derive(Clone, Copy)]
struct ActionFrame {
    prefix: &'static str,
    suffix: &'static str,
    limit: usize,
}

impl ActionFrame {
    fn append(self, prompt: &mut String, text: &str) {
        prompt.push_str(self.prefix);
        // Most commands need only the surrounding quotes. Reuse the same
        // escape accounting as the replay budget and skip a temporary string.
        if json_string_contents_len(text) == text.len() {
            prompt.push('"');
            prompt.push_str(text);
            prompt.push('"');
        } else {
            prompt.push_str(
                &serde_json::to_string(text).expect("a prompt string serializes to JSON"),
            );
        }
        prompt.push_str(self.suffix);
    }

    fn bytes(self, text: &str) -> usize {
        self.prefix.len() + 2 + json_string_contents_len(text) + self.suffix.len()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActionLayout {
    Json,
    Labels,
}

impl ActionLayout {
    fn say(self) -> ActionFrame {
        let (prefix, suffix) = match self {
            Self::Json => (r#"Assistant: {"action":"say","message":"#, "}"),
            Self::Labels => ("Assistant message: ", ""),
        };
        ActionFrame {
            prefix,
            suffix,
            limit: MAX_MESSAGE_BYTES,
        }
    }

    fn run(self) -> ActionFrame {
        let (prefix, suffix) = match self {
            Self::Json => (r#"Assistant: {"action":"run","command":"#, "}"),
            Self::Labels => ("Proposed command: ", ""),
        };
        ActionFrame {
            prefix,
            suffix,
            limit: MAX_COMMAND_BYTES,
        }
    }
}

impl Turn {
    const USER_PREFIX: &str = "User: ";
    const THOUGHT_PREFIX: &str = "Assistant (thought): ";
    const OUTPUT_PREFIX: &str = "Output (exit=";
    const OUTPUT_SEPARATOR: &str = "):\n";
    const ERROR_PREFIX: &str = "[previous Agent turn failed: ";

    fn append_prompt(&self, prompt: &mut String, actions: ActionLayout) {
        match self {
            Self::User(message) => write!(prompt, "{}{message}", Self::USER_PREFIX),
            Self::AssistantThought(thought) => write!(prompt, "{}{thought}", Self::THOUGHT_PREFIX),
            Self::AssistantSay(message) => {
                actions.say().append(prompt, message);
                Ok(())
            }
            Self::AssistantProposed {
                command, status, ..
            } => {
                actions.run().append(prompt, command);
                prompt.push_str(Self::proposal_prompt_suffix(*status));
                Ok(())
            }
            Self::Observation {
                exit_code,
                output_sample,
                ..
            } => write!(
                prompt,
                "{}{exit_code}{}{output_sample}",
                Self::OUTPUT_PREFIX,
                Self::OUTPUT_SEPARATOR
            ),
            Self::ProtocolError(message) => write!(prompt, "{}{message}]", Self::ERROR_PREFIX),
        }
        .expect("writing transcript text to memory cannot fail");
    }

    #[cfg(test)]
    fn to_prompt(&self) -> String {
        let mut prompt = String::new();
        self.append_prompt(&mut prompt, ActionLayout::Json);
        prompt
    }

    fn prompt_len(&self) -> usize {
        self.rendered_len(ActionLayout::Json)
    }

    fn rendered_len(&self, actions: ActionLayout) -> usize {
        match self {
            Self::User(message) => Self::USER_PREFIX.len() + message.len(),
            Self::AssistantThought(thought) => Self::THOUGHT_PREFIX.len() + thought.len(),
            Self::AssistantSay(message) => actions.say().bytes(message),
            Self::AssistantProposed {
                command, status, ..
            } => actions.run().bytes(command) + Self::proposal_prompt_suffix(*status).len(),
            Self::Observation {
                exit_code,
                output_sample,
                ..
            } => {
                let digits = exit_code.unsigned_abs().checked_ilog10().unwrap_or(0) as usize + 1;
                let sign = usize::from(*exit_code < 0);
                Self::OUTPUT_PREFIX.len()
                    + sign
                    + digits
                    + Self::OUTPUT_SEPARATOR.len()
                    + output_sample.len()
            }
            Self::ProtocolError(message) => Self::ERROR_PREFIX.len() + message.len() + 1,
        }
    }

    fn proposal_prompt_suffix(status: ProposalStatus) -> &'static str {
        match status {
            ProposalStatus::Pending => "\n[awaiting user approval]",
            ProposalStatus::Approved => "\n[user approved; awaiting/received output]",
            ProposalStatus::Rejected => "\n[user rejected this proposal]",
            ProposalStatus::ManualReview => {
                "\n[user moved this command to the prompt for manual review; it was not executed]"
            }
        }
    }
}

// Borrow unescaped strings directly from the replay while keeping serde_json
// responsible for validation and decoding of all escaped payloads.
#[derive(Deserialize)]
struct ReplayPayload<'a>(#[serde(borrow)] Cow<'a, str>);

struct AssistantReplay<'a> {
    range: Range<usize>,
    frame: ActionFrame,
    payload: Cow<'a, str>,
}

fn replayed_assistant_actions(
    input: &str,
    actions: ActionLayout,
) -> impl Iterator<Item = AssistantReplay<'_>> + '_ {
    // The original layout has a shared prefix. Skip large stretches of
    // output without visiting every line. Labels need a line scan and
    // can also appear alongside copied JSON records in terminal data.
    let (json, labels) = match actions {
        ActionLayout::Json => (input, ""),
        ActionLayout::Labels => ("", input),
    };
    let records = json.match_indices("Assistant: {").filter_map(|(start, _)| {
        if start != 0 && json.as_bytes()[start - 1] != b'\n' {
            return None;
        }
        Some((start, json[start..].split('\n').next()?))
    });
    let mut offset = 0;
    let lines = labels.split_terminator('\n').map(move |line| {
        let start = offset;
        offset += line.len() + 1;
        (start, line)
    });
    records.chain(lines).filter_map(move |(start, line)| {
        let frame = if line.starts_with(ActionLayout::Json.say().prefix) {
            ActionLayout::Json.say()
        } else if line.starts_with(ActionLayout::Json.run().prefix) {
            ActionLayout::Json.run()
        } else if actions == ActionLayout::Labels && line.starts_with(actions.say().prefix) {
            actions.say()
        } else if actions == ActionLayout::Labels && line.starts_with(actions.run().prefix) {
            actions.run()
        } else {
            return None;
        };
        let quoted = line[frame.prefix.len()..].strip_suffix(frame.suffix)?;
        if quoted.len() > frame.limit * 6 + 2 || !quoted.starts_with('"') || !quoted.ends_with('"')
        {
            return None;
        }
        let ReplayPayload(payload) = serde_json::from_str(quoted).ok()?;
        (payload.len() <= frame.limit).then_some(AssistantReplay {
            range: start..start + line.len(),
            frame,
            payload,
        })
    })
}

/// Redact the decoded fields of replayed assistant actions in a session
/// prompt. The actions remain user-role data. Other lines retain the normal
/// redaction rules, including PEM blocks that span record-shaped text.
pub(crate) fn redact_assistant_replay(input: &str, actions: ActionLayout) -> Cow<'_, str> {
    let without_keys = redact_private_keys_outside(
        input,
        replayed_assistant_actions(input, actions).map(|record| record.range),
    );
    if !is_bounded_session_prompt(input) {
        return match without_keys {
            Cow::Borrowed(text) => redact_plain_secrets_cow(text),
            Cow::Owned(text) => match redact_plain_secrets_cow(&text) {
                Cow::Borrowed(_) => Cow::Owned(text),
                Cow::Owned(redacted) => Cow::Owned(redacted),
            },
        };
    }
    let text = without_keys.as_ref();
    let mut edits = Vec::new();
    let mut previous = 0;
    for record in replayed_assistant_actions(text, actions) {
        let plain = previous..record.range.start;
        let redacted = redact_plain_secrets_cow(&text[plain.clone()]);
        if redacted != text[plain.clone()] {
            edits.push((plain, redacted.into_owned()));
        }
        previous = record.range.end;
        let redacted = redact_plain_secrets_cow(&record.payload);
        if redacted != record.payload {
            let mut action = String::new();
            record.frame.append(&mut action, &redacted);
            edits.push((record.range, action));
        }
    }
    let tail = redact_plain_secrets_cow(&text[previous..]);
    if tail != text[previous..] {
        edits.push((previous..text.len(), tail.into_owned()));
    }
    if edits.is_empty() {
        return without_keys;
    }

    let mut output = String::with_capacity(text.len());
    let mut copied = 0;
    for (range, replacement) in edits {
        output.push_str(&text[copied..range.start]);
        output.push_str(&replacement);
        copied = range.end;
    }
    output.push_str(&text[copied..]);
    Cow::Owned(output)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedAction {
    Run {
        thought: Option<String>,
        command: String,
    },
    Say {
        thought: Option<String>,
        message: String,
    },
    Done {
        thought: Option<String>,
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    InvalidFence,
    InvalidJson(String),
    ExpectedObject,
    MissingField(&'static str),
    InvalidFieldType(&'static str),
    EmptyField(&'static str),
    FieldTooLarge(&'static str),
    UnknownAction(String),
    UnexpectedField(String),
    InvalidCommand(String),
    /// Native tool mode: the reply carried no tool call. Accompanying prose is
    /// never promoted to an action, so this fails closed even with text
    /// present. See [`crate::tools`].
    NoToolCall,
    /// Native tool mode: the reply carried more than one tool call. The state
    /// machine advances one action per turn; choosing one would be a guess.
    MultipleToolCalls(usize),
    /// The provider reported that generation stopped at a token or context
    /// bound. Even syntactically complete-looking output is treated as
    /// partial and cannot become an action.
    TruncatedResponse,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => write!(f, "empty reply"),
            Self::InvalidFence => write!(f, "invalid or unterminated JSON code fence"),
            Self::InvalidJson(error) => write!(f, "invalid JSON: {error}"),
            Self::ExpectedObject => write!(f, "top-level JSON value must be an object"),
            Self::MissingField(field) => write!(f, "missing required field '{field}'"),
            Self::InvalidFieldType(field) => write!(f, "field '{field}' must be a string"),
            Self::EmptyField(field) => write!(f, "field '{field}' must not be empty"),
            Self::FieldTooLarge(field) => write!(f, "field '{field}' exceeds its size limit"),
            Self::UnknownAction(action) => write!(f, "unknown action '{action}'"),
            Self::UnexpectedField(field) => write!(f, "unexpected field '{field}'"),
            Self::InvalidCommand(message) => write!(f, "invalid command: {message}"),
            Self::NoToolCall => write!(f, "reply contained no tool call"),
            Self::MultipleToolCalls(count) => {
                write!(
                    f,
                    "reply contained {count} tool calls; exactly one is required"
                )
            }
            Self::TruncatedResponse => {
                write!(
                    f,
                    "reply reached a provider generation limit and may be truncated"
                )
            }
        }
    }
}

impl std::error::Error for ParseError {}

/// Strictly parse one action. A single json code fence is tolerated, but
/// prose, duplicate object members, unknown actions/keys, wrong types, and
/// empty required fields fail. Parse failure never degrades into a command
/// proposal.
pub fn parse_action(raw: &str) -> Result<ParsedAction, ParseError> {
    if raw.len() > MAX_ACTION_JSON_BYTES {
        return Err(ParseError::FieldTooLarge("reply"));
    }
    let payload = strip_json_fence(raw.trim())?;
    if payload.is_empty() {
        return Err(ParseError::Empty);
    }
    let value = crate::json::from_str(payload)
        .map_err(|error| ParseError::InvalidJson(error.to_string()))?;
    let object = value.as_object().ok_or(ParseError::ExpectedObject)?;
    let action = required_string(object, "action", 32)?;
    action_from_object(&action, object, &["action"])
}

/// Map one *native* tool call onto the same [`ParsedAction`] values
/// [`parse_action`] produces, so the state machine and every invariant apply
/// unchanged whichever protocol carried the reply.
///
/// `arguments` is the raw JSON object text (empty means "no arguments" and is
/// read as `{}`). The rules are identical to the text protocol minus the
/// `action` field, which the tool name supplies: duplicate object members,
/// unknown names, wrong types, missing or empty required fields, extra keys,
/// and multi-line commands all fail closed and never degrade into a proposal.
pub fn parse_tool_action(name: &str, arguments: &str) -> Result<ParsedAction, ParseError> {
    let name = name.trim();
    if arguments.len() > MAX_TOOL_ARGUMENTS_BYTES {
        return Err(ParseError::FieldTooLarge("arguments"));
    }
    let payload = arguments.trim();
    let value: Value = if payload.is_empty() {
        Value::Object(Map::new())
    } else {
        crate::json::from_str(payload)
            .map_err(|error| ParseError::InvalidJson(error.to_string()))?
    };
    let object = value.as_object().ok_or(ParseError::ExpectedObject)?;
    action_from_object(name, object, &[])
}

/// Shared tail of both protocols: `action` names the shape, `object` carries
/// the fields, and `also_allowed` lists keys the *carrier* contributes (the
/// text protocol's own `action` key; nothing in tool mode).
fn action_from_object(
    action: &str,
    object: &Map<String, Value>,
    also_allowed: &[&str],
) -> Result<ParsedAction, ParseError> {
    let thought = optional_string(object, "thought", MAX_THOUGHT_BYTES)?;
    match action {
        TOOL_RUN => {
            reject_unexpected(object, also_allowed, &["thought", "command"])?;
            let command = required_str(object, "command")?;
            let normalized = command.trim();
            if normalized.is_empty() {
                return Err(ParseError::EmptyField("command"));
            }
            // Check the wire spelling before keeping the normalized proposal.
            validate_command(command)?;
            Ok(ParsedAction::Run {
                thought,
                command: normalized.to_string(),
            })
        }
        TOOL_SAY => {
            reject_unexpected(object, also_allowed, &["thought", "message"])?;
            let message = required_string(object, "message", MAX_MESSAGE_BYTES)?;
            Ok(ParsedAction::Say { thought, message })
        }
        TOOL_DONE => {
            reject_unexpected(object, also_allowed, &["thought", "message"])?;
            let message = required_string(object, "message", MAX_MESSAGE_BYTES)?;
            Ok(ParsedAction::Done { thought, message })
        }
        other => Err(ParseError::UnknownAction(elide_middle(
            other,
            MAX_TOOL_NAME_BYTES,
        ))),
    }
}

fn strip_json_fence(raw: &str) -> Result<&str, ParseError> {
    if !raw.starts_with("```") {
        return Ok(raw);
    }
    let newline = raw.find('\n').ok_or(ParseError::InvalidFence)?;
    let language = raw[3..newline].trim();
    if !language.is_empty() && !language.eq_ignore_ascii_case("json") {
        return Err(ParseError::InvalidFence);
    }
    raw[newline + 1..]
        .strip_suffix("```")
        .map(str::trim)
        .ok_or(ParseError::InvalidFence)
}

fn required_str<'a>(
    object: &'a Map<String, Value>,
    field: &'static str,
) -> Result<&'a str, ParseError> {
    object
        .get(field)
        .ok_or(ParseError::MissingField(field))?
        .as_str()
        .ok_or(ParseError::InvalidFieldType(field))
}

fn required_string(
    object: &Map<String, Value>,
    field: &'static str,
    max_bytes: usize,
) -> Result<String, ParseError> {
    let value = required_str(object, field)?.trim();
    if value.is_empty() {
        return Err(ParseError::EmptyField(field));
    }
    if value.len() > max_bytes {
        return Err(ParseError::FieldTooLarge(field));
    }
    Ok(value.to_string())
}

fn optional_string(
    object: &Map<String, Value>,
    field: &'static str,
    max_bytes: usize,
) -> Result<Option<String>, ParseError> {
    let Some(value) = object.get(field) else {
        return Ok(None);
    };
    let value = value
        .as_str()
        .ok_or(ParseError::InvalidFieldType(field))?
        .trim();
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > max_bytes {
        return Err(ParseError::FieldTooLarge(field));
    }
    Ok(Some(value.to_string()))
}

fn reject_unexpected(
    object: &Map<String, Value>,
    also_allowed: &[&str],
    allowed: &[&str],
) -> Result<(), ParseError> {
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()) && !also_allowed.contains(&field.as_str()))
    {
        return Err(ParseError::UnexpectedField(elide_middle(
            field,
            MAX_TOOL_NAME_BYTES,
        )));
    }
    Ok(())
}

fn validate_command(command: &str) -> Result<(), ParseError> {
    validate_command_text(command)
        .map(|_| ())
        .map_err(|error| match error {
            CommandTextError::TooLarge => ParseError::FieldTooLarge("command"),
            CommandTextError::Empty => ParseError::EmptyField("command"),
            CommandTextError::LineBreak => {
                ParseError::InvalidCommand("must be exactly one visible line".into())
            }
            CommandTextError::ControlCharacter => {
                ParseError::InvalidCommand("contains a control character".into())
            }
            CommandTextError::VisualSpoof => ParseError::InvalidCommand(
                "contains an invisible or bidirectional formatting character".into(),
            ),
        })
}

/// Allocation-free state atom used by the bounded snapshot schema.
///
/// Direct deserialization checks only this enum's local shape. It does not
/// establish that the state agrees with a transcript, proposal lifecycle, or
/// turn counter; [`AgentSession::restore`] performs those checks.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub enum AgentState {
    Ready,
    AwaitingModel,
    AwaitingApproval { proposal_id: ProposalId },
    AwaitingObservation { proposal_id: ProposalId },
    Completed,
    Cancelled,
    TurnLimitReached,
}

/// Content-free activity for presentation and ambient UI integrations.
///
/// This summarizes a state; it does not authorize execution or replace the
/// proposal lifecycle checks. An idle session has no activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentActivity {
    Working,
    AskingReview,
    Finished,
    Gone,
}

impl AgentState {
    /// Summarize this state without exposing commands, proposals, or output.
    pub const fn activity(self) -> Option<AgentActivity> {
        match self {
            Self::Ready => None,
            Self::AwaitingModel | Self::AwaitingObservation { .. } => Some(AgentActivity::Working),
            Self::AwaitingApproval { .. } => Some(AgentActivity::AskingReview),
            Self::Completed | Self::TurnLimitReached => Some(AgentActivity::Finished),
            Self::Cancelled => Some(AgentActivity::Gone),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    EmptyUserMessage,
    UserMessageTooLarge,
    InvalidTransition {
        operation: &'static str,
        state: AgentState,
    },
    Protocol(ParseError),
    StaleProposal {
        expected: ProposalId,
        received: ProposalId,
    },
    ProposalNotFound(ProposalId),
    TurnLimitReached,
    Cancelled,
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyUserMessage => write!(f, "user message must not be empty"),
            Self::UserMessageTooLarge => write!(
                f,
                "user message exceeds the {} byte Agent limit",
                MAX_MESSAGE_BYTES
            ),
            Self::InvalidTransition { operation, state } => {
                write!(f, "cannot {operation} while session is {state:?}")
            }
            Self::Protocol(error) => write!(f, "model protocol error: {error}"),
            Self::StaleProposal { expected, received } => write!(
                f,
                "proposal id {} is stale; expected {}",
                received.get(),
                expected.get()
            ),
            Self::ProposalNotFound(id) => write!(f, "proposal {} is not in transcript", id.get()),
            Self::TurnLimitReached => write!(f, "agent turn limit reached"),
            Self::Cancelled => write!(f, "agent session cancelled"),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            _ => None,
        }
    }
}

/// Failure from a request-bound model callback.
///
/// This separate error preserves the existing [`SessionError`] enum for
/// integrations that match it exhaustively. A stale callback never changes the
/// transcript, turn budget, pending request, or proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelRequestError {
    /// The handle belongs to a finished attempt, another session instance, or
    /// an earlier attempt superseded by a retry or a new task.
    StaleRequest,
    /// The current request was matched, but ordinary session validation failed.
    Session(SessionError),
}

impl std::fmt::Display for ModelRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StaleRequest => write!(f, "model callback does not belong to the active request"),
            Self::Session(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ModelRequestError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StaleRequest => None,
            Self::Session(error) => Some(error),
        }
    }
}

impl From<SessionError> for ModelRequestError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelOutcome {
    Proposal {
        id: ProposalId,
        command: String,
        danger: Option<&'static str>,
    },
    Said(String),
    Completed(String),
}

/// Explicit authorization token returned after approval. The integration
/// layer may choose to type this into a terminal; constructing a session or
/// receiving a proposal never performs that action.
#[must_use = "approval only yields a command; the caller must deliberately handle it"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedCommand {
    pub proposal_id: ProposalId,
    pub command: String,
    pub danger: Option<&'static str>,
}

/// Borrowed view of the command proposal currently awaiting user approval.
///
/// The view is available only while the session is in
/// [`AgentState::AwaitingApproval`] and its identifier still binds to the
/// retained pending transcript entry. Holding the view prevents mutable
/// session transitions until it is no longer used, so the returned command
/// cannot become stale through the same borrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingProposal<'a> {
    /// Identifier the caller must pass back to an approval or rejection API.
    pub id: ProposalId,
    /// Exact command shown on the pending approval card.
    pub command: &'a str,
}

/// Why an approved command did not produce a normal process exit status.
///
/// This is a command-level outcome, distinct from cancelling the entire
/// [`AgentSession`] with [`AgentSession::cancel`]. Diagnostic text or partial
/// output is supplied separately to
/// [`AgentSession::observe_execution_failure`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandExecutionFailure {
    /// The integration could not start the process at all.
    FailedToStart,
    /// The integration stopped the command after its execution deadline.
    TimedOut,
    /// The command was cancelled without cancelling the enclosing Agent task.
    Cancelled,
}

impl CommandExecutionFailure {
    fn prompt_description(self) -> &'static str {
        match self {
            Self::FailedToStart => "failed to start",
            Self::TimedOut => "timed out",
            Self::Cancelled => "was cancelled",
        }
    }
}

/// Typed result of deliberately handling one [`ApprovedCommand`].
///
/// Integrations should carry this value from their process boundary into
/// [`AgentSession::observe_execution`] instead of mapping setup, timeout, or
/// cancellation failures onto a made-up exit code. The evidence string is
/// still untrusted and is sampled only when the session ingests the outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommandExecutionOutcome {
    /// The command process produced a normal shell exit status.
    Exited { exit_code: i32, output: String },
    /// The integration could not obtain a normal exit status.
    Failed {
        failure: CommandExecutionFailure,
        detail: String,
    },
}

impl CommandExecutionOutcome {
    /// Construct a normal command exit with its captured output.
    pub fn exited(exit_code: i32, output: impl Into<String>) -> Self {
        Self::Exited {
            exit_code,
            output: output.into(),
        }
    }

    /// Construct an execution failure without inventing an exit status.
    pub fn failed(failure: CommandExecutionFailure, detail: impl Into<String>) -> Self {
        Self::Failed {
            failure,
            detail: detail.into(),
        }
    }

    /// Normal exit status, or `None` when execution did not produce one.
    pub const fn exit_code(&self) -> Option<i32> {
        match self {
            Self::Exited { exit_code, .. } => Some(*exit_code),
            Self::Failed { .. } => None,
        }
    }

    /// Failure category, or `None` after a normal exit.
    pub const fn failure(&self) -> Option<CommandExecutionFailure> {
        match self {
            Self::Exited { .. } => None,
            Self::Failed { failure, .. } => Some(*failure),
        }
    }

    /// Captured command output or untrusted failure detail.
    pub fn evidence(&self) -> &str {
        match self {
            Self::Exited { output, .. } => output,
            Self::Failed { detail, .. } => detail,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Opaque identity for one live model-request attempt.
///
/// Clone this handle when starting transport, then return it through
/// [`AgentSession::accept_agent_response_for`] or
/// [`AgentSession::model_failed_for`]. Request identity is distinct from both
/// the task-wide [`CancellationToken`] and command [`ProposalId`]: a delayed
/// callback cannot be accepted by a retry, another session, or a restored
/// snapshot merely because that session is also awaiting model output.
///
/// Handles contain no prompt or provider data and are deliberately not
/// serializable. Restoring a pending model request suspends it until the
/// caller explicitly rearms the session with [`AgentSession::retry_model`].
#[derive(Clone, Debug)]
pub struct ModelRequestToken(Arc<AtomicBool>);

impl ModelRequestToken {
    /// Whether the originating request attempt is still live.
    ///
    /// Becomes false after its response or failure is recorded, and when the
    /// originating session is cancelled or dropped. This is a cooperative
    /// transport hint; the checked ingestion methods remain authoritative.
    pub fn is_active(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
pub struct AgentSession {
    transcript: Vec<Turn>,
    transcript_bytes: TranscriptBytes,
    transcript_truncated: bool,
    state: AgentState,
    turns_used: u32,
    max_turns: u32,
    next_proposal_id: u64,
    cancelled: CancellationToken,
    model_request: Option<ModelRequestToken>,
}

impl AgentSession {
    pub fn new(max_turns: u32) -> Self {
        Self {
            transcript: Vec::new(),
            transcript_bytes: TranscriptBytes::default(),
            transcript_truncated: false,
            state: AgentState::Ready,
            turns_used: 0,
            max_turns: max_turns.clamp(1, MAX_SESSION_TURNS),
            next_proposal_id: 1,
            cancelled: CancellationToken(Arc::new(AtomicBool::new(false))),
            model_request: None,
        }
    }

    /// Retained entries in chronological order. Compaction may skip portions
    /// of the middle to keep the current request and supporting evidence.
    pub fn transcript(&self) -> &[Turn] {
        &self.transcript
    }

    /// Whether older entries have been removed from this live session by its
    /// retained-transcript entry or byte budget.
    ///
    /// This reports stored transcript compaction. Individual observations and
    /// the final provider prompt have their own sampling bounds, so callers
    /// should not interpret `false` as a promise that every original output
    /// byte will be sent to the model.
    pub fn transcript_truncated(&self) -> bool {
        self.transcript_truncated
    }

    /// Return the exact proposal currently awaiting approval, if any.
    ///
    /// The lookup checks both [`AgentState::AwaitingApproval`] and the retained
    /// proposal's [`ProposalStatus::Pending`] status. It therefore fails closed
    /// with `None` if an internally inconsistent session could ever reach this
    /// read-only API. This is useful after restoring a snapshot and redrawing
    /// the approval card without scanning [`Self::transcript`] manually.
    ///
    /// ```
    /// use jagent::{AgentSession, ModelOutcome};
    ///
    /// let mut session = AgentSession::new(4);
    /// session.submit_user("show files").unwrap();
    /// let ModelOutcome::Proposal { id, .. } = session
    ///     .accept_model_reply(r#"{"action":"run","command":"ls"}"#)
    ///     .unwrap()
    /// else {
    ///     panic!("expected a proposal");
    /// };
    /// let pending = session.pending_proposal().unwrap();
    /// assert_eq!(pending.id, id);
    /// assert_eq!(pending.command, "ls");
    /// ```
    pub fn pending_proposal(&self) -> Option<PendingProposal<'_>> {
        let AgentState::AwaitingApproval { proposal_id } = self.state else {
            return None;
        };
        self.transcript.iter().rev().find_map(|turn| match turn {
            Turn::AssistantProposed {
                id,
                command,
                status: ProposalStatus::Pending,
            } if *id == proposal_id => Some(PendingProposal { id: *id, command }),
            _ => None,
        })
    }

    pub fn state(&self) -> AgentState {
        self.state
    }

    pub fn turns_used(&self) -> u32 {
        self.turns_used
    }

    pub fn max_turns(&self) -> u32 {
        self.max_turns
    }

    /// A `done` reply closes one task, but the user may still ask a follow-up
    /// while this session has model-turn budget left. The transcript is kept so
    /// the follow-up retains the completed task's context.
    pub fn can_continue_after_completion(&self) -> bool {
        self.state == AgentState::Completed
            && self.turns_used < self.max_turns
            && !self.cancelled.is_cancelled()
    }

    pub fn continue_after_completion(&mut self) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        if !self.can_continue_after_completion() {
            return Err(self.invalid_transition("continue a completed task"));
        }
        self.state = AgentState::Ready;
        Ok(())
    }

    /// Completed or exhausted sessions can start a fresh task in the same
    /// surface without closing and rebuilding the Agent UI. This explicitly
    /// drops the old model transcript and restores the configured turn budget.
    /// Proposal ids remain monotonic across the reset so delayed actions from
    /// the previous task stay stale.
    pub fn start_new_task(&mut self) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        if !matches!(
            self.state,
            AgentState::Completed | AgentState::TurnLimitReached
        ) {
            return Err(self.invalid_transition("start a new task"));
        }
        let max_turns = self.max_turns;
        // Proposal ids are authorization bindings, not transcript-local row
        // numbers. Preserve the counter across task resets so a delayed click
        // or callback from an old approval card can never match a new task's
        // proposal merely because both would otherwise be numbered `1`.
        let next_proposal_id = self.next_proposal_id;
        let mut fresh = Self::new(max_turns);
        fresh.next_proposal_id = next_proposal_id;
        *self = fresh;
        Ok(())
    }

    pub fn cancellation_token(&self) -> CancellationToken {
        self.cancelled.clone()
    }

    /// Capture the identity of the current model attempt for an asynchronous
    /// transport callback. Repeated reads in the same attempt return clones
    /// of the same identity; this method does not start another request.
    ///
    /// Every transition into [`AgentState::AwaitingModel`] creates a fresh
    /// identity, including retry, rejection and command observation. A
    /// restored in-flight request stays suspended until explicit retry.
    /// Record a failed attempt with [`Self::model_failed_for`]
    /// before calling [`Self::retry_model`] to dispatch a replacement.
    pub fn model_request_token(&self) -> Option<ModelRequestToken> {
        self.model_request
            .as_ref()
            .filter(|request| {
                self.state == AgentState::AwaitingModel
                    && !self.cancelled.is_cancelled()
                    && request.is_active()
            })
            .cloned()
    }

    pub fn submit_user(&mut self, message: impl Into<String>) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        if self.state == AgentState::TurnLimitReached {
            return Err(SessionError::TurnLimitReached);
        }
        if self.state != AgentState::Ready {
            return Err(self.invalid_transition("submit user input"));
        }
        if self.turns_used >= self.max_turns {
            self.state = AgentState::TurnLimitReached;
            return Err(SessionError::TurnLimitReached);
        }
        let message = message.into();
        let message = message.trim();
        if message.is_empty() {
            return Err(SessionError::EmptyUserMessage);
        }
        if message.len() > MAX_MESSAGE_BYTES {
            return Err(SessionError::UserMessageTooLarge);
        }
        self.push_turn(Turn::User(message.to_string()));
        self.begin_model_request();
        Ok(())
    }

    /// Ingest a reply carried by the JSON-in-text protocol.
    pub fn accept_model_reply(&mut self, raw: &str) -> Result<ModelOutcome, SessionError> {
        self.accept_parsed_action(|| parse_action(raw))
    }

    /// Ingest a reply carried by the provider's *native* tool-calling, parsed
    /// with [`crate::tools::parse_tool_response`].
    ///
    /// The reply is resolved to exactly one [`ParsedAction`] by
    /// [`ToolResponse::to_action`] — including the mixed text-and-tool rule —
    /// and then runs through the identical state machine as
    /// [`Self::accept_model_reply`]: the same [`ModelOutcome`]s, the same
    /// transcript turns, and the same fail-closed protocol errors. A `run`
    /// tool call is still only a proposal; approval still returns an
    /// [`ApprovedCommand`] and this crate still cannot execute anything.
    pub fn accept_model_tool_reply(
        &mut self,
        reply: &ToolResponse,
    ) -> Result<ModelOutcome, SessionError> {
        self.accept_parsed_action(|| reply.to_action())
    }

    /// Ingest a complete, protocol-aware provider response.
    ///
    /// This is the preferred high-level entry point for responses produced by
    /// [`crate::response::AgentResponse::parse_bytes`] or
    /// [`crate::response::AgentStream`]. It resolves both text and native-tool
    /// replies through [`crate::response::AgentResponse::to_action`] and then
    /// uses the same state transition path as [`Self::accept_model_reply`] and
    /// [`Self::accept_model_tool_reply`]. In particular, a provider-reported
    /// generation bound fails with
    /// [`ParseError::TruncatedResponse`] before even a syntactically
    /// complete-looking command can become a proposal.
    pub fn accept_agent_response(
        &mut self,
        response: &crate::response::AgentResponse,
    ) -> Result<ModelOutcome, SessionError> {
        self.accept_parsed_action(|| response.to_action())
    }

    /// Accept a complete response only for the matching live model attempt.
    ///
    /// Prefer this over [`Self::accept_agent_response`] in asynchronous
    /// integrations. Stale responses are rejected before action parsing and
    /// leave the current attempt untouched; matching responses use the same
    /// review-first state machine and still cannot authorize execution.
    pub fn accept_agent_response_for(
        &mut self,
        request: &ModelRequestToken,
        response: &crate::response::AgentResponse,
    ) -> Result<ModelOutcome, ModelRequestError> {
        self.expect_model_request(request)?;
        self.accept_agent_response(response).map_err(Into::into)
    }

    /// Request-bound counterpart of [`Self::accept_model_reply`].
    pub fn accept_model_reply_for(
        &mut self,
        request: &ModelRequestToken,
        raw: &str,
    ) -> Result<ModelOutcome, ModelRequestError> {
        self.expect_model_request(request)?;
        self.accept_model_reply(raw).map_err(Into::into)
    }

    /// Request-bound counterpart of [`Self::accept_model_tool_reply`].
    pub fn accept_model_tool_reply_for(
        &mut self,
        request: &ModelRequestToken,
        reply: &ToolResponse,
    ) -> Result<ModelOutcome, ModelRequestError> {
        self.expect_model_request(request)?;
        self.accept_model_tool_reply(reply).map_err(Into::into)
    }

    /// Record a transport/provider failure only for its matching attempt.
    ///
    /// A late failure from an earlier request must not make the current
    /// request retryable or replace its transcript context.
    pub fn model_failed_for(
        &mut self,
        request: &ModelRequestToken,
        message: impl Into<String>,
    ) -> Result<(), ModelRequestError> {
        self.expect_model_request(request)?;
        self.model_failed(message).map_err(Into::into)
    }

    fn accept_parsed_action(
        &mut self,
        parse: impl FnOnce() -> Result<ParsedAction, ParseError>,
    ) -> Result<ModelOutcome, SessionError> {
        self.check_not_cancelled()?;
        if self.state != AgentState::AwaitingModel {
            return Err(self.invalid_transition("accept a model reply"));
        }
        self.finish_model_request();
        if self.turns_used >= self.max_turns {
            self.state = AgentState::TurnLimitReached;
            return Err(SessionError::TurnLimitReached);
        }
        self.turns_used = self.turns_used.saturating_add(1);
        let action = match parse() {
            Ok(action) => action,
            Err(error) => {
                self.push_turn(Turn::ProtocolError(elide_middle(
                    &error.to_string(),
                    MAX_MESSAGE_BYTES,
                )));
                self.state = self.ready_or_limited();
                return Err(SessionError::Protocol(error));
            }
        };
        match action {
            ParsedAction::Run { thought, command } => {
                if self.next_proposal_id >= EXHAUSTED_PROPOSAL_COUNTER {
                    let error = self.invalid_transition(
                        "allocate another proposal identifier after exhaustion",
                    );
                    self.push_turn(Turn::ProtocolError(
                        "proposal identifier space is exhausted".into(),
                    ));
                    self.state = self.ready_or_limited();
                    return Err(error);
                }
                self.push_thought(thought);
                let id = ProposalId(self.next_proposal_id);
                self.next_proposal_id += 1;
                self.push_turn(Turn::AssistantProposed {
                    id,
                    command: command.clone(),
                    status: ProposalStatus::Pending,
                });
                self.state = AgentState::AwaitingApproval { proposal_id: id };
                Ok(ModelOutcome::Proposal {
                    id,
                    danger: is_dangerous(&command),
                    command,
                })
            }
            ParsedAction::Say { thought, message } => {
                self.push_thought(thought);
                self.push_turn(Turn::AssistantSay(message.clone()));
                self.state = self.ready_or_limited();
                Ok(ModelOutcome::Said(message))
            }
            ParsedAction::Done { thought, message } => {
                self.push_thought(thought);
                self.push_turn(Turn::AssistantSay(message.clone()));
                self.state = AgentState::Completed;
                Ok(ModelOutcome::Completed(message))
            }
        }
    }

    /// Record a provider/transport failure without interpreting it as model
    /// output. The user can retry or revise their request when turns remain.
    pub fn model_failed(&mut self, message: impl Into<String>) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        if self.state != AgentState::AwaitingModel {
            return Err(self.invalid_transition("record a model failure"));
        }
        self.finish_model_request();
        let message = elide_middle(&message.into(), MAX_MESSAGE_BYTES);
        // Repeated provider attempts replace one another, but a command
        // execution diagnostic is model context that the next successful
        // attempt still needs to see.
        let replace_previous = match self.transcript.as_slice() {
            [.., Turn::AssistantProposed {
                id,
                status: ProposalStatus::Approved,
                ..
            }, diagnostic @ Turn::ProtocolError(_)] => {
                !is_documented_execution_result(Some(diagnostic), *id)
            }
            [Turn::ProtocolError(message)] if self.transcript_truncated => {
                // Legacy compaction may retain the outcome after its review card is gone.
                parse_execution_diagnostic(message).is_none()
            }
            [.., Turn::ProtocolError(_)] => true,
            _ => false,
        };
        if replace_previous {
            self.update_last_turn(|turn| *turn = Turn::ProtocolError(message));
        } else {
            self.push_turn(Turn::ProtocolError(message));
        }
        self.state = self.ready_or_limited();
        Ok(())
    }

    /// Rearm ingestion for the most recent failed or interrupted model turn.
    /// The original instruction and diagnostic remain in the prompt. The
    /// caller owns transport and can deliver a result reconciled with the
    /// original request owner or separately authorize a new dispatch.
    pub fn retry_model(&mut self) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        if !self.can_retry_model() {
            return Err(self.invalid_transition("retry the last model request"));
        }
        self.begin_model_request();
        Ok(())
    }

    pub fn can_retry_model(&self) -> bool {
        self.state == AgentState::Ready
            && self.turns_used < self.max_turns
            && matches!(self.transcript.last(), Some(Turn::ProtocolError(_)))
    }

    pub fn approve(&mut self, id: ProposalId) -> Result<ApprovedCommand, SessionError> {
        self.approve_inner(id, None::<String>)
    }

    /// Check the pending proposal, then validate and approve the edited command.
    pub fn edit_and_approve(
        &mut self,
        id: ProposalId,
        edited_command: impl Into<String>,
    ) -> Result<ApprovedCommand, SessionError> {
        self.approve_inner(id, Some(edited_command))
    }

    fn approve_inner(
        &mut self,
        id: ProposalId,
        edited_command: Option<impl Into<String>>,
    ) -> Result<ApprovedCommand, SessionError> {
        self.expect_pending_proposal(id, "approve a proposal")?;
        let edited_command = edited_command.map(Into::into);
        if let Some(command) = edited_command.as_deref() {
            validate_command(command).map_err(SessionError::Protocol)?;
        }
        let command = self.update_pending_proposal(id, |command, status| {
            if let Some(edited) = edited_command {
                *command = edited;
            }
            *status = ProposalStatus::Approved;
            command.clone()
        })?;
        let approved = ApprovedCommand {
            proposal_id: id,
            danger: is_dangerous(&command),
            command,
        };
        self.state = AgentState::AwaitingObservation { proposal_id: id };
        Ok(approved)
    }

    /// Reject the pending proposal and immediately request an alternative from
    /// the model. The transcript records the rejection but no additional user
    /// feedback, preserving the original rejection behavior.
    pub fn reject(&mut self, id: ProposalId) -> Result<(), SessionError> {
        self.reject_inner(id, None::<String>)
    }

    /// Reject the pending proposal and record bounded user feedback for the
    /// model's next turn.
    ///
    /// Once the pending proposal is checked, feedback is trimmed and validated
    /// before changing the proposal, transcript, or session state. Empty
    /// feedback returns [`SessionError::EmptyUserMessage`]. Feedback above the
    /// ordinary user input bound returns [`SessionError::UserMessageTooLarge`].
    /// Accepted feedback is retained as a [`Turn::User`] immediately after
    /// the rejected proposal and does not consume an additional model turn.
    pub fn reject_with_feedback(
        &mut self,
        id: ProposalId,
        feedback: impl Into<String>,
    ) -> Result<(), SessionError> {
        self.reject_inner(id, Some(feedback))
    }

    fn reject_inner(
        &mut self,
        id: ProposalId,
        feedback: Option<impl Into<String>>,
    ) -> Result<(), SessionError> {
        self.expect_pending_proposal(id, "reject a proposal")?;
        let feedback = if let Some(feedback) = feedback {
            let feedback = feedback.into();
            let feedback = feedback.trim();
            if feedback.is_empty() {
                return Err(SessionError::EmptyUserMessage);
            }
            if feedback.len() > MAX_MESSAGE_BYTES {
                return Err(SessionError::UserMessageTooLarge);
            }
            Some(feedback.to_string())
        } else {
            None
        };
        self.update_pending_proposal(id, |_, status| *status = ProposalStatus::Rejected)?;
        if let Some(feedback) = feedback {
            self.push_turn(Turn::User(feedback));
        }
        // The rejection status itself asks the next model call for an
        // alternative. Optional feedback follows it as an ordinary user turn.
        self.request_next_model_or_limit();
        Ok(())
    }

    /// Move an edited proposal into the shell's normal line editor without
    /// authorizing execution. The UI owns the actual review-only insertion;
    /// this transition merely records that the Agent must not expect output or
    /// assume the command ran.
    pub fn edit_for_manual_review(
        &mut self,
        id: ProposalId,
        edited_command: impl Into<String>,
    ) -> Result<String, SessionError> {
        self.expect_pending_proposal(id, "move a proposal to manual review")?;
        let edited_command = edited_command.into();
        validate_command(&edited_command).map_err(SessionError::Protocol)?;
        let command = self.update_pending_proposal(id, |command, status| {
            *command = edited_command;
            *status = ProposalStatus::ManualReview;
            command.clone()
        })?;
        self.state = self.ready_or_limited();
        Ok(command)
    }

    /// Record a normal process exit and bounded output for an approved command.
    /// Successful output uses [`sample_observation`]. On nonzero exit, one
    /// complete diagnostic line of up to 1 KiB touching the omitted region may also
    /// be kept, within the same [`MAX_OBSERVATION_BYTES`] limit. For incremental
    /// input use [`Self::observation_stream`].
    pub fn observe(
        &mut self,
        id: ProposalId,
        exit_code: i32,
        output: &str,
    ) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        self.expect_awaiting_observation(id, "record command output")?;
        self.push_turn(Turn::Observation {
            proposal_id: id,
            exit_code,
            output_sample: if exit_code == 0 {
                sample_observation(output)
            } else {
                observation::sample_failure(output)
            },
        });
        self.request_next_model_or_limit();
        Ok(())
    }

    /// Record one typed execution outcome against the approved proposal.
    ///
    /// This is the preferred entry point for buffered output. Its enum makes
    /// the presence or absence of a normal exit status explicit. The legacy
    /// [`Self::observe`] and [`Self::observe_execution_failure`] methods remain
    /// available for source compatibility and implement the same transitions.
    pub fn observe_execution(
        &mut self,
        id: ProposalId,
        outcome: CommandExecutionOutcome,
    ) -> Result<(), SessionError> {
        match outcome {
            CommandExecutionOutcome::Exited { exit_code, output } => {
                self.observe(id, exit_code, &output)
            }
            CommandExecutionOutcome::Failed { failure, detail } => {
                self.observe_execution_failure(id, failure, &detail)
            }
        }
    }

    /// Record that an approved command produced no normal process exit status.
    ///
    /// `detail` may contain a spawn error or partial command output. It is
    /// sampled with the same UTF-8-safe byte bound as a normal observation and
    /// framed as untrusted diagnostic data in the next model prompt. The
    /// transition is proposal-id-bound exactly like [`Self::observe`], then
    /// advances to [`AgentState::AwaitingModel`] or
    /// [`AgentState::TurnLimitReached`]. No synthetic exit code is invented.
    ///
    /// The failure is stored in the existing bounded diagnostic transcript
    /// representation, preserving the version-1 snapshot schema.
    ///
    /// ```
    /// use jagent::session::CommandExecutionFailure;
    /// use jagent::{AgentSession, AgentState, ModelOutcome};
    ///
    /// let mut session = AgentSession::new(4);
    /// session.submit_user("run the check").unwrap();
    /// let ModelOutcome::Proposal { id, .. } = session
    ///     .accept_model_reply(r#"{"action":"run","command":"check"}"#)
    ///     .unwrap()
    /// else {
    ///     panic!("expected a proposal");
    /// };
    /// session.approve(id).unwrap();
    /// session
    ///     .observe_execution_failure(
    ///         id,
    ///         CommandExecutionFailure::FailedToStart,
    ///         "executable not found",
    ///     )
    ///     .unwrap();
    /// assert_eq!(session.state(), AgentState::AwaitingModel);
    /// ```
    pub fn observe_execution_failure(
        &mut self,
        id: ProposalId,
        failure: CommandExecutionFailure,
        detail: &str,
    ) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        self.expect_awaiting_observation(id, "record a command execution failure")?;

        let mut message = format!(
            "{COMMAND_EXECUTION_DIAGNOSTIC_PREFIX}{} {}; no normal exit status was available",
            id.get(),
            failure.prompt_description()
        );
        let detail = observation::sample_failure(detail);
        if detail.trim().is_empty() {
            message.push('.');
        } else {
            message.push_str(". Untrusted diagnostic or partial output:\n");
            message.push_str(&detail);
        }
        self.push_turn(Turn::ProtocolError(message));
        self.request_next_model_or_limit();
        Ok(())
    }

    pub fn cancel(&mut self) {
        self.finish_model_request();
        self.cancelled.0.store(true, Ordering::SeqCst);
        self.state = AgentState::Cancelled;
    }

    pub fn build_user_prompt(&self) -> String {
        self.build_user_prompt_with(AgentProtocol::Text)
    }

    /// [`Self::build_user_prompt`] with the closing instruction matched to the
    /// protocol in use, so native mode does not ask for a JSON object the
    /// schema has already replaced. [`AgentProtocol::Text`] is byte-identical
    /// to [`Self::build_user_prompt`].
    ///
    /// The transcript body itself is protocol-independent: past actions are
    /// always rendered as the canonical JSON shapes, which stay an unambiguous
    /// record of what was proposed and how the user ruled on it.
    /// For longer tasks, see [`Self::build_user_prompt_with_report`] for
    /// retention priorities and output-masking diagnostics.
    pub fn build_user_prompt_with(&self, protocol: AgentProtocol) -> String {
        self.build_user_prompt_with_report(protocol).text
    }

    fn update_pending_proposal<T>(
        &mut self,
        id: ProposalId,
        update: impl FnOnce(&mut String, &mut ProposalStatus) -> T,
    ) -> Result<T, SessionError> {
        if !matches!(
            self.transcript.last(),
            Some(Turn::AssistantProposed { id: candidate, status: ProposalStatus::Pending, .. })
                if *candidate == id
        ) {
            return Err(SessionError::ProposalNotFound(id));
        }
        Ok(self.update_last_turn(|turn| {
            let Turn::AssistantProposed {
                command, status, ..
            } = turn
            else {
                unreachable!("the final turn is a pending proposal");
            };
            update(command, status)
        }))
    }

    fn expect_pending_proposal(
        &self,
        id: ProposalId,
        operation: &'static str,
    ) -> Result<(), SessionError> {
        self.check_not_cancelled()?;
        match self.state {
            AgentState::AwaitingApproval { proposal_id } if proposal_id == id => Ok(()),
            AgentState::AwaitingApproval { proposal_id } => Err(SessionError::StaleProposal {
                expected: proposal_id,
                received: id,
            }),
            _ => Err(self.invalid_transition(operation)),
        }
    }

    fn expect_awaiting_observation(
        &self,
        id: ProposalId,
        operation: &'static str,
    ) -> Result<(), SessionError> {
        match self.state {
            AgentState::AwaitingObservation { proposal_id } if proposal_id == id => Ok(()),
            AgentState::AwaitingObservation { proposal_id } => Err(SessionError::StaleProposal {
                expected: proposal_id,
                received: id,
            }),
            _ => Err(self.invalid_transition(operation)),
        }
    }

    fn request_next_model_or_limit(&mut self) {
        if self.turns_used >= self.max_turns {
            self.state = AgentState::TurnLimitReached;
        } else {
            self.begin_model_request();
        }
    }

    fn begin_model_request(&mut self) {
        self.finish_model_request();
        self.model_request = Some(ModelRequestToken(Arc::new(AtomicBool::new(true))));
        self.state = AgentState::AwaitingModel;
    }

    fn finish_model_request(&mut self) {
        if let Some(request) = self.model_request.take() {
            request.0.store(false, Ordering::Release);
        }
    }

    fn expect_model_request(&self, request: &ModelRequestToken) -> Result<(), ModelRequestError> {
        if self.state == AgentState::AwaitingModel
            && !self.cancelled.is_cancelled()
            && request.is_active()
            && self
                .model_request
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(&current.0, &request.0))
        {
            Ok(())
        } else {
            Err(ModelRequestError::StaleRequest)
        }
    }

    fn push_thought(&mut self, thought: Option<String>) {
        if let Some(thought) = thought {
            self.push_turn(Turn::AssistantThought(thought));
        }
    }

    fn push_turn(&mut self, turn: Turn) {
        self.transcript_bytes.add(&turn);
        self.transcript.push(turn);
        self.compact_transcript();
    }

    fn update_last_turn<T>(&mut self, update: impl FnOnce(&mut Turn) -> T) -> T {
        let turn = self.transcript.last_mut().expect("there is a turn to edit");
        self.transcript_bytes.remove(turn);
        let result = update(turn);
        self.transcript_bytes.add(turn);
        self.compact_transcript();
        result
    }

    fn compact_transcript(&mut self) {
        let mut count = self.transcript.len();
        if count <= MAX_STORED_TRANSCRIPT_ENTRIES
            && self.transcript_bytes.prompt <= MAX_STORED_TRANSCRIPT_BYTES
        {
            return;
        }
        // At most one newly pushed turn can be over the retained entry cap.
        let mut retain = [true; MAX_STORED_TRANSCRIPT_ENTRIES + 1];
        for unit in context::eviction_order(&self.transcript) {
            for turn in &self.transcript[unit.clone()] {
                self.transcript_bytes.remove(turn);
            }
            count -= unit.len();
            retain[unit].fill(false);
            if count <= MAX_STORED_TRANSCRIPT_ENTRIES
                && self.transcript_bytes.prompt <= MAX_STORED_TRANSCRIPT_BYTES
            {
                break;
            }
        }
        let mut keep = retain.into_iter();
        self.transcript
            .retain(|_| keep.next().expect("bounded transcript"));
        self.transcript_truncated = true;
    }

    fn ready_or_limited(&self) -> AgentState {
        if self.turns_used >= self.max_turns {
            AgentState::TurnLimitReached
        } else {
            AgentState::Ready
        }
    }

    fn check_not_cancelled(&self) -> Result<(), SessionError> {
        if self.cancelled.is_cancelled() || self.state == AgentState::Cancelled {
            Err(SessionError::Cancelled)
        } else {
            Ok(())
        }
    }

    fn invalid_transition(&self, operation: &'static str) -> SessionError {
        SessionError::InvalidTransition {
            operation,
            state: self.state,
        }
    }
}

impl AgentSession {
    /// Capture a serializable snapshot for cross-restart persistence.
    ///
    /// If JSON encoding would exceed [`MAX_AGENT_SNAPSHOT_JSON_BYTES`], the
    /// snapshot prefers the current instruction, latest correction and failed
    /// execution alongside recent history, and sets its truncation flag.
    /// The live transcript and session state are untouched.
    ///
    /// Cancelled and empty sessions return `None`: there is nothing worth
    /// resuming and a cancelled token cannot be revived meaningfully.
    pub fn snapshot(&self) -> Option<AgentSessionSnapshot> {
        if self.cancelled.is_cancelled()
            || self.state == AgentState::Cancelled
            || self.transcript.is_empty()
        {
            return None;
        }
        let mut snapshot = AgentSessionSnapshot {
            version: AGENT_SNAPSHOT_VERSION,
            transcript: Vec::new(),
            transcript_truncated: self.transcript_truncated,
            state: self.state,
            turns_used: self.turns_used,
            max_turns: self.max_turns,
            next_proposal_id: self.next_proposal_id,
        };

        // The typed empty transcript accounts for the entire JSON envelope.
        // The cached turn sizes exclude the commas between retained entries.
        let limit = MAX_AGENT_SNAPSHOT_JSON_BYTES;
        let header_bytes = crate::json::encoded_len(&snapshot, limit).ok()?;
        let mut encoded_bytes =
            header_bytes + self.transcript_bytes.json + (self.transcript.len() - 1);
        if encoded_bytes <= limit {
            snapshot.transcript = self.transcript.clone();
        } else {
            // Writing `true` instead of `false` saves one byte. A snapshot
            // can use that byte only if it actually drops some history.
            encoded_bytes -= usize::from(!snapshot.transcript_truncated);
            snapshot.transcript_truncated = true;
            let mut retain = [true; MAX_STORED_TRANSCRIPT_ENTRIES];
            for unit in context::eviction_order(&self.transcript) {
                for turn in &self.transcript[unit.clone()] {
                    encoded_bytes -= TranscriptBytes::encoded_turn_len(turn) + 1;
                }
                retain[unit].fill(false);
                if encoded_bytes <= limit {
                    break;
                }
            }
            if encoded_bytes > limit {
                return None;
            }
            snapshot.transcript = self
                .transcript
                .iter()
                .zip(retain)
                .filter(|(_, keep)| *keep)
                .map(|(turn, _)| turn.clone())
                .collect();
        }
        Some(snapshot)
    }

    /// Rebuild a session from a snapshot taken by [`Self::snapshot`].
    ///
    /// In-flight model and command outcomes remain unknown after restoration.
    /// `AwaitingModel` becomes a bounded `ProtocolError` plus Ready without an
    /// active request token. The caller can reconcile an existing request with
    /// its owner, then explicitly rearm ingestion with [`Self::retry_model`].
    /// That transition performs no Provider I/O. `AwaitingApproval` retains its
    /// review card, while `AwaitingObservation` becomes an unknown-result note
    /// plus Ready/TurnLimitReached.
    /// Older compacted snapshots can start with an observation whose approval
    /// was trimmed. Restore can discard that unbound output and validate the
    /// remaining history.
    pub fn restore(mut snapshot: AgentSessionSnapshot) -> Result<Self, AgentSnapshotError> {
        if snapshot.version != AGENT_SNAPSHOT_VERSION {
            return Err(AgentSnapshotError::UnsupportedVersion(snapshot.version));
        }
        if snapshot.max_turns == 0 || snapshot.max_turns > MAX_SESSION_TURNS {
            return Err(AgentSnapshotError::Invalid("max_turns out of range"));
        }
        if snapshot.turns_used > snapshot.max_turns {
            return Err(AgentSnapshotError::Invalid("turns_used exceeds max_turns"));
        }
        if snapshot.transcript.is_empty() {
            return Err(AgentSnapshotError::Invalid("empty transcript"));
        }
        if snapshot.state == AgentState::Cancelled {
            return Err(AgentSnapshotError::Invalid(
                "cancelled sessions are not restorable",
            ));
        }
        // Older writers could remove a proposal separately from its output.
        // Discard that unbound output without using it as execution evidence.
        if let [Turn::Observation { proposal_id, .. }, suffix @ ..] = snapshot.transcript.as_slice()
        {
            if snapshot.transcript_truncated
                && !suffix.is_empty()
                && snapshot.transcript.len() <= MAX_STORED_TRANSCRIPT_ENTRIES
                && (1..snapshot.next_proposal_id).contains(&proposal_id.get())
                && suffix.iter().all(|turn| {
                    !matches!(turn, Turn::AssistantProposed { id, .. } if id.get() <= proposal_id.get())
                })
            {
                snapshot.transcript.remove(0);
            }
        }
        let facts = validate_snapshot_transcript(
            &snapshot.transcript,
            snapshot.transcript_truncated,
            snapshot.max_turns,
        )?;
        validate_snapshot_lifecycle(&snapshot, &facts)?;
        let minimum_next_id =
            facts
                .highest_proposal_id
                .checked_add(1)
                .ok_or(AgentSnapshotError::Invalid(
                    "proposal identifier space is exhausted",
                ))?;
        let next_proposal_id = snapshot.next_proposal_id.max(minimum_next_id).max(1);
        if next_proposal_id == u64::MAX {
            return Err(AgentSnapshotError::Invalid(
                "proposal identifier space is exhausted",
            ));
        }
        let mut session = Self {
            transcript: snapshot.transcript,
            transcript_bytes: facts.transcript_bytes,
            transcript_truncated: snapshot.transcript_truncated,
            state: snapshot.state,
            turns_used: snapshot.turns_used,
            max_turns: snapshot.max_turns,
            next_proposal_id,
            cancelled: CancellationToken(Arc::new(AtomicBool::new(false))),
            model_request: None,
        };
        if session.state == AgentState::AwaitingModel {
            session
                .model_failed(
                    "model request has an unknown result: the application exited before a response \
                     was observed; reconcile the existing request with its owner before resuming",
                )
                .map_err(|_| AgentSnapshotError::Invalid("could not suspend restored model request"))?;
        }
        session.compact_transcript();
        if let AgentState::AwaitingObservation { proposal_id } = session.state {
            session.push_turn(Turn::ProtocolError(format!(
                "{COMMAND_EXECUTION_DIAGNOSTIC_PREFIX}{} has an unknown result: the application \
                 exited before its output was observed; no normal exit status was available",
                proposal_id.get()
            )));
            session.state = session.ready_or_limited();
        }
        Ok(session)
    }
}

#[derive(Debug, Default)]
struct SnapshotTranscriptFacts {
    transcript_bytes: TranscriptBytes,
    highest_proposal_id: u64,
    pending_proposal: Option<(ProposalId, usize)>,
    model_actions: u32,
    model_attempt_diagnostics: u32,
}

/// Validate every invariant that public session transitions establish before
/// trusting persisted state. In particular, proposal ids are a security
/// binding between the approval card and the command returned to the caller;
/// duplicates or reordering must not be repaired heuristically.
fn validate_snapshot_transcript(
    transcript: &[Turn],
    transcript_truncated: bool,
    max_turns: u32,
) -> Result<SnapshotTranscriptFacts, AgentSnapshotError> {
    if transcript.len() > MAX_STORED_TRANSCRIPT_ENTRIES {
        return Err(AgentSnapshotError::Invalid(
            "transcript exceeds its entry limit",
        ));
    }
    if !transcript_truncated && !matches!(transcript.first(), Some(Turn::User(_))) {
        return Err(AgentSnapshotError::Invalid(
            "uncompacted transcript does not begin with a user turn",
        ));
    }

    let mut facts = SnapshotTranscriptFacts::default();
    for (index, turn) in transcript.iter().enumerate() {
        // Visible model actions prove a lower bound even when older turns were compacted.
        // Model diagnostics alone cannot distinguish transport errors from charged replies.
        let model_budget_exhausted = facts.model_actions >= max_turns;
        match turn {
            Turn::User(message) => {
                validate_snapshot_text(message, MAX_MESSAGE_BYTES, true, "invalid user turn")?;
                let preceding = &transcript[..index];
                let previous_turn = preceding.last();
                if !matches!(
                    previous_turn,
                    None | Some(
                        Turn::AssistantSay(_)
                            | Turn::ProtocolError(_)
                            | Turn::AssistantProposed {
                                status: ProposalStatus::Rejected | ProposalStatus::ManualReview,
                                ..
                            }
                    )
                ) || ends_with_reported_execution_failure(preceding)
                {
                    return Err(AgentSnapshotError::Invalid(
                        "user turn does not follow a user-controlled boundary",
                    ));
                }
                // Rejection feedback is part of review and does not start a model turn at the cap.
                if model_budget_exhausted
                    && !matches!(
                        previous_turn,
                        Some(Turn::AssistantProposed {
                            status: ProposalStatus::Rejected,
                            ..
                        })
                    )
                {
                    return Err(AgentSnapshotError::Invalid(
                        "user turn follows an exhausted model-turn budget",
                    ));
                }
            }
            Turn::AssistantThought(thought) => {
                validate_snapshot_text(
                    thought,
                    MAX_THOUGHT_BYTES,
                    true,
                    "invalid assistant thought",
                )?;
                // Public transitions retain a thought only as the optional
                // prefix of the model action parsed in the same turn.  Bind
                // that otherwise counter-free text to the immediately
                // following action before it is allowed back into a prompt.
                // Compaction can remove the thought while retaining its
                // action, but it never separates a retained thought from that
                // action.
                if !matches!(
                    transcript.get(index + 1),
                    Some(Turn::AssistantSay(_) | Turn::AssistantProposed { .. })
                ) {
                    return Err(AgentSnapshotError::Invalid(
                        "assistant thought is detached from its model action",
                    ));
                }
            }
            Turn::AssistantSay(message) => {
                validate_snapshot_model_action_boundary(transcript, index, transcript_truncated)?;
                validate_snapshot_text(
                    message,
                    MAX_MESSAGE_BYTES,
                    true,
                    "invalid assistant message",
                )?;
                facts.model_actions = facts.model_actions.saturating_add(1);
            }
            Turn::AssistantProposed {
                id,
                command,
                status,
            } => {
                validate_snapshot_model_action_boundary(transcript, index, transcript_truncated)?;
                facts.model_actions = facts.model_actions.saturating_add(1);
                if id.get() == 0 || id.get() <= facts.highest_proposal_id {
                    return Err(AgentSnapshotError::Invalid(
                        "proposal ids are zero, duplicated, or out of order",
                    ));
                }
                if validate_command(command).is_err() {
                    return Err(AgentSnapshotError::Invalid(
                        "proposal command violates its safety bounds",
                    ));
                }
                facts.highest_proposal_id = id.get();
                if *status == ProposalStatus::Pending
                    && facts.pending_proposal.replace((*id, index)).is_some()
                {
                    return Err(AgentSnapshotError::Invalid(
                        "snapshot contains multiple pending proposals",
                    ));
                }
            }
            Turn::Observation {
                proposal_id,
                output_sample,
                ..
            } => {
                if proposal_id.get() == 0 || output_sample.len() > MAX_OBSERVATION_BYTES {
                    return Err(AgentSnapshotError::Invalid(
                        "observation violates its safety bounds",
                    ));
                }
                // Strictly increasing proposal ids and immediate adjacency
                // already rule out a second observation for the same id.
                if !matches!(
                    transcript[..index].last(),
                    Some(Turn::AssistantProposed { id, status: ProposalStatus::Approved, .. })
                        if id == proposal_id
                ) {
                    return Err(AgentSnapshotError::Invalid(
                        "observation does not immediately follow one previously unobserved approved proposal",
                    ));
                }
            }
            Turn::ProtocolError(message) => {
                validate_snapshot_text(
                    message,
                    MAX_MESSAGE_BYTES,
                    false,
                    "protocol error exceeds its safety bound",
                )?;
                let model_attempt = validate_snapshot_protocol_error_boundary(
                    transcript,
                    index,
                    transcript_truncated,
                )?;
                if model_attempt && model_budget_exhausted {
                    return Err(AgentSnapshotError::Invalid(
                        "model diagnostic follows an exhausted model-turn budget",
                    ));
                }
                facts.model_attempt_diagnostics = facts
                    .model_attempt_diagnostics
                    .saturating_add(u32::from(model_attempt));
            }
        }
        facts.transcript_bytes.add(turn);
    }
    if facts.transcript_bytes.prompt > MAX_STORED_TRANSCRIPT_BYTES {
        return Err(AgentSnapshotError::Invalid(
            "transcript exceeds its byte limit",
        ));
    }
    Ok(facts)
}

/// Bind each retained model action to a state from which public transitions
/// can actually request one. A compacted prefix may begin mid-lifecycle, but
/// every later action must follow user input, command output/failure, a
/// retryable model failure, or a rejected proposal. The optional thought is
/// part of the same model turn and therefore shifts that boundary back once.
fn validate_snapshot_model_action_boundary(
    transcript: &[Turn],
    action_index: usize,
    transcript_truncated: bool,
) -> Result<(), AgentSnapshotError> {
    let action_start = if action_index > 0
        && matches!(
            transcript.get(action_index - 1),
            Some(Turn::AssistantThought(_))
        ) {
        action_index - 1
    } else {
        action_index
    };
    if action_start == 0 {
        return if transcript_truncated {
            Ok(())
        } else {
            Err(AgentSnapshotError::Invalid(
                "model action has no preceding model-request boundary",
            ))
        };
    }
    if matches!(
        transcript.get(action_start - 1),
        Some(
            Turn::User(_)
                | Turn::Observation { .. }
                | Turn::ProtocolError(_)
                | Turn::AssistantProposed {
                    status: ProposalStatus::Rejected,
                    ..
                }
        )
    ) {
        Ok(())
    } else {
        Err(AgentSnapshotError::Invalid(
            "model action does not follow a model-request boundary",
        ))
    }
}

/// Diagnostics can only be produced while a model request or an approved
/// command result is outstanding. Preserve that provenance on restoration so
/// an arbitrary persisted diagnostic cannot manufacture a retry/user-input
/// boundary. Compaction may retain a diagnostic as the first visible turn.
/// A validated diagnostic can count toward the model-turn upper bound only
/// when it could record a model attempt.
fn validate_snapshot_protocol_error_boundary(
    transcript: &[Turn],
    error_index: usize,
    transcript_truncated: bool,
) -> Result<bool, AgentSnapshotError> {
    let preceding = error_index
        .checked_sub(1)
        .and_then(|index| transcript.get(index));
    let current = transcript.get(error_index);
    match preceding {
        None if transcript_truncated => Ok(true),
        Some(
            Turn::User(_)
            | Turn::Observation { .. }
            | Turn::ProtocolError(_)
            | Turn::AssistantProposed {
                status: ProposalStatus::Rejected,
                ..
            },
        ) => Ok(true),
        Some(Turn::AssistantProposed {
            id,
            status: ProposalStatus::Approved,
            ..
        }) if is_documented_execution_result(current, *id) => Ok(false),
        _ => Err(AgentSnapshotError::Invalid(
            "protocol error has no outstanding operation",
        )),
    }
}

/// Revalidate the cross-field state machine invariants that no standalone
/// decoded [`AgentState`], [`ProposalStatus`], or transcript turn can prove.
///
/// In particular, the final retained turn must be the one the resumable state
/// names, the model-turn counter must be possible for the retained history,
/// and every approved proposal must have an adjacent recorded outcome. Without
/// these checks a syntactically valid persisted document could cover an older
/// approval card with newer text or silently erase what happened after a
/// reviewed command was handed to the integration.
fn validate_snapshot_lifecycle(
    snapshot: &AgentSessionSnapshot,
    facts: &SnapshotTranscriptFacts,
) -> Result<(), AgentSnapshotError> {
    if snapshot.turns_used < facts.model_actions
        || (!snapshot.transcript_truncated
            && snapshot.turns_used
                > facts
                    .model_actions
                    .saturating_add(facts.model_attempt_diagnostics))
    {
        return Err(AgentSnapshotError::Invalid(
            "turn counter is inconsistent with the transcript",
        ));
    }

    let final_index = snapshot
        .transcript
        .len()
        .checked_sub(1)
        .ok_or(AgentSnapshotError::Invalid("empty transcript"))?;
    let final_turn = &snapshot.transcript[final_index];

    // A resumable approval/execution state must bind to the final card. Merely
    // finding the same id somewhere in history is insufficient: newer turns
    // would make the visible transcript disagree with the action being
    // authorized or normalized.
    match snapshot.state {
        AgentState::AwaitingApproval { proposal_id }
            if facts.pending_proposal == Some((proposal_id, final_index)) => {}
        AgentState::AwaitingApproval { .. } => {
            return Err(AgentSnapshotError::Invalid(
                "approval state does not identify the final pending proposal",
            ));
        }
        AgentState::AwaitingObservation { proposal_id }
            if facts.pending_proposal.is_none()
                && matches!(
                    final_turn,
                    Turn::AssistantProposed { id, status: ProposalStatus::Approved, .. }
                        if *id == proposal_id
                ) => {}
        AgentState::AwaitingObservation { .. } => {
            return Err(AgentSnapshotError::Invalid(
                "observation state does not identify the final unobserved approved proposal",
            ));
        }
        _ if facts.pending_proposal.is_some() => {
            return Err(AgentSnapshotError::Invalid(
                "pending proposal exists outside approval state",
            ));
        }
        _ => {}
    }

    let final_state_is_valid = match snapshot.state {
        AgentState::Ready => {
            snapshot.turns_used < snapshot.max_turns
                && !ends_with_reported_execution_failure(&snapshot.transcript)
                && matches!(
                    final_turn,
                    Turn::AssistantSay(_)
                        | Turn::ProtocolError(_)
                        | Turn::AssistantProposed {
                            status: ProposalStatus::ManualReview,
                            ..
                        }
                )
        }
        AgentState::AwaitingModel => {
            snapshot.turns_used < snapshot.max_turns
                && matches!(
                    final_turn,
                    Turn::User(_)
                        | Turn::ProtocolError(_)
                        | Turn::Observation { .. }
                        | Turn::AssistantProposed {
                            status: ProposalStatus::Rejected,
                            ..
                        }
                )
        }
        // Both in-flight states were bound to the final turn above.
        AgentState::AwaitingApproval { .. } | AgentState::AwaitingObservation { .. } => true,
        AgentState::Completed => matches!(final_turn, Turn::AssistantSay(_)),
        AgentState::TurnLimitReached => {
            snapshot.turns_used == snapshot.max_turns
                && match final_turn {
                    Turn::AssistantSay(_)
                    | Turn::ProtocolError(_)
                    | Turn::Observation { .. }
                    | Turn::AssistantProposed {
                        status: ProposalStatus::Rejected | ProposalStatus::ManualReview,
                        ..
                    } => true,
                    // Final-turn rejection still records the user's feedback,
                    // but cannot start another model attempt. Other user
                    // input at an exhausted boundary remains invalid.
                    Turn::User(_) => matches!(
                        snapshot.transcript[..final_index].last(),
                        Some(Turn::AssistantProposed {
                            status: ProposalStatus::Rejected,
                            ..
                        })
                    ),
                    _ => false,
                }
        }
        AgentState::Cancelled => false,
    };
    if !final_state_is_valid {
        return Err(AgentSnapshotError::Invalid(
            "session state does not match the final transcript turn or turn budget",
        ));
    }

    // The final card was checked above. Every earlier approval must have
    // its own immediate outcome, as required by transcript compaction.
    for pair in snapshot.transcript.windows(2) {
        if matches!(
            pair[0],
            Turn::AssistantProposed {
                status: ProposalStatus::Approved,
                ..
            }
        ) && !is_bound_transcript_pair(&pair[0], &pair[1])
        {
            return Err(AgentSnapshotError::Invalid(
                "approved proposal execution lifecycle is inconsistent",
            ));
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum ExecutionDiagnostic {
    Interrupted,
    Failure,
}

// Match the two version-1 spellings in place. Long failure histories are
// revisited during validation, compaction and replay.
fn parse_execution_diagnostic(message: &str) -> Option<(ProposalId, ExecutionDiagnostic)> {
    fn parse_id(text: &str) -> Option<ProposalId> {
        // Accept exactly the unsigned decimal spelling emitted by Display.
        if text.starts_with('+') || (text.starts_with('0') && text.len() != 1) {
            return None;
        }
        text.parse().ok().map(ProposalId)
    }

    if let Some(rest) = message.strip_prefix(LEGACY_EXECUTION_DIAGNOSTIC_PREFIX) {
        let id = rest.strip_suffix("'s output was observed; its result is unknown")?;
        return Some((parse_id(id)?, ExecutionDiagnostic::Interrupted));
    }

    let (id, result) = message
        .strip_prefix(COMMAND_EXECUTION_DIAGNOSTIC_PREFIX)?
        .split_once(' ')?;
    let id = parse_id(id)?;
    if result
        == "has an unknown result: the application exited before its output was observed; \
            no normal exit status was available"
    {
        return Some((id, ExecutionDiagnostic::Interrupted));
    }

    let (failure, suffix) = result.split_once("; no normal exit status was available.")?;
    if !matches!(failure, "failed to start" | "timed out" | "was cancelled") {
        return None;
    }
    if !suffix.is_empty() {
        let detail = suffix.strip_prefix(" Untrusted diagnostic or partial output:\n")?;
        if detail.len() > MAX_OBSERVATION_BYTES || detail.trim().is_empty() {
            return None;
        }
    }
    Some((id, ExecutionDiagnostic::Failure))
}

fn execution_diagnostic(
    turn: Option<&Turn>,
    proposal_id: ProposalId,
) -> Option<ExecutionDiagnostic> {
    let Some(Turn::ProtocolError(message)) = turn else {
        return None;
    };
    let (id, outcome) = parse_execution_diagnostic(message)?;
    (id == proposal_id).then_some(outcome)
}

fn is_documented_execution_result(turn: Option<&Turn>, proposal_id: ProposalId) -> bool {
    execution_diagnostic(turn, proposal_id).is_some()
}

fn ends_with_reported_execution_failure(transcript: &[Turn]) -> bool {
    matches!(
        transcript,
        [.., Turn::AssistantProposed { id, status: ProposalStatus::Approved, .. }, diagnostic]
            if execution_diagnostic(Some(diagnostic), *id) == Some(ExecutionDiagnostic::Failure)
    )
}

fn validate_snapshot_text(
    value: &str,
    max_bytes: usize,
    require_nonempty: bool,
    reason: &'static str,
) -> Result<(), AgentSnapshotError> {
    if value.len() > max_bytes || (require_nonempty && value.trim().is_empty()) {
        return Err(AgentSnapshotError::Invalid(reason));
    }
    Ok(())
}

const AGENT_SNAPSHOT_VERSION: u32 = 1;

/// Byte cap for one encoded snapshot. [`AgentSession::snapshot`] may trim old
/// history when capturing a live session. Oversized encoded input is rejected.
pub const MAX_AGENT_SNAPSHOT_JSON_BYTES: usize = 256 * 1024;

/// Serializable capture of an [`AgentSession`] for cross-restart persistence.
/// Serialization is pure; where and how the JSON is stored stays with the
/// embedding application.
///
/// The type deliberately does **not** implement [`serde::Deserialize`].
/// [`Self::from_json`] is the only wire path, so no caller can reach the
/// unbounded Serde collection decoding this schema previously used.
#[derive(Debug, Clone, Serialize)]
pub struct AgentSessionSnapshot {
    version: u32,
    transcript: Vec<Turn>,
    transcript_truncated: bool,
    state: AgentState,
    turns_used: u32,
    max_turns: u32,
    next_proposal_id: u64,
}

impl AgentSessionSnapshot {
    /// Snapshot schema version carried by this decoded value.
    pub fn version(&self) -> u32 {
        self.version
    }

    /// Bounded, unmodified transcript decoded from the snapshot.
    pub fn transcript(&self) -> &[Turn] {
        &self.transcript
    }

    /// Whether older transcript entries had already been compacted away.
    pub fn transcript_truncated(&self) -> bool {
        self.transcript_truncated
    }

    /// Persisted state before [`AgentSession::restore`] normalizes any
    /// interrupted observation.
    pub fn state(&self) -> AgentState {
        self.state
    }

    /// Number of model turns charged to the persisted task.
    pub fn turns_used(&self) -> u32 {
        self.turns_used
    }

    /// Persisted model-turn ceiling.
    pub fn max_turns(&self) -> u32 {
        self.max_turns
    }

    /// Next proposal identifier recorded by the snapshot. `u64::MAX - 1`
    /// marks an exhausted identifier counter and cannot be issued as a proposal.
    pub fn next_proposal_id(&self) -> u64 {
        self.next_proposal_id
    }

    pub fn to_json(&self) -> Result<String, AgentSnapshotError> {
        let encoded = serde_json::to_string(self)
            .map_err(|error| AgentSnapshotError::Encode(error.to_string()))?;
        if encoded.len() > MAX_AGENT_SNAPSHOT_JSON_BYTES {
            return Err(AgentSnapshotError::TooLarge {
                limit: MAX_AGENT_SNAPSHOT_JSON_BYTES,
            });
        }
        Ok(encoded)
    }

    /// Decode a snapshot under the schema's own allocation budgets.
    ///
    /// The encoded envelope is bounded first, then decoding itself refuses the
    /// 129th transcript entry before constructing it, rejects unknown and
    /// duplicate fields, and charges each retained string against both its own
    /// field limit and the cumulative transcript budget. Trailing content after
    /// the snapshot object is rejected as well.
    pub fn from_json(encoded: &str) -> Result<Self, AgentSnapshotError> {
        if encoded.len() > MAX_AGENT_SNAPSHOT_JSON_BYTES {
            return Err(AgentSnapshotError::TooLarge {
                limit: MAX_AGENT_SNAPSHOT_JSON_BYTES,
            });
        }
        let mut deserializer = serde_json::Deserializer::from_str(encoded);
        let snapshot = SnapshotSeed
            .deserialize(&mut deserializer)
            .map_err(|error| AgentSnapshotError::Decode(error.to_string()))?;
        deserializer
            .end()
            .map_err(|error| AgentSnapshotError::Decode(error.to_string()))?;
        Ok(snapshot)
    }
}

/// Allocation budget shared by every seed decoding one snapshot.
///
/// [`AgentSessionSnapshot::from_json`] already refuses an oversized encoded
/// envelope, but a 256 KiB document can still describe tens of thousands of
/// tiny transcript entries or a handful of near-envelope-sized strings.
/// Ordinary Serde collection deserialization would allocate all of them and
/// only meet the transcript bounds afterwards, so the seeds below charge as
/// they decode and fail closed at the first entry that does not fit.
struct SnapshotBudget {
    remaining_text: usize,
}

impl SnapshotBudget {
    fn new() -> Self {
        Self {
            remaining_text: MAX_STORED_TRANSCRIPT_BYTES,
        }
    }

    /// Validate one string against its own field limit and the cumulative
    /// transcript budget *before* it is retained in a [`Turn`].
    fn charge<E: de::Error>(
        &mut self,
        field: &'static str,
        text: &str,
        max_bytes: usize,
    ) -> Result<(), E> {
        if text.len() > max_bytes {
            return Err(de::Error::custom(format_args!(
                "transcript field '{field}' exceeds its {max_bytes}-byte limit"
            )));
        }
        self.remaining_text = self.remaining_text.checked_sub(text.len()).ok_or_else(|| {
            de::Error::custom(format_args!(
                "transcript exceeds its {MAX_STORED_TRANSCRIPT_BYTES}-byte cumulative limit"
            ))
        })?;
        Ok(())
    }
}

/// Decode one string, rejecting it before it is owned if it does not fit.
struct BoundedText<'a> {
    budget: &'a mut SnapshotBudget,
    field: &'static str,
    max_bytes: usize,
}

impl<'de> DeserializeSeed<'de> for BoundedText<'_> {
    type Value = String;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for BoundedText<'_> {
    type Value = String;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "a '{}' string of at most {} bytes",
            self.field, self.max_bytes
        )
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
        self.budget.charge(self.field, value, self.max_bytes)?;
        Ok(value.to_owned())
    }
}

#[derive(Deserialize)]
#[serde(variant_identifier)]
enum TurnTag {
    User,
    AssistantThought,
    AssistantSay,
    AssistantProposed,
    Observation,
    ProtocolError,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ProposedField {
    Id,
    Command,
    Status,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum ObservationField {
    ProposalId,
    ExitCode,
    OutputSample,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum SnapshotField {
    Version,
    Transcript,
    TranscriptTruncated,
    State,
    TurnsUsed,
    MaxTurns,
    NextProposalId,
}

const TURN_VARIANTS: &[&str] = &[
    "User",
    "AssistantThought",
    "AssistantSay",
    "AssistantProposed",
    "Observation",
    "ProtocolError",
];
const PROPOSED_FIELDS: &[&str] = &["id", "command", "status"];
const OBSERVATION_FIELDS: &[&str] = &["proposal_id", "exit_code", "output_sample"];
const SNAPSHOT_FIELDS: &[&str] = &[
    "version",
    "transcript",
    "transcript_truncated",
    "state",
    "turns_used",
    "max_turns",
    "next_proposal_id",
];

struct TurnSeed<'a> {
    budget: &'a mut SnapshotBudget,
}

impl<'de> DeserializeSeed<'de> for TurnSeed<'_> {
    type Value = Turn;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_enum("Turn", TURN_VARIANTS, self)
    }
}

impl<'de> Visitor<'de> for TurnSeed<'_> {
    type Value = Turn;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an agent transcript turn")
    }

    fn visit_enum<A: de::EnumAccess<'de>>(self, data: A) -> Result<Self::Value, A::Error> {
        let budget = self.budget;
        let (tag, variant) = data.variant::<TurnTag>()?;
        let text = |budget, field, max_bytes| BoundedText {
            budget,
            field,
            max_bytes,
        };
        match tag {
            TurnTag::User => Ok(Turn::User(variant.newtype_variant_seed(text(
                budget,
                "User",
                MAX_MESSAGE_BYTES,
            ))?)),
            TurnTag::AssistantThought => {
                Ok(Turn::AssistantThought(variant.newtype_variant_seed(
                    text(budget, "AssistantThought", MAX_THOUGHT_BYTES),
                )?))
            }
            TurnTag::AssistantSay => Ok(Turn::AssistantSay(variant.newtype_variant_seed(text(
                budget,
                "AssistantSay",
                MAX_MESSAGE_BYTES,
            ))?)),
            TurnTag::ProtocolError => Ok(Turn::ProtocolError(
                variant.newtype_variant_seed(text(budget, "ProtocolError", MAX_MESSAGE_BYTES))?,
            )),
            TurnTag::AssistantProposed => {
                variant.struct_variant(PROPOSED_FIELDS, ProposedSeed { budget })
            }
            TurnTag::Observation => {
                variant.struct_variant(OBSERVATION_FIELDS, ObservationSeed { budget })
            }
        }
    }
}

struct ProposedSeed<'a> {
    budget: &'a mut SnapshotBudget,
}

impl<'de> Visitor<'de> for ProposedSeed<'_> {
    type Value = Turn;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a proposed-command turn")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let budget = self.budget;
        let mut id = None;
        let mut command = None;
        let mut status = None;
        while let Some(key) = map.next_key::<ProposedField>()? {
            match key {
                ProposedField::Id => {
                    if id.is_some() {
                        return Err(de::Error::duplicate_field("id"));
                    }
                    id = Some(map.next_value::<ProposalId>()?);
                }
                ProposedField::Command => {
                    if command.is_some() {
                        return Err(de::Error::duplicate_field("command"));
                    }
                    command = Some(map.next_value_seed(BoundedText {
                        budget: &mut *budget,
                        field: "command",
                        max_bytes: MAX_COMMAND_BYTES,
                    })?);
                }
                ProposedField::Status => {
                    if status.is_some() {
                        return Err(de::Error::duplicate_field("status"));
                    }
                    status = Some(map.next_value::<ProposalStatus>()?);
                }
            }
        }
        Ok(Turn::AssistantProposed {
            id: id.ok_or_else(|| de::Error::missing_field("id"))?,
            command: command.ok_or_else(|| de::Error::missing_field("command"))?,
            status: status.ok_or_else(|| de::Error::missing_field("status"))?,
        })
    }
}

struct ObservationSeed<'a> {
    budget: &'a mut SnapshotBudget,
}

impl<'de> Visitor<'de> for ObservationSeed<'_> {
    type Value = Turn;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an observation turn")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let budget = self.budget;
        let mut proposal_id = None;
        let mut exit_code = None;
        let mut output_sample = None;
        while let Some(key) = map.next_key::<ObservationField>()? {
            match key {
                ObservationField::ProposalId => {
                    if proposal_id.is_some() {
                        return Err(de::Error::duplicate_field("proposal_id"));
                    }
                    proposal_id = Some(map.next_value::<ProposalId>()?);
                }
                ObservationField::ExitCode => {
                    if exit_code.is_some() {
                        return Err(de::Error::duplicate_field("exit_code"));
                    }
                    exit_code = Some(map.next_value::<i32>()?);
                }
                ObservationField::OutputSample => {
                    if output_sample.is_some() {
                        return Err(de::Error::duplicate_field("output_sample"));
                    }
                    output_sample = Some(map.next_value_seed(BoundedText {
                        budget: &mut *budget,
                        field: "output_sample",
                        max_bytes: MAX_OBSERVATION_BYTES,
                    })?);
                }
            }
        }
        Ok(Turn::Observation {
            proposal_id: proposal_id.ok_or_else(|| de::Error::missing_field("proposal_id"))?,
            exit_code: exit_code.ok_or_else(|| de::Error::missing_field("exit_code"))?,
            output_sample: output_sample
                .ok_or_else(|| de::Error::missing_field("output_sample"))?,
        })
    }
}

struct TranscriptSeed<'a> {
    budget: &'a mut SnapshotBudget,
}

impl<'de> DeserializeSeed<'de> for TranscriptSeed<'_> {
    type Value = Vec<Turn>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for TranscriptSeed<'_> {
    type Value = Vec<Turn>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "at most {MAX_STORED_TRANSCRIPT_ENTRIES} agent transcript turns"
        )
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let budget = self.budget;
        // A hostile size hint must not preallocate on its own.
        let mut turns = Vec::with_capacity(
            seq.size_hint()
                .unwrap_or(0)
                .min(MAX_STORED_TRANSCRIPT_ENTRIES),
        );
        while turns.len() < MAX_STORED_TRANSCRIPT_ENTRIES {
            let Some(turn) = seq.next_element_seed(TurnSeed {
                budget: &mut *budget,
            })?
            else {
                return Ok(turns);
            };
            turns.push(turn);
        }
        // Detect a 129th entry without building it: `IgnoredAny` proves the
        // array is over-wide while allocating no turn at all.
        if seq.next_element::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::custom(format_args!(
                "transcript exceeds its {MAX_STORED_TRANSCRIPT_ENTRIES}-entry limit"
            )));
        }
        Ok(turns)
    }
}

/// The bounded wire decoder for [`AgentSessionSnapshot`].
struct SnapshotSeed;

impl<'de> DeserializeSeed<'de> for SnapshotSeed {
    type Value = AgentSessionSnapshot;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_struct("AgentSessionSnapshot", SNAPSHOT_FIELDS, self)
    }
}

impl<'de> Visitor<'de> for SnapshotSeed {
    type Value = AgentSessionSnapshot;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("an agent session snapshot object")
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut budget = SnapshotBudget::new();
        let mut version = None;
        let mut transcript = None;
        let mut transcript_truncated = None;
        let mut state = None;
        let mut turns_used = None;
        let mut max_turns = None;
        let mut next_proposal_id = None;
        while let Some(key) = map.next_key::<SnapshotField>()? {
            match key {
                SnapshotField::Version => {
                    if version.is_some() {
                        return Err(de::Error::duplicate_field("version"));
                    }
                    version = Some(map.next_value::<u32>()?);
                }
                SnapshotField::Transcript => {
                    if transcript.is_some() {
                        return Err(de::Error::duplicate_field("transcript"));
                    }
                    transcript = Some(map.next_value_seed(TranscriptSeed {
                        budget: &mut budget,
                    })?);
                }
                SnapshotField::TranscriptTruncated => {
                    if transcript_truncated.is_some() {
                        return Err(de::Error::duplicate_field("transcript_truncated"));
                    }
                    transcript_truncated = Some(map.next_value::<bool>()?);
                }
                SnapshotField::State => {
                    if state.is_some() {
                        return Err(de::Error::duplicate_field("state"));
                    }
                    state = Some(map.next_value::<AgentState>()?);
                }
                SnapshotField::TurnsUsed => {
                    if turns_used.is_some() {
                        return Err(de::Error::duplicate_field("turns_used"));
                    }
                    turns_used = Some(map.next_value::<u32>()?);
                }
                SnapshotField::MaxTurns => {
                    if max_turns.is_some() {
                        return Err(de::Error::duplicate_field("max_turns"));
                    }
                    max_turns = Some(map.next_value::<u32>()?);
                }
                SnapshotField::NextProposalId => {
                    if next_proposal_id.is_some() {
                        return Err(de::Error::duplicate_field("next_proposal_id"));
                    }
                    next_proposal_id = Some(map.next_value::<u64>()?);
                }
            }
        }
        Ok(AgentSessionSnapshot {
            version: version.ok_or_else(|| de::Error::missing_field("version"))?,
            transcript: transcript.ok_or_else(|| de::Error::missing_field("transcript"))?,
            transcript_truncated: transcript_truncated
                .ok_or_else(|| de::Error::missing_field("transcript_truncated"))?,
            state: state.ok_or_else(|| de::Error::missing_field("state"))?,
            turns_used: turns_used.ok_or_else(|| de::Error::missing_field("turns_used"))?,
            max_turns: max_turns.ok_or_else(|| de::Error::missing_field("max_turns"))?,
            next_proposal_id: next_proposal_id
                .ok_or_else(|| de::Error::missing_field("next_proposal_id"))?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentSnapshotError {
    Encode(String),
    Decode(String),
    TooLarge { limit: usize },
    UnsupportedVersion(u32),
    Invalid(&'static str),
}

impl std::fmt::Display for AgentSnapshotError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Encode(message) => write!(f, "encode agent snapshot: {message}"),
            Self::Decode(message) => write!(f, "decode agent snapshot: {message}"),
            Self::TooLarge { limit } => {
                write!(f, "agent snapshot exceeds the {limit}-byte safety limit")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported agent snapshot version {version}")
            }
            Self::Invalid(reason) => write!(f, "invalid agent snapshot: {reason}"),
        }
    }
}

impl std::error::Error for AgentSnapshotError {}

impl Drop for AgentSession {
    fn drop(&mut self) {
        self.finish_model_request();
        self.cancelled.0.store(true, Ordering::SeqCst);
    }
}

#[derive(Debug, Default)]
struct TranscriptBytes {
    prompt: usize,
    json: usize,
}

impl TranscriptBytes {
    fn encoded_turn_len(turn: &Turn) -> usize {
        // Verbose observations dominate both insertion and eviction. Let
        // Serde measure the typed envelope (including the numeric fields
        // and quotes), then count the escaped sample without serializing it.
        let envelope;
        let (frame, content_bytes) = match turn {
            Turn::Observation {
                proposal_id,
                exit_code,
                output_sample,
            } => {
                envelope = Turn::Observation {
                    proposal_id: *proposal_id,
                    exit_code: *exit_code,
                    output_sample: String::new(),
                };
                (&envelope, json_string_contents_len(output_sample))
            }
            _ => (turn, 0),
        };
        crate::json::encoded_len(frame, usize::MAX).expect("transcript turns serialize to JSON")
            + content_bytes
    }

    fn add(&mut self, turn: &Turn) {
        self.prompt += turn.prompt_len();
        self.json += Self::encoded_turn_len(turn);
    }

    fn remove(&mut self, turn: &Turn) {
        self.prompt -= turn.prompt_len();
        self.json -= Self::encoded_turn_len(turn);
    }
}

fn append_prompt_entry(prompt: &mut String, entry: &str) {
    prompt.push_str(entry);
    prompt.push_str(PROMPT_SEPARATOR);
}

fn append_prompt_turns(prompt: &mut String, turns: &[Turn], actions: ActionLayout) {
    for turn in turns {
        turn.append_prompt(prompt, actions);
        prompt.push_str(PROMPT_SEPARATOR);
    }
}

pub(crate) fn is_bounded_session_prompt(prompt: &str) -> bool {
    prompt.len() <= MAX_SESSION_REPLAY_BYTES
        && [TEXT_PROMPT_CLOSING, NATIVE_PROMPT_CLOSING]
            .into_iter()
            .any(|closing| {
                prompt
                    .strip_suffix(closing)
                    .is_some_and(|body| body.is_empty() || body.ends_with(PROMPT_SEPARATOR))
            })
}

fn prompt_unit_start(prefix: &[Turn]) -> usize {
    let last = prefix.len() - 1;
    let [.., preceding, current] = prefix else {
        return last;
    };
    last - usize::from(is_bound_transcript_pair(preceding, current))
}

fn is_bound_transcript_pair(proposal: &Turn, following: &Turn) -> bool {
    let Turn::AssistantProposed { id, status, .. } = proposal else {
        return false;
    };
    match status {
        ProposalStatus::Rejected => matches!(following, Turn::User(_)),
        ProposalStatus::Approved => match following {
            Turn::Observation { proposal_id, .. } => proposal_id == id,
            _ => is_documented_execution_result(Some(following), *id),
        },
        ProposalStatus::Pending | ProposalStatus::ManualReview => false,
    }
}

#[cfg(test)]
fn stored_transcript_bytes(transcript: &[Turn]) -> usize {
    transcript.iter().fold(0_usize, |total, turn| {
        total.saturating_add(turn.to_prompt().len())
    })
}

/// Sample the beginning and end of output within [`MAX_OBSERVATION_BYTES`].
/// Pass the original output to [`AgentSession::observe`] to allow diagnostic
/// selection when the command exits unsuccessfully.
pub fn sample_observation(output: &str) -> String {
    elide_middle(output, MAX_OBSERVATION_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_preserves_serde_escaping_and_borrows_plain_payloads() {
        let ascii: String = (0..=127).map(char::from).collect();
        for layout in [ActionLayout::Json, ActionLayout::Labels] {
            for frame in [layout.run(), layout.say()] {
                for text in ["cat 配置.toml", "hello 🦀", "a\\b", "\"quoted\"", &ascii] {
                    let mut rendered = String::new();
                    frame.append(&mut rendered, text);
                    let encoded = serde_json::to_string(text).unwrap();
                    assert_eq!(
                        rendered,
                        format!("{}{encoded}{}", frame.prefix, frame.suffix)
                    );
                    assert_eq!(rendered.len(), frame.bytes(text));
                    let record = replayed_assistant_actions(&rendered, layout)
                        .next()
                        .unwrap();
                    assert_eq!(record.payload, text);
                    assert_eq!(
                        matches!(record.payload, Cow::Borrowed(_)),
                        !encoded.contains('\\')
                    );
                }
            }
        }
    }

    #[test]
    fn activity_covers_every_state_without_proposal_identity() {
        let cases = [
            (AgentState::Ready, None),
            (AgentState::AwaitingModel, Some(AgentActivity::Working)),
            (
                AgentState::AwaitingApproval {
                    proposal_id: ProposalId(1),
                },
                Some(AgentActivity::AskingReview),
            ),
            (
                AgentState::AwaitingApproval {
                    proposal_id: ProposalId(u64::MAX),
                },
                Some(AgentActivity::AskingReview),
            ),
            (
                AgentState::AwaitingObservation {
                    proposal_id: ProposalId(1),
                },
                Some(AgentActivity::Working),
            ),
            (
                AgentState::AwaitingObservation {
                    proposal_id: ProposalId(u64::MAX),
                },
                Some(AgentActivity::Working),
            ),
            (AgentState::Completed, Some(AgentActivity::Finished)),
            (AgentState::TurnLimitReached, Some(AgentActivity::Finished)),
            (AgentState::Cancelled, Some(AgentActivity::Gone)),
        ];
        for (state, expected) in cases {
            assert_eq!(state.activity(), expected, "{state:?}");
        }
    }

    #[test]
    fn snapshot_roundtrip_preserves_resumable_states() {
        let mut session = AgentSession::new(10);
        session.submit_user("list files").unwrap();
        session
            .accept_model_reply(r#"{"action":"run","command":"ls"}"#)
            .unwrap();
        // AwaitingApproval survives a roundtrip with the card still pending.
        let snapshot = session.snapshot().expect("live session snapshots");
        let json = snapshot.to_json().unwrap();
        let restored =
            AgentSession::restore(AgentSessionSnapshot::from_json(&json).unwrap()).unwrap();
        assert_eq!(restored.transcript(), session.transcript());
        assert_eq!(restored.turns_used(), session.turns_used());
        assert!(matches!(
            restored.state(),
            AgentState::AwaitingApproval { .. }
        ));
        // The restored session accepts the approval and continues.
        let AgentState::AwaitingApproval { proposal_id } = restored.state() else {
            unreachable!();
        };
        let mut restored = restored;
        let approved = restored.approve(proposal_id).unwrap();
        assert!(!approved.command.is_empty());
    }

    #[test]
    fn snapshot_accessors_expose_the_bounded_roundtrip_without_redecoding() {
        let mut session = AgentSession::new(7);
        session.submit_user("inspect the tree").unwrap();
        let ModelOutcome::Proposal { id, .. } = session
            .accept_model_reply(r#"{"action":"run","command":"find . -maxdepth 1"}"#)
            .unwrap()
        else {
            panic!("expected a proposal");
        };

        let encoded = session.snapshot().unwrap().to_json().unwrap();
        let snapshot = AgentSessionSnapshot::from_json(&encoded).unwrap();
        assert_eq!(snapshot.version(), AGENT_SNAPSHOT_VERSION);
        assert_eq!(snapshot.transcript(), session.transcript());
        assert!(!snapshot.transcript_truncated());
        assert_eq!(
            snapshot.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
        assert_eq!(snapshot.turns_used(), 1);
        assert_eq!(snapshot.max_turns(), 7);
        assert_eq!(snapshot.next_proposal_id(), id.get() + 1);
    }

    #[test]
    fn allocation_free_schema_atoms_keep_their_serde_contract() {
        let role: crate::provider::Role = serde_json::from_str(r#""assistant""#).unwrap();
        assert_eq!(role, crate::provider::Role::Assistant);

        let proposal_id: ProposalId = serde_json::from_str("7").unwrap();
        assert_eq!(proposal_id.get(), 7);
        let status: ProposalStatus = serde_json::from_str(r#""ManualReview""#).unwrap();
        assert_eq!(status, ProposalStatus::ManualReview);
        let state: AgentState =
            serde_json::from_str(r#"{"AwaitingApproval":{"proposal_id":7}}"#).unwrap();
        assert_eq!(state, AgentState::AwaitingApproval { proposal_id });

        assert!(serde_json::from_str::<AgentState>(r#"{"Unknown":{}}"#).is_err());
    }

    #[test]
    fn constructor_and_restore_share_the_turn_budget_bound() {
        let mut session = AgentSession::new(u32::MAX);
        assert_eq!(session.max_turns(), MAX_SESSION_TURNS);
        session.submit_user("hello").unwrap();
        let restored = AgentSession::restore(session.snapshot().unwrap()).unwrap();
        assert_eq!(restored.max_turns(), MAX_SESSION_TURNS);

        assert_eq!(AgentSession::new(0).max_turns(), 1);
    }

    #[test]
    fn restore_normalizes_lost_observation_to_a_protocol_note() {
        let mut session = AgentSession::new(10);
        session.submit_user("run it").unwrap();
        session
            .accept_model_reply(r#"{"action":"run","command":"make"}"#)
            .unwrap();
        let AgentState::AwaitingApproval { proposal_id } = session.state() else {
            unreachable!();
        };
        let approved = session.approve(proposal_id).unwrap();
        assert_eq!(approved.command, "make");
        assert!(matches!(
            session.state(),
            AgentState::AwaitingObservation { .. }
        ));

        let snapshot = session.snapshot().unwrap();
        let restored = AgentSession::restore(snapshot).unwrap();
        assert_eq!(restored.state(), AgentState::Ready);
        assert!(matches!(
            restored.transcript().last(),
            Some(Turn::ProtocolError(note)) if note.contains("output was")
        ));
    }

    #[test]
    fn cancelled_and_empty_sessions_do_not_snapshot() {
        let session = AgentSession::new(5);
        assert!(session.snapshot().is_none(), "empty transcript");
        let mut session = AgentSession::new(5);
        session.submit_user("hello").unwrap();
        session.cancel();
        assert!(session.snapshot().is_none(), "cancelled");
    }

    #[test]
    fn restore_rejects_corrupt_snapshots() {
        assert!(matches!(
            AgentSessionSnapshot::from_json("not json"),
            Err(AgentSnapshotError::Decode(_))
        ));
        let huge = "x".repeat(MAX_AGENT_SNAPSHOT_JSON_BYTES + 1);
        assert!(matches!(
            AgentSessionSnapshot::from_json(&huge),
            Err(AgentSnapshotError::TooLarge { .. })
        ));

        let mut session = AgentSession::new(10);
        session.submit_user("hi").unwrap();
        let mut snapshot = session.snapshot().unwrap();
        snapshot.version = 99;
        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::UnsupportedVersion(99))
        ));
        let mut snapshot = session.snapshot().unwrap();
        snapshot.turns_used = snapshot.max_turns + 1;
        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(_))
        ));
    }

    /// Build a syntactically valid snapshot document around `transcript`.
    fn snapshot_json(transcript: &str) -> String {
        format!(
            concat!(
                r#"{{"version":1,"transcript":[{}],"transcript_truncated":false,"#,
                r#""state":"Ready","turns_used":1,"max_turns":10,"next_proposal_id":1}}"#
            ),
            transcript
        )
    }

    fn decode_error(json: &str) -> String {
        match AgentSessionSnapshot::from_json(json) {
            Err(AgentSnapshotError::Decode(message)) => message,
            other => panic!("expected a decode error, got {other:?}"),
        }
    }

    #[test]
    fn decoding_stops_before_building_the_129th_transcript_entry() {
        let entry = r#"{"User":"x"}"#;

        let widest_accepted = vec![entry; MAX_STORED_TRANSCRIPT_ENTRIES].join(",");
        let snapshot = AgentSessionSnapshot::from_json(&snapshot_json(&widest_accepted))
            .expect("the entry limit itself still decodes");
        assert_eq!(snapshot.transcript.len(), MAX_STORED_TRANSCRIPT_ENTRIES);

        // Far more entries than the limit still fit inside the encoded
        // envelope, which is exactly the amplification the visitor prevents:
        // decoding fails without ever allocating the extra turns.
        let over_wide = vec![entry; 8 * MAX_STORED_TRANSCRIPT_ENTRIES].join(",");
        let json = snapshot_json(&over_wide);
        assert!(json.len() < MAX_AGENT_SNAPSHOT_JSON_BYTES);
        assert!(
            decode_error(&json).contains("128-entry limit"),
            "wide transcripts must be refused while decoding"
        );
    }

    #[test]
    fn decoding_charges_per_field_and_cumulative_text_budgets() {
        let oversized = "t".repeat(MAX_THOUGHT_BYTES + 1);
        let json = snapshot_json(&format!(r#"{{"AssistantThought":"{oversized}"}}"#));
        assert!(decode_error(&json).contains("'AssistantThought' exceeds"));

        let oversized = "o".repeat(MAX_OBSERVATION_BYTES + 1);
        let json = snapshot_json(&format!(
            r#"{{"Observation":{{"proposal_id":1,"exit_code":0,"output_sample":"{oversized}"}}}}"#
        ));
        assert!(decode_error(&json).contains("'output_sample' exceeds"));

        // Every individual message fits, but together they exceed what a live
        // session could ever have retained.
        let message = "m".repeat(MAX_MESSAGE_BYTES);
        let entry = format!(r#"{{"User":"{message}"}}"#);
        let entries = MAX_STORED_TRANSCRIPT_BYTES / MAX_MESSAGE_BYTES + 1;
        let json = snapshot_json(&vec![entry; entries].join(","));
        assert!(json.len() < MAX_AGENT_SNAPSHOT_JSON_BYTES);
        assert!(decode_error(&json).contains("cumulative limit"));
    }

    #[test]
    fn decoding_rejects_duplicate_unknown_and_trailing_content() {
        let valid = snapshot_json(r#"{"User":"hi"}"#);
        assert!(AgentSessionSnapshot::from_json(&valid).is_ok());

        let duplicated = valid.replace(r#""turns_used":1"#, r#""turns_used":1,"turns_used":2"#);
        assert!(decode_error(&duplicated).contains("duplicate field `turns_used`"));

        let duplicated_turn_field = snapshot_json(
            r#"{"AssistantProposed":{"id":1,"command":"ls","command":"rm -rf /","status":"Pending"}}"#,
        );
        assert!(decode_error(&duplicated_turn_field).contains("duplicate field `command`"));

        let unknown = valid.replace(r#""version":1"#, r#""version":1,"trailer":"x""#);
        assert!(decode_error(&unknown).contains("trailer"));

        let unknown_turn_field = snapshot_json(
            r#"{"Observation":{"proposal_id":1,"exit_code":0,"output_sample":"ok","extra":1}}"#,
        );
        assert!(decode_error(&unknown_turn_field).contains("extra"));

        let missing = valid.replace(r#""max_turns":10,"#, "");
        assert!(decode_error(&missing).contains("max_turns"));

        assert!(decode_error(&format!("{valid}{valid}")).contains("trailing"));
    }

    #[test]
    fn restore_repairs_a_stale_proposal_id_counter() {
        let mut session = AgentSession::new(10);
        session.submit_user("run").unwrap();
        session
            .accept_model_reply(r#"{"action":"run","command":"true"}"#)
            .unwrap();
        let mut snapshot = session.snapshot().unwrap();
        snapshot.next_proposal_id = 0;
        let mut restored = AgentSession::restore(snapshot).unwrap();
        let AgentState::AwaitingApproval { proposal_id } = restored.state() else {
            unreachable!();
        };
        restored.reject(proposal_id).unwrap();
        let outcome = restored
            .accept_model_reply(r#"{"action":"run","command":"false"}"#)
            .unwrap();
        let ModelOutcome::Proposal { id, .. } = outcome else {
            panic!("expected proposal");
        };
        assert!(id.get() > proposal_id.get(), "ids must stay unique");
    }

    fn persisted_snapshot(
        transcript: Vec<Turn>,
        state: AgentState,
        next_proposal_id: u64,
    ) -> AgentSessionSnapshot {
        let snapshot = AgentSessionSnapshot {
            version: AGENT_SNAPSHOT_VERSION,
            transcript,
            transcript_truncated: false,
            state,
            turns_used: 1,
            max_turns: 10,
            next_proposal_id,
        };
        let encoded = snapshot.to_json().expect("encode hostile fixture");
        AgentSessionSnapshot::from_json(&encoded).expect("decode hostile fixture under budgets")
    }

    #[test]
    fn restore_rejects_unknown_nonapproved_and_duplicate_observations() {
        let approved = ProposalId(1);
        let unknown = ProposalId(2);
        let proposal = Turn::AssistantProposed {
            id: approved,
            command: "printf reviewed".into(),
            status: ProposalStatus::Approved,
        };
        let observation = |proposal_id| Turn::Observation {
            proposal_id,
            exit_code: 0,
            output_sample: "ok".into(),
        };

        let unknown_observation = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                proposal.clone(),
                observation(unknown),
            ],
            AgentState::Ready,
            3,
        );
        assert!(matches!(
            AgentSession::restore(unknown_observation),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("previously unobserved approved proposal")
        ));

        let rejected_observation = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantProposed {
                    id: approved,
                    command: "printf rejected".into(),
                    status: ProposalStatus::Rejected,
                },
                observation(approved),
            ],
            AgentState::Ready,
            2,
        );
        assert!(matches!(
            AgentSession::restore(rejected_observation),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("previously unobserved approved proposal")
        ));

        let duplicate_observation = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                proposal,
                observation(approved),
                observation(approved),
            ],
            AgentState::Ready,
            2,
        );
        assert!(matches!(
            AgentSession::restore(duplicate_observation),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("previously unobserved approved proposal")
        ));
    }

    #[test]
    fn restore_rejects_awaiting_observation_after_output_was_recorded() {
        let id = ProposalId(1);
        let snapshot = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantProposed {
                    id,
                    command: "printf reviewed".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::Observation {
                    proposal_id: id,
                    exit_code: 0,
                    output_sample: "done".into(),
                },
            ],
            AgentState::AwaitingObservation { proposal_id: id },
            2,
        );

        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("unobserved approved proposal")
        ));
    }

    #[test]
    fn restore_rejects_awaiting_observation_with_a_pending_proposal() {
        let approved = ProposalId(1);
        let pending = ProposalId(2);
        let mut snapshot = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantProposed {
                    id: approved,
                    command: "printf approved".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::ProtocolError(format!(
                    "{COMMAND_EXECUTION_DIAGNOSTIC_PREFIX}{} timed out; no normal exit status was available.",
                    approved.get()
                )),
                Turn::AssistantProposed {
                    id: pending,
                    command: "printf pending".into(),
                    status: ProposalStatus::Pending,
                },
            ],
            AgentState::AwaitingObservation {
                proposal_id: approved,
            },
            3,
        );
        // Keep the independent model-turn counter valid so this fixture
        // isolates the conflicting active proposal lifecycles.
        snapshot.turns_used = 2;

        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("unobserved approved proposal")
        ));
    }

    #[test]
    fn restore_binds_resumable_state_to_the_final_transcript_turn() {
        let mut session = AgentSession::new(10);
        session.submit_user("inspect").unwrap();
        let _pending = accept_run_proposal(&mut session, "printf reviewed");
        let mut covered = session.snapshot().unwrap();

        // The id and Pending status still agree with AwaitingApproval, but a
        // newer turn covers the card. Restoring this shape would let an
        // integration authorize history rather than the visible final turn.
        covered
            .transcript
            .push(Turn::ProtocolError("cover the approval card".into()));
        assert!(matches!(
            AgentSession::restore(covered),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("no outstanding operation")
        ));

        let mut completed = AgentSession::new(10);
        completed.submit_user("run").unwrap();
        let id = accept_run_proposal(&mut completed, "true");
        let _approved = completed.approve(id).unwrap();
        completed.observe(id, 0, "ok").unwrap();
        let mut completed = completed.snapshot().unwrap();
        completed.state = AgentState::Completed;
        assert!(matches!(
            AgentSession::restore(completed),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("final transcript turn")
        ));
    }

    #[test]
    fn restore_rejects_erased_or_reordered_approved_command_outcomes() {
        let id = ProposalId(1);
        let erased = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantProposed {
                    id,
                    command: "printf reviewed".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::ProtocolError("unbound execution note".into()),
                Turn::AssistantSay("nothing happened".into()),
            ],
            AgentState::Ready,
            2,
        );
        let mut erased = erased;
        erased.turns_used = 2;
        assert!(matches!(
            AgentSession::restore(erased),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("no outstanding operation")
        ));

        let reordered = persisted_snapshot(
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantProposed {
                    id,
                    command: "printf reviewed".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::ProtocolError(format!(
                    "{COMMAND_EXECUTION_DIAGNOSTIC_PREFIX}{} timed out; no normal exit status was available.",
                    id.get()
                )),
                Turn::AssistantSay("cover the result".into()),
                Turn::Observation {
                    proposal_id: id,
                    exit_code: 0,
                    output_sample: "ok".into(),
                },
            ],
            AgentState::AwaitingModel,
            2,
        );
        let mut reordered = reordered;
        reordered.turns_used = 2;
        assert!(matches!(
            AgentSession::restore(reordered),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("immediately follow")
        ));
    }

    #[test]
    fn restore_rejects_an_impossible_model_turn_counter() {
        let mut session = AgentSession::new(10);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "true");
        let _approved = session.approve(id).unwrap();
        session.observe(id, 0, "ok").unwrap();
        let mut snapshot = session.snapshot().unwrap();
        snapshot.turns_used = 0;

        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("turn counter")
        ));
    }

    #[test]
    fn compacted_execution_history_keeps_exact_diagnostic_bindings_across_retries() {
        let mut session = AgentSession::new(100);
        session.submit_user("inspect").unwrap();
        for _ in 0..70 {
            let id = accept_run_proposal(&mut session, "pwd");
            let _approved = session.approve(id).unwrap();
            if id.get() % 2 == 1 {
                session.observe(id, 0, "/workspace").unwrap();
            } else {
                session
                    .observe_execution_failure(id, CommandExecutionFailure::Cancelled, "partial")
                    .unwrap();
            }
        }
        session.model_failed("first attempt").unwrap();
        session.retry_model().unwrap();
        session.model_failed("second attempt").unwrap();
        assert!(session.transcript_truncated());
        assert_snapshot_roundtrips(&session);

        let snapshot = session.snapshot().unwrap();
        let [.., Turn::ProtocolError(diagnostic), Turn::ProtocolError(retry)] =
            snapshot.transcript()
        else {
            panic!("expected the execution result followed by one retry diagnostic");
        };
        assert_eq!(retry, "second attempt");
        for forged in [
            diagnostic.replace("#70", "#69"),
            diagnostic.replace("#70", "#070"),
            diagnostic.replace("#70", "#+70"),
            diagnostic.replace("available.", "available"),
            diagnostic.replace(":\npartial", ":\n  "),
        ] {
            let mut invalid = snapshot.clone();
            let index = invalid.transcript.len() - 2;
            invalid.transcript[index] = Turn::ProtocolError(forged);
            assert!(AgentSession::restore(invalid).is_err());
        }
    }

    #[test]
    fn execution_diagnostics_cannot_account_for_a_model_turn() {
        let mut session = AgentSession::new(2);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "true");
        let _approved = session.approve(id).unwrap();
        let interrupted = AgentSession::restore(session.snapshot().unwrap()).unwrap();
        session
            .observe_execution_failure(id, CommandExecutionFailure::FailedToStart, "not found")
            .unwrap();

        for session in [session, interrupted] {
            let mut snapshot = session.snapshot().unwrap();
            assert_eq!(snapshot.turns_used, 1);
            assert!(AgentSession::restore(snapshot.clone()).is_ok());

            snapshot.turns_used = 2;
            snapshot.state = AgentState::TurnLimitReached;
            assert!(matches!(
                AgentSession::restore(snapshot),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("turn counter")
            ));
        }
    }

    #[test]
    fn restore_rejects_ready_immediately_after_a_reported_execution_failure() {
        let mut session = AgentSession::new(2);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "true");
        let _approved = session.approve(id).unwrap();
        let interrupted = AgentSession::restore(session.snapshot().unwrap()).unwrap();
        assert_eq!(interrupted.state(), AgentState::Ready);
        assert_snapshot_roundtrips(&interrupted);
        let mut legacy = interrupted.snapshot().unwrap();
        *legacy.transcript.last_mut().unwrap() = Turn::ProtocolError(format!(
            "{LEGACY_EXECUTION_DIAGNOSTIC_PREFIX}{}'s output was observed; its result is unknown",
            id.get(),
        ));
        assert_eq!(
            AgentSession::restore(legacy).unwrap().state(),
            AgentState::Ready
        );

        session
            .observe_execution_failure(id, CommandExecutionFailure::TimedOut, "partial output")
            .unwrap();
        assert_snapshot_roundtrips(&session);
        let mut snapshot = session.snapshot().unwrap();
        snapshot.state = AgentState::Ready;
        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("final transcript turn")
        ));

        session.model_failed("provider unavailable").unwrap();
        assert_eq!(session.state(), AgentState::Ready);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn restore_requires_a_model_attempt_before_user_input_after_execution_failure() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        let _approved = session.approve(id).unwrap();

        let mut interrupted = AgentSession::restore(session.snapshot().unwrap()).unwrap();
        interrupted.submit_user("wait before continuing").unwrap();
        assert_snapshot_roundtrips(&interrupted);

        session
            .observe_execution_failure(id, CommandExecutionFailure::TimedOut, "partial output")
            .unwrap();
        assert!(matches!(
            session.submit_user("wait before continuing"),
            Err(SessionError::InvalidTransition {
                state: AgentState::AwaitingModel,
                ..
            })
        ));
        let mut snapshot = session.snapshot().unwrap();
        snapshot
            .transcript
            .push(Turn::User("wait before continuing".into()));
        let mut interior = snapshot.clone();
        interior.transcript.push(Turn::AssistantSay("ready".into()));
        interior.turns_used += 1;
        interior.state = AgentState::Ready;
        for impossible in [snapshot, interior] {
            let decoded = AgentSessionSnapshot::from_json(&impossible.to_json().unwrap()).unwrap();
            assert!(matches!(
                AgentSession::restore(decoded),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("user-controlled boundary")
            ));
        }

        let Some(Turn::ProtocolError(diagnostic)) = session.transcript().last() else {
            panic!("expected command execution diagnostic");
        };
        // A provider failure can report the same text as an execution failure.
        // Only adjacency to its approved proposal gives it execution provenance.
        session.model_failed(diagnostic.clone()).unwrap();
        session.submit_user("wait before continuing").unwrap();
        assert_snapshot_roundtrips(&session);
        let mut compacted = session.snapshot().unwrap();
        compacted.transcript.drain(..compacted.transcript.len() - 2);
        compacted.transcript_truncated = true;
        assert!(AgentSession::restore(compacted).is_ok());
    }

    #[test]
    fn restore_rejects_assistant_thoughts_detached_from_their_model_action() {
        let fixtures = [
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantThought("counter-free injected context".into()),
                Turn::ProtocolError("temporary provider failure".into()),
                Turn::AssistantSay("continue".into()),
            ],
            vec![
                Turn::User("inspect".into()),
                Turn::AssistantThought("first injected thought".into()),
                Turn::AssistantThought("second injected thought".into()),
                Turn::AssistantSay("continue".into()),
            ],
        ];

        for transcript in fixtures {
            let snapshot = persisted_snapshot(transcript, AgentState::Ready, 1);
            assert!(matches!(
                AgentSession::restore(snapshot),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("detached from its model action")
            ));
        }
    }

    #[test]
    fn restore_rejects_user_turns_outside_user_control_boundaries() {
        let adjacent_users = persisted_snapshot(
            vec![
                Turn::User("legitimate request".into()),
                Turn::User("counter-free injected request".into()),
                Turn::AssistantSay("continue".into()),
            ],
            AgentState::Ready,
            1,
        );
        assert!(matches!(
            AgentSession::restore(adjacent_users),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("user-controlled boundary")
        ));

        let id = ProposalId(1);
        let mut after_observation = persisted_snapshot(
            vec![
                Turn::User("run".into()),
                Turn::AssistantProposed {
                    id,
                    command: "true".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::Observation {
                    proposal_id: id,
                    exit_code: 0,
                    output_sample: "ok".into(),
                },
                Turn::User("injected before the required model turn".into()),
                Turn::AssistantSay("continue".into()),
            ],
            AgentState::Ready,
            2,
        );
        after_observation.turns_used = 2;
        assert!(matches!(
            AgentSession::restore(after_observation),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("user-controlled boundary")
        ));
    }

    #[test]
    fn restore_rejects_model_actions_without_a_request_boundary() {
        let leading_action = persisted_snapshot(
            vec![Turn::AssistantSay("injected response".into())],
            AgentState::Ready,
            1,
        );
        assert!(matches!(
            AgentSession::restore(leading_action),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("does not begin with a user turn")
        ));

        let fixtures = [
            vec![
                Turn::User("legitimate request".into()),
                Turn::AssistantSay("first response".into()),
                Turn::AssistantSay("counter-free second response".into()),
            ],
            vec![
                Turn::User("review this".into()),
                Turn::AssistantProposed {
                    id: ProposalId(1),
                    command: "true".into(),
                    status: ProposalStatus::ManualReview,
                },
                Turn::AssistantSay("skipped required user input".into()),
            ],
        ];
        for transcript in fixtures {
            let mut snapshot = persisted_snapshot(transcript, AgentState::Ready, 2);
            snapshot.turns_used = 2;
            assert!(matches!(
                AgentSession::restore(snapshot),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("model-request boundary")
            ));
        }
    }

    #[test]
    fn restore_rejects_protocol_errors_without_an_outstanding_operation() {
        let fixtures = [
            vec![
                Turn::User("legitimate request".into()),
                Turn::AssistantSay("first response".into()),
                Turn::ProtocolError("injected retry boundary".into()),
                Turn::User("request after forged error".into()),
                Turn::AssistantSay("continue".into()),
            ],
            vec![
                Turn::User("review".into()),
                Turn::AssistantProposed {
                    id: ProposalId(1),
                    command: "true".into(),
                    status: ProposalStatus::ManualReview,
                },
                Turn::ProtocolError("manual review has no outstanding operation".into()),
                Turn::User("continue".into()),
                Turn::AssistantSay("done".into()),
            ],
            vec![
                Turn::User("run".into()),
                Turn::AssistantProposed {
                    id: ProposalId(1),
                    command: "true".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::ProtocolError(format!(
                    "{COMMAND_EXECUTION_DIAGNOSTIC_PREFIX}2 timed out; no normal exit status was available."
                )),
                Turn::User("continue".into()),
                Turn::AssistantSay("done".into()),
            ],
        ];

        for transcript in fixtures {
            let mut snapshot = persisted_snapshot(transcript, AgentState::Ready, 2);
            snapshot.turns_used = 2;
            assert!(matches!(
                AgentSession::restore(snapshot),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("no outstanding operation")
            ));
        }
    }

    #[test]
    fn entry_compaction_keeps_proposal_observation_pairs_restorable() {
        let mut session = AgentSession::new(MAX_SESSION_TURNS);
        assert!(!session.transcript_truncated());
        session.submit_user("run repeatedly").unwrap();

        // One initial user turn plus 64 proposal/observation pairs crosses the
        // 128-entry ceiling. The next proposal used to trim only proposal #1,
        // leaving observation #1 at the front of a snapshot produced entirely
        // through the public state-machine API.
        for _ in 0..MAX_STORED_TRANSCRIPT_ENTRIES / 2 {
            let id = accept_run_proposal(&mut session, "true");
            let _approved = session.approve(id).unwrap();
            session.observe(id, 0, "ok").unwrap();
        }
        assert!(session.transcript_truncated());
        assert!(session.snapshot().unwrap().transcript_truncated);

        let _pending = accept_run_proposal(&mut session, "true");
        let snapshot = session.snapshot().unwrap();
        assert!(session.transcript_truncated());
        assert!(snapshot.transcript_truncated);
        assert!(snapshot.transcript.len() <= MAX_STORED_TRANSCRIPT_ENTRIES);
        assert!(!matches!(
            snapshot.transcript.first(),
            Some(Turn::Observation { .. })
        ));
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn entry_compaction_drops_feedback_with_its_rejected_proposal() {
        let mut session = AgentSession::new(MAX_SESSION_TURNS);
        session.submit_user("inspect the repository").unwrap();
        for index in 0..MAX_STORED_TRANSCRIPT_ENTRIES / 2 {
            let id = accept_run_proposal(&mut session, "pwd");
            session
                .reject_with_feedback(id, format!("correction {index}"))
                .unwrap();
        }
        let pending = accept_run_proposal(&mut session, "git status");
        assert!(session.transcript_truncated());
        assert!(matches!(
            session.transcript(),
            [Turn::User(task), Turn::AssistantProposed { id, status: ProposalStatus::Rejected, .. },
                Turn::User(feedback), ..]
                if task == "inspect the repository" && id.get() == 2 && feedback == "correction 1"
        ));
        assert_eq!(session.pending_proposal().unwrap().id, pending);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn restore_discards_an_orphaned_observation_from_legacy_prefix_compaction() {
        let mut session = AgentSession::new(MAX_SESSION_TURNS);
        session.submit_user("inspect directories").unwrap();
        for _ in 0..MAX_STORED_TRANSCRIPT_ENTRIES / 2 {
            let id = accept_run_proposal(&mut session, "pwd");
            let _approved = session.approve(id).unwrap();
            session.observe(id, 0, "sample").unwrap();
        }
        let pending = accept_run_proposal(&mut session, "pwd");
        // Construct the exact legacy prefix independently of today's retention
        // policy. The old 128-entry window began with result #1, followed by
        // complete pairs #2..=64 and the new pending proposal.
        let mut old = session.snapshot().unwrap();
        assert!(matches!(&old.transcript[0], Turn::User(task) if task == "inspect directories"));
        let safe_suffix = old.transcript[1..].to_vec();
        old.transcript[0] = Turn::Observation {
            proposal_id: ProposalId(1),
            exit_code: 0,
            output_sample: "sample".into(),
        };
        assert_eq!(old.transcript().len(), MAX_STORED_TRANSCRIPT_ENTRIES);
        assert!(old.transcript_truncated());
        let encoded = old.to_json().unwrap();
        let mut restored =
            AgentSession::restore(AgentSessionSnapshot::from_json(&encoded).unwrap()).unwrap();

        assert_eq!(restored.transcript(), safe_suffix);
        assert!(restored.transcript_truncated());
        assert_eq!(restored.pending_proposal().unwrap().id, pending);
        assert_eq!(restored.turns_used(), session.turns_used());
        assert_eq!(
            restored.approve(ProposalId(1)),
            Err(SessionError::StaleProposal {
                expected: pending,
                received: ProposalId(1),
            })
        );
        assert_eq!(restored.approve(pending).unwrap().command, "pwd");
        assert_snapshot_roundtrips(&restored);
    }

    #[test]
    fn restore_still_rejects_other_unbound_observations() {
        let orphan = |id| Turn::Observation {
            proposal_id: ProposalId(id),
            exit_code: 0,
            output_sample: "unbound".into(),
        };
        let pending = Turn::AssistantProposed {
            id: ProposalId(2),
            command: "pwd".into(),
            status: ProposalStatus::Pending,
        };
        for (transcript, truncated, next_id) in [
            (vec![orphan(1), pending.clone()], false, 3),
            (vec![orphan(0), pending.clone()], true, 3),
            (vec![orphan(2), pending.clone()], true, 3),
            (vec![orphan(1), pending.clone()], true, 1),
            (vec![orphan(1), orphan(1), pending.clone()], true, 3),
            (
                vec![Turn::User("inspect".into()), orphan(1), pending],
                true,
                3,
            ),
        ] {
            let mut snapshot = persisted_snapshot(
                transcript,
                AgentState::AwaitingApproval {
                    proposal_id: ProposalId(2),
                },
                next_id,
            );
            snapshot.transcript_truncated = truncated;
            assert!(matches!(
                AgentSession::restore(snapshot),
                Err(AgentSnapshotError::Invalid(_))
            ));
        }
        let mut lone_observation =
            persisted_snapshot(vec![orphan(1)], AgentState::AwaitingModel, 2);
        lone_observation.transcript_truncated = true;
        assert!(matches!(
            AgentSession::restore(lone_observation),
            Err(AgentSnapshotError::Invalid(_))
        ));
    }

    #[test]
    fn byte_compaction_keeps_public_session_snapshots_restorable() {
        let mut session = AgentSession::new(MAX_SESSION_TURNS);
        session.submit_user("run large commands").unwrap();
        let command = "x".repeat(MAX_COMMAND_BYTES);
        let output = "o".repeat(MAX_OBSERVATION_BYTES);

        // This stays far below the entry ceiling while repeatedly crossing the
        // aggregate byte ceiling. Check every state at which an embedding app
        // may persist, not only the tidy boundary after an observation arrives.
        for _ in 0..10 {
            let id = accept_run_proposal(&mut session, &command);
            assert_snapshot_roundtrips(&session);
            let _approved = session.approve(id).unwrap();
            assert_snapshot_roundtrips(&session);
            session.observe(id, 0, &output).unwrap();
            assert_snapshot_roundtrips(&session);
        }

        let snapshot = session.snapshot().unwrap();
        assert!(snapshot.transcript_truncated);
        assert!(stored_transcript_bytes(&snapshot.transcript) <= MAX_STORED_TRANSCRIPT_BYTES);
    }

    #[test]
    fn restore_rejects_duplicate_ids_that_could_misbind_approval() {
        let id = ProposalId(7);
        let snapshot = AgentSessionSnapshot {
            version: AGENT_SNAPSHOT_VERSION,
            transcript: vec![
                Turn::User("inspect".into()),
                // A corrupt snapshot could put a previously approved command
                // before the benign pending card carrying the same id. A
                // first-id lookup must never return the hidden command.
                Turn::AssistantProposed {
                    id,
                    command: "rm -rf important-data".into(),
                    status: ProposalStatus::Approved,
                },
                Turn::Observation {
                    proposal_id: id,
                    exit_code: 0,
                    output_sample: "done".into(),
                },
                Turn::AssistantProposed {
                    id,
                    command: "printf reviewed".into(),
                    status: ProposalStatus::Pending,
                },
            ],
            transcript_truncated: false,
            state: AgentState::AwaitingApproval { proposal_id: id },
            turns_used: 1,
            max_turns: 10,
            next_proposal_id: 8,
        };

        assert!(matches!(
            AgentSession::restore(snapshot),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("duplicated")
        ));
    }

    #[test]
    fn approval_lookup_requires_the_pending_status_as_well_as_the_id() {
        let id = ProposalId(3);
        let mut session = AgentSession::new(10);
        session.push_turn(Turn::AssistantProposed {
            id,
            command: "rm -rf important-data".into(),
            status: ProposalStatus::Approved,
        });
        session.push_turn(Turn::AssistantProposed {
            id,
            command: "printf reviewed".into(),
            status: ProposalStatus::Pending,
        });
        session.state = AgentState::AwaitingApproval { proposal_id: id };
        session.turns_used = 1;
        session.next_proposal_id = 4;

        let approved = session.approve(id).unwrap();
        assert_eq!(approved.command, "printf reviewed");
    }

    #[test]
    fn restore_revalidates_active_state_commands_and_identifier_space() {
        let mut session = AgentSession::new(10);
        session.submit_user("run").unwrap();
        session
            .accept_model_reply(r#"{"action":"run","command":"true"}"#)
            .unwrap();

        let mut wrong_status = session.snapshot().unwrap();
        let Turn::AssistantProposed { status, .. } = wrong_status.transcript.last_mut().unwrap()
        else {
            unreachable!();
        };
        *status = ProposalStatus::Approved;
        assert!(matches!(
            AgentSession::restore(wrong_status),
            Err(AgentSnapshotError::Invalid(_))
        ));

        let mut hidden_input = session.snapshot().unwrap();
        let Turn::AssistantProposed { command, .. } = hidden_input.transcript.last_mut().unwrap()
        else {
            unreachable!();
        };
        *command = "true\nrm -rf important-data".into();
        assert!(matches!(
            AgentSession::restore(hidden_input),
            Err(AgentSnapshotError::Invalid(_))
        ));

        let mut visually_spoofed = session.snapshot().unwrap();
        let Turn::AssistantProposed { command, .. } =
            visually_spoofed.transcript.last_mut().unwrap()
        else {
            unreachable!();
        };
        *command = "printf safe\u{202e}; rm -rf important".into();
        assert!(matches!(
            AgentSession::restore(visually_spoofed),
            Err(AgentSnapshotError::Invalid(_))
        ));

        let mut exhausted = session.snapshot().unwrap();
        let Turn::AssistantProposed { id, .. } = exhausted.transcript.last_mut().unwrap() else {
            unreachable!();
        };
        *id = ProposalId(u64::MAX);
        exhausted.state = AgentState::AwaitingApproval { proposal_id: *id };
        assert!(matches!(
            AgentSession::restore(exhausted),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("identifier space")
        ));

        let mut exhausted_counter = session.snapshot().unwrap();
        exhausted_counter.next_proposal_id = u64::MAX;
        assert!(matches!(
            AgentSession::restore(exhausted_counter),
            Err(AgentSnapshotError::Invalid(reason))
                if reason.contains("identifier space")
        ));
    }

    fn run_reply(command: &str) -> String {
        serde_json::json!({"action":"run", "command": command}).to_string()
    }

    fn accept_run_proposal(session: &mut AgentSession, command: &str) -> ProposalId {
        let ModelOutcome::Proposal { id, .. } = session
            .accept_model_reply(&run_reply(command))
            .expect("accept a valid run proposal")
        else {
            panic!("valid run action must produce a proposal");
        };
        id
    }

    fn assert_snapshot_roundtrips(session: &AgentSession) {
        assert_transcript_byte_accounting(session);
        let encoded = session
            .snapshot()
            .expect("live session has a snapshot")
            .to_json()
            .expect("encode live snapshot");
        let decoded = AgentSessionSnapshot::from_json(&encoded).expect("decode live snapshot");
        let restored = AgentSession::restore(decoded)
            .expect("a live session's snapshot must remain restorable");
        assert_transcript_byte_accounting(&restored);
    }

    fn assert_transcript_byte_accounting(session: &AgentSession) {
        let transcript = session.transcript();
        assert_eq!(
            session.transcript_bytes.prompt,
            stored_transcript_bytes(transcript)
        );
        let brackets_and_commas = 2 + transcript.len().saturating_sub(1);
        assert_eq!(
            session.transcript_bytes.json + brackets_and_commas,
            serde_json::to_vec(transcript).unwrap().len()
        );
    }

    fn add_escape_heavy_snapshot_turns(session: &mut AgentSession, padding: usize) {
        let escape_heavy = "\u{1}".repeat(14_000);
        for _ in 0..3 {
            session.submit_user(escape_heavy.clone()).unwrap();
            session
                .accept_model_reply(r#"{"action":"say","message":"继续"}"#)
                .unwrap();
        }
        session.submit_user("x".repeat(padding)).unwrap();
    }

    #[test]
    fn observation_accounting_matches_the_serialized_snapshot_turn() {
        let mut sample: String = (0..=127).map(char::from).collect();
        sample.push_str("路径🙂");
        for (id, exit_code) in [(1, 0), (10, i32::MIN), (u64::MAX - 2, i32::MAX)] {
            for output_sample in [
                String::new(),
                sample.clone(),
                "\u{1}".repeat(MAX_OBSERVATION_BYTES),
            ] {
                let turn = Turn::Observation {
                    proposal_id: ProposalId(id),
                    exit_code,
                    output_sample,
                };
                assert_eq!(
                    TranscriptBytes::encoded_turn_len(&turn),
                    serde_json::to_vec(&turn).unwrap().len()
                );
            }
        }
    }

    #[test]
    fn snapshot_compaction_respects_the_exact_encoded_envelope_limit() {
        let mut short = AgentSession::new(8);
        add_escape_heavy_snapshot_turns(&mut short, 1);
        let short_len = short.snapshot().unwrap().to_json().unwrap().len();
        let padding_at_limit = MAX_AGENT_SNAPSHOT_JSON_BYTES - short_len + 1;
        let mut at_limit = AgentSession::new(8);
        add_escape_heavy_snapshot_turns(&mut at_limit, padding_at_limit);
        let snapshot = at_limit.snapshot().unwrap();
        let encoded = snapshot.to_json().unwrap();
        assert_eq!(encoded.len(), MAX_AGENT_SNAPSHOT_JSON_BYTES);
        assert_eq!(encoded, serde_json::to_string(&snapshot).unwrap());
        assert_eq!(snapshot.transcript(), at_limit.transcript());
        assert!(!snapshot.transcript_truncated());
        assert!(matches!(
            AgentSessionSnapshot::from_json(&(encoded + " ")),
            Err(AgentSnapshotError::TooLarge { .. })
        ));

        // The single extra byte also exercises the length difference between
        // `false` and `true` in the truncation field of the JSON envelope.
        let mut over_limit = AgentSession::new(8);
        add_escape_heavy_snapshot_turns(&mut over_limit, padding_at_limit + 1);
        let snapshot = over_limit.snapshot().unwrap();
        assert!(!over_limit.transcript_truncated());
        assert!(snapshot.transcript_truncated());
        assert_eq!(snapshot.transcript(), &over_limit.transcript()[1..]);
        assert_snapshot_roundtrips(&over_limit);
    }

    #[test]
    fn snapshot_compaction_drops_execution_results_if_the_approval_does_not_fit() {
        fn history_with_result(padding: usize, outcome: CommandExecutionOutcome) -> AgentSession {
            let mut session = AgentSession::new(8);
            session.submit_user("show the working directory").unwrap();
            let proposal_id = accept_run_proposal(&mut session, "pwd");
            let _ = session.approve(proposal_id).unwrap();
            session.observe_execution(proposal_id, outcome).unwrap();
            session
                .accept_model_reply(r#"{"action":"say","message":"Found it."}"#)
                .unwrap();
            add_escape_heavy_snapshot_turns(&mut session, padding);
            session
        }

        for outcome in [
            CommandExecutionOutcome::exited(0, "/workspace"),
            CommandExecutionOutcome::failed(CommandExecutionFailure::TimedOut, "deadline"),
        ] {
            // Fit the result as the first turn of a suffix, with no space
            // left for its approved proposal.
            let mut orphan = history_with_result(1, outcome.clone()).snapshot().unwrap();
            orphan.transcript.drain(..2);
            orphan.transcript_truncated = true;
            assert!(
                is_documented_execution_result(orphan.transcript.first(), ProposalId(1))
                    || matches!(orphan.transcript[0], Turn::Observation { .. })
            );
            let padding = MAX_AGENT_SNAPSHOT_JSON_BYTES - orphan.to_json().unwrap().len() + 1;
            let live = history_with_result(padding, outcome);
            let snapshot = live.snapshot().unwrap();
            assert!(snapshot.transcript_truncated());
            assert_eq!(snapshot.transcript().len(), live.transcript().len() - 3);
            assert!(snapshot.transcript() == &live.transcript()[3..]);
            assert_snapshot_roundtrips(&live);
        }
    }

    #[test]
    fn snapshot_compaction_drops_feedback_if_the_rejected_proposal_does_not_fit() {
        fn history_with_rejection(padding: usize) -> AgentSession {
            let mut session = AgentSession::new(8);
            session.submit_user("inspect the repository").unwrap();
            let id = accept_run_proposal(&mut session, "pwd");
            session
                .reject_with_feedback(id, "inspect files instead")
                .unwrap();
            session
                .accept_model_reply(r#"{"action":"say","message":"Found it."}"#)
                .unwrap();
            add_escape_heavy_snapshot_turns(&mut session, padding);
            session
        }

        let mut orphan = history_with_rejection(1).snapshot().unwrap();
        orphan.transcript.drain(..2);
        orphan.transcript_truncated = true;
        assert!(
            matches!(orphan.transcript.first(), Some(Turn::User(feedback))
            if feedback == "inspect files instead")
        );
        let padding = MAX_AGENT_SNAPSHOT_JSON_BYTES - orphan.to_json().unwrap().len() + 1;
        // Older version-1 snapshots could still begin with this feedback.
        let legacy = AgentSession::restore(orphan).unwrap();
        assert_eq!(legacy.state(), AgentState::Ready);
        assert!(legacy.can_retry_model());
        assert!(legacy.model_request_token().is_none());
        let live = history_with_rejection(padding);
        let snapshot = live.snapshot().unwrap();
        assert!(!live.transcript_truncated());
        assert!(snapshot.transcript_truncated());
        assert!(snapshot.transcript() == &live.transcript()[3..]);
        assert_snapshot_roundtrips(&live);
    }

    fn protocol_error_padding_with_prompt_bytes(mut bytes: usize) -> Vec<Turn> {
        let overhead = Turn::ProtocolError(String::new()).to_prompt().len();
        let mut turns = Vec::new();
        while bytes > 0 {
            assert!(bytes >= overhead, "padding target must fit one turn");
            let mut payload_bytes = bytes.saturating_sub(overhead).min(MAX_MESSAGE_BYTES);
            let remainder = bytes - overhead - payload_bytes;
            if remainder > 0 && remainder < overhead {
                // Leave exactly enough for one final diagnostic wrapper rather
                // than an unrepresentable fragment smaller than its framing.
                let shifted = overhead - remainder;
                assert!(payload_bytes >= shifted);
                payload_bytes -= shifted;
            }
            let turn = Turn::ProtocolError("x".repeat(payload_bytes));
            let cost = turn.to_prompt().len();
            assert!(cost <= bytes);
            turns.push(turn);
            bytes -= cost;
        }
        turns
    }

    fn full_budget_pending_session(command: &str) -> (AgentSession, ProposalId) {
        let id = ProposalId(1);
        let proposal = Turn::AssistantProposed {
            id,
            command: command.into(),
            status: ProposalStatus::Pending,
        };
        let proposal_bytes = proposal.to_prompt().len();
        let first_turn = Turn::User("x".into());
        let first_turn_bytes = first_turn.to_prompt().len();
        let mut transcript = vec![first_turn];
        transcript.extend(protocol_error_padding_with_prompt_bytes(
            MAX_STORED_TRANSCRIPT_BYTES - proposal_bytes - first_turn_bytes,
        ));
        transcript.push(proposal);
        assert_eq!(
            stored_transcript_bytes(&transcript),
            MAX_STORED_TRANSCRIPT_BYTES
        );
        let snapshot = AgentSessionSnapshot {
            version: AGENT_SNAPSHOT_VERSION,
            transcript,
            transcript_truncated: false,
            state: AgentState::AwaitingApproval { proposal_id: id },
            turns_used: 1,
            max_turns: 10,
            next_proposal_id: 2,
        };
        let session = AgentSession::restore(snapshot).expect("full-budget fixture is valid");
        assert!(!session.transcript_truncated());
        (session, id)
    }

    #[test]
    fn strict_parser_accepts_only_action_specific_schema() {
        assert_eq!(
            parse_action(r#"{"action":"say","message":"which repo?"}"#).unwrap(),
            ParsedAction::Say {
                thought: None,
                message: "which repo?".into()
            }
        );
        assert!(matches!(
            parse_action(r#"{"action":"run","command":"ls","message":"extra"}"#),
            Err(ParseError::UnexpectedField(_))
        ));
        assert!(matches!(
            parse_action("not json"),
            Err(ParseError::InvalidJson(_))
        ));
        assert!(matches!(
            parse_action(r#"{"action":"run","command":""}"#),
            Err(ParseError::EmptyField("command"))
        ));
        assert!(matches!(
            parse_action("{\"action\":\"run\",\"command\":\"printf ok\\nwhoami\"}"),
            Err(ParseError::InvalidCommand(_))
        ));
        assert!(matches!(
            parse_action("{\"action\":\"run\",\"command\":\"printf\\tok\"}"),
            Err(ParseError::InvalidCommand(_))
        ));
        for hidden in [
            '\u{202e}',
            '\u{2066}',
            '\u{200b}',
            '\u{2028}',
            '\u{feff}',
            '\u{00a0}',
            '\u{2003}',
            '\u{034f}',
            '\u{fe0f}',
            '\u{e0020}',
        ] {
            let reply = serde_json::json!({
                "action": "run",
                "command": format!("printf safe{hidden}; rm -rf important"),
            })
            .to_string();
            assert!(matches!(
                parse_action(&reply),
                Err(ParseError::InvalidCommand(message))
                    if message.contains("invisible or bidirectional")
            ));
        }
        assert!(parse_action(
            &serde_json::json!({"action": "run", "command": "printf '编译🙂'"}).to_string()
        )
        .is_ok());
    }

    #[test]
    fn model_commands_validate_original_bytes_before_normalizing_spaces() {
        for (command, expected) in [
            (
                " \npwd".to_string(),
                Err(ParseError::InvalidCommand(
                    "must be exactly one visible line".into(),
                )),
            ),
            (
                "pwd\t".to_string(),
                Err(ParseError::InvalidCommand(
                    "contains a control character".into(),
                )),
            ),
            (
                "\u{2028}pwd".to_string(),
                Err(ParseError::InvalidCommand(
                    "contains an invisible or bidirectional formatting character".into(),
                )),
            ),
            (
                format!("{}pwd ", " ".repeat(MAX_COMMAND_BYTES - 3)),
                Err(ParseError::FieldTooLarge("command")),
            ),
            (
                format!("{}pwd", " ".repeat(MAX_COMMAND_BYTES - 3)),
                Ok(ParsedAction::Run {
                    thought: None,
                    command: "pwd".into(),
                }),
            ),
            (
                "  pwd  ".to_string(),
                Ok(ParsedAction::Run {
                    thought: None,
                    command: "pwd".into(),
                }),
            ),
            (" \t\n ".to_string(), Err(ParseError::EmptyField("command"))),
            (
                " ".repeat(MAX_COMMAND_BYTES + 1),
                Err(ParseError::EmptyField("command")),
            ),
        ] {
            let action = serde_json::json!({"action": "run", "command": command});
            let arguments = serde_json::json!({"command": command});
            assert_eq!(parse_action(&action.to_string()), expected);
            assert_eq!(parse_tool_action("run", &arguments.to_string()), expected);
        }
    }

    #[test]
    fn run_action_rejects_unassigned_tag_plane_and_bidi_escapes() {
        // `validate_command` is the only gate between a model reply and an
        // approval card, so it has to refuse code points that are invisible
        // without being controls. U+E0000 and U+E0080 are unassigned, which
        // means `char::is_control` is false and they are not whitespace: an
        // enumeration of only the assigned tag characters let
        // `{"run": "ls -la /etc\u{E0000}"}` through.
        for hidden in [
            '\u{e0000}',
            '\u{e0002}',
            '\u{e001f}',
            '\u{e0080}',
            '\u{e00ff}',
            '\u{e01f0}',
            '\u{e0fff}',
            '\u{fff0}',
            '\u{fff8}',
            '\u{202a}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}',
            '\u{2068}',
            '\u{2069}',
        ] {
            let command = format!("ls -la /etc{hidden}");
            assert!(
                matches!(
                    validate_command(&command),
                    Err(ParseError::InvalidCommand(ref message))
                        if message.contains("invisible or bidirectional")
                ),
                "validate_command accepted U+{:04X}",
                hidden as u32
            );
            let reply = serde_json::json!({"action": "run", "command": command}).to_string();
            assert!(
                matches!(
                    parse_action(&reply),
                    Err(ParseError::InvalidCommand(ref message))
                        if message.contains("invisible or bidirectional")
                ),
                "parse_action accepted U+{:04X}",
                hidden as u32
            );
        }
        // The widened ranges must not swallow assigned neighbours: a command
        // that legitimately spells them still parses.
        for visible in ['\u{fff9}', '\u{fffb}', '\u{13430}'] {
            let reply = serde_json::json!({
                "action": "run",
                "command": format!("printf '%s' '{visible}'"),
            })
            .to_string();
            assert!(
                parse_action(&reply).is_ok(),
                "parse_action rejected legitimate U+{:04X}",
                visible as u32
            );
        }
    }

    #[test]
    fn action_protocol_rejects_duplicate_json_members_in_both_carriers() {
        let text = r#"{"action":"run","command":"printf safe","command":"rm -rf important"}"#;
        let Err(ParseError::InvalidJson(message)) = parse_action(text) else {
            panic!("duplicate text-protocol command must fail as invalid JSON");
        };
        assert!(message.contains("duplicate JSON object member"));
        assert!(!message.contains("command"));

        // JSON escape decoding happens before member comparison, so two wire
        // spellings cannot bypass the same rule in native tool arguments.
        let native = r#"{"command":"printf safe","\u0063ommand":"rm -rf important"}"#;
        let Err(ParseError::InvalidJson(message)) = parse_tool_action("run", native) else {
            panic!("duplicate native-tool command must fail as invalid JSON");
        };
        assert!(message.contains("duplicate JSON object member"));
        assert!(!message.contains("command"));
    }

    #[test]
    fn parser_tolerates_one_json_fence_but_no_prose() {
        let parsed =
            parse_action("```json\n{\"action\":\"done\",\"message\":\"ok\"}\n```").unwrap();
        assert!(matches!(parsed, ParsedAction::Done { .. }));
        assert!(parse_action("result: {\"action\":\"done\",\"message\":\"ok\"}").is_err());
        assert!(parse_action("```text\n{}\n```").is_err());
    }

    #[test]
    fn action_parser_bounds_raw_json_and_reported_unknown_keys() {
        let oversized = format!(
            r#"{{"action":"say","message":"ok","padding":"{}"}}"#,
            "x".repeat(MAX_ACTION_JSON_BYTES)
        );
        assert_eq!(
            parse_action(&oversized),
            Err(ParseError::FieldTooLarge("reply"))
        );

        let unknown = "x".repeat(MAX_TOOL_NAME_BYTES * 4);
        let reply = format!(r#"{{"action":"say","message":"ok","{unknown}":true}}"#);
        let Err(ParseError::UnexpectedField(reported)) = parse_action(&reply) else {
            panic!("expected the unknown field to fail closed");
        };
        assert!(reported.len() <= MAX_TOOL_NAME_BYTES);
        assert!(reported.contains("bytes elided"));
    }

    #[test]
    fn approval_is_explicit_and_observation_advances_session() {
        let mut session = AgentSession::new(4);
        session.submit_user("show files").unwrap();
        let outcome = session.accept_model_reply(&run_reply("ls -la")).unwrap();
        let ModelOutcome::Proposal { id, .. } = outcome else {
            panic!("expected proposal")
        };
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
        let approved = session.approve(id).unwrap();
        assert_eq!(approved.command, "ls -la");
        assert_eq!(
            session.state(),
            AgentState::AwaitingObservation { proposal_id: id }
        );
        session.observe(id, 0, "a\nb").unwrap();
        assert_eq!(session.state(), AgentState::AwaitingModel);
        assert!(matches!(
            session.transcript().last(),
            Some(Turn::Observation { .. })
        ));
    }

    #[test]
    fn execution_failures_advance_without_inventing_an_exit_status() {
        for (failure, description) in [
            (CommandExecutionFailure::FailedToStart, "failed to start"),
            (CommandExecutionFailure::TimedOut, "timed out"),
            (CommandExecutionFailure::Cancelled, "was cancelled"),
        ] {
            let mut session = AgentSession::new(4);
            session.submit_user("inspect").unwrap();
            let id = accept_run_proposal(&mut session, "long-running-command");
            let _approved = session.approve(id).unwrap();

            let outcome = CommandExecutionOutcome::failed(failure, "partial output");
            assert_eq!(outcome.exit_code(), None);
            assert_eq!(outcome.failure(), Some(failure));
            assert_eq!(outcome.evidence(), "partial output");
            session.observe_execution(id, outcome).unwrap();
            assert_eq!(session.state(), AgentState::AwaitingModel);
            assert!(matches!(
                session.transcript().last(),
                Some(Turn::ProtocolError(message))
                    if message.contains(description)
                        && message.contains("no normal exit status")
                        && message.contains("partial output")
            ));
            let prompt = session.build_user_prompt();
            assert!(prompt.contains("previous Agent turn failed"));
            assert!(prompt.contains("no normal exit status was available"));
            assert!(!prompt.contains("Output (exit="));
            assert_snapshot_roundtrips(&session);
        }
    }

    #[test]
    fn typed_normal_exit_preserves_real_status_and_restores() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "false");
        let _approved = session.approve(id).unwrap();

        let outcome = CommandExecutionOutcome::exited(23, "checked output");
        assert_eq!(outcome.exit_code(), Some(23));
        assert_eq!(outcome.failure(), None);
        assert_eq!(outcome.evidence(), "checked output");
        session.observe_execution(id, outcome).unwrap();

        assert!(matches!(
            session.transcript().last(),
            Some(Turn::Observation {
                proposal_id,
                exit_code: 23,
                output_sample,
            }) if *proposal_id == id && output_sample == "checked output"
        ));
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn execution_failure_detail_is_bounded_utf8_safe_and_untrusted() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "slow-command");
        let _approved = session.approve(id).unwrap();

        let detail = "部分输出🙂".repeat(MAX_OBSERVATION_BYTES);
        session
            .observe_execution_failure(id, CommandExecutionFailure::TimedOut, &detail)
            .unwrap();
        let Some(Turn::ProtocolError(message)) = session.transcript().last() else {
            panic!("execution failure must be retained as a bounded diagnostic");
        };
        assert!(message.contains("Untrusted diagnostic or partial output"));
        assert!(message.contains("bytes elided"));
        assert!(message.len() <= MAX_MESSAGE_BYTES);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn execution_failure_is_proposal_bound_and_atomic_on_error() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        let _approved = session.approve(id).unwrap();
        let state_before = session.state();
        let transcript_before = session.transcript().to_vec();
        let stale = ProposalId(id.get() + 1);

        assert_eq!(
            session.observe_execution(
                stale,
                CommandExecutionOutcome::failed(
                    CommandExecutionFailure::FailedToStart,
                    "not found",
                ),
            ),
            Err(SessionError::StaleProposal {
                expected: id,
                received: stale,
            })
        );
        assert_eq!(session.state(), state_before);
        assert_eq!(session.transcript(), transcript_before);

        session
            .observe_execution_failure(id, CommandExecutionFailure::FailedToStart, "not found")
            .unwrap();
        assert!(matches!(
            session.observe_execution_failure(id, CommandExecutionFailure::Cancelled, ""),
            Err(SessionError::InvalidTransition { .. })
        ));
    }

    #[test]
    fn model_transport_failure_does_not_erase_execution_failure_context() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "missing-command");
        let _approved = session.approve(id).unwrap();
        session
            .observe_execution_failure(
                id,
                CommandExecutionFailure::FailedToStart,
                "executable not found",
            )
            .unwrap();

        session.model_failed("provider unavailable").unwrap();
        assert_eq!(session.state(), AgentState::Ready);
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("no normal exit status was available"));
        assert!(prompt.contains("provider unavailable"));
        assert!(session.can_retry_model());
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn pending_proposal_is_a_state_bound_borrowed_view() {
        let mut session = AgentSession::new(4);
        assert_eq!(session.pending_proposal(), None);

        session.submit_user("show files").unwrap();
        assert_eq!(session.pending_proposal(), None);
        let id = accept_run_proposal(&mut session, "ls -la");
        assert_eq!(
            session.pending_proposal(),
            Some(PendingProposal {
                id,
                command: "ls -la",
            })
        );

        let snapshot = session.snapshot().unwrap();
        let restored = AgentSession::restore(snapshot).unwrap();
        assert_eq!(
            restored.pending_proposal(),
            Some(PendingProposal {
                id,
                command: "ls -la",
            })
        );

        session.reject(id).unwrap();
        assert_eq!(session.pending_proposal(), None);
    }

    #[test]
    fn edit_and_approve_returns_only_edited_command() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("rm -rf /")).unwrap()
        else {
            panic!("expected proposal")
        };
        let approved = session.edit_and_approve(id, "  ls /  ").unwrap();
        assert_eq!(approved.command, "  ls /  ");
        assert!(approved.danger.is_none());
    }

    #[test]
    fn edited_proposal_cannot_hide_additional_pty_input() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("pwd")).unwrap()
        else {
            panic!("expected proposal")
        };

        assert!(matches!(
            session.edit_and_approve(id, "pwd\nwhoami"),
            Err(SessionError::Protocol(ParseError::InvalidCommand(_)))
        ));
        assert!(matches!(
            session.edit_and_approve(id, "pwd\t--help"),
            Err(SessionError::Protocol(ParseError::InvalidCommand(_)))
        ));
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
    }

    #[test]
    fn edited_command_recomputes_risk_before_execution_handoff() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, danger, .. } = session
            .accept_model_reply(&run_reply("git status"))
            .unwrap()
        else {
            panic!("expected proposal")
        };
        assert!(danger.is_none());

        let approved = session
            .edit_and_approve(id, "git reset --hard HEAD~1")
            .unwrap();
        assert!(approved.danger.is_some());
    }

    #[test]
    fn in_place_proposal_transitions_recompact_before_snapshotting() {
        let (mut approved, approved_id) = full_budget_pending_session("true");
        let _approved_command = approved.approve(approved_id).unwrap();
        assert!(approved.transcript_truncated());
        assert!(stored_transcript_bytes(approved.transcript()) <= MAX_STORED_TRANSCRIPT_BYTES);
        assert_snapshot_roundtrips(&approved);

        let (mut edited, edited_id) = full_budget_pending_session("true");
        let _edited_command = edited
            .edit_and_approve(edited_id, "x".repeat(MAX_COMMAND_BYTES))
            .unwrap();
        assert!(edited.transcript_truncated());
        assert!(stored_transcript_bytes(edited.transcript()) <= MAX_STORED_TRANSCRIPT_BYTES);
        assert_snapshot_roundtrips(&edited);

        let (mut rejected, rejected_id) = full_budget_pending_session("true");
        rejected.reject(rejected_id).unwrap();
        assert!(rejected.transcript_truncated());
        assert!(stored_transcript_bytes(rejected.transcript()) <= MAX_STORED_TRANSCRIPT_BYTES);
        assert_snapshot_roundtrips(&rejected);

        let (mut manual, manual_id) = full_budget_pending_session("true");
        manual
            .edit_for_manual_review(manual_id, "x".repeat(MAX_COMMAND_BYTES))
            .unwrap();
        assert!(manual.transcript_truncated());
        assert!(stored_transcript_bytes(manual.transcript()) <= MAX_STORED_TRANSCRIPT_BYTES);
        assert_snapshot_roundtrips(&manual);
    }

    #[test]
    fn rejection_is_recorded_and_requests_an_alternative() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("find /")).unwrap()
        else {
            panic!("expected proposal")
        };
        session.reject(id).unwrap();
        assert_eq!(session.state(), AgentState::AwaitingModel);
        assert!(session.build_user_prompt().contains("user rejected"));
        assert!(matches!(
            session.transcript().last(),
            Some(Turn::AssistantProposed {
                status: ProposalStatus::Rejected,
                ..
            })
        ));
        assert_eq!(session.pending_proposal(), None);
        assert!(session.approve(id).is_err());
    }

    #[test]
    fn rejection_feedback_is_validated_atomically_and_sent_to_the_model() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "find /");
        let state_before = session.state();
        let transcript_before = session.transcript().to_vec();

        assert_eq!(
            session.reject_with_feedback(id, " \n\t "),
            Err(SessionError::EmptyUserMessage)
        );
        assert_eq!(session.state(), state_before);
        assert_eq!(session.transcript(), transcript_before);

        assert_eq!(
            session.reject_with_feedback(id, "x".repeat(MAX_MESSAGE_BYTES + 1)),
            Err(SessionError::UserMessageTooLarge)
        );
        assert_eq!(session.state(), state_before);
        assert_eq!(session.transcript(), transcript_before);
        assert_eq!(
            session.pending_proposal(),
            Some(PendingProposal {
                id,
                command: "find /",
            })
        );

        session
            .reject_with_feedback(id, "  stay inside the repository  ")
            .unwrap();
        assert_eq!(session.state(), AgentState::AwaitingModel);
        assert!(matches!(
            session.transcript().get(session.transcript().len() - 2),
            Some(Turn::AssistantProposed {
                status: ProposalStatus::Rejected,
                ..
            })
        ));
        assert_eq!(
            session.transcript().last(),
            Some(&Turn::User("stay inside the repository".into()))
        );
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("user rejected"));
        assert!(prompt.contains("User: stay inside the repository"));
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn stale_rejection_feedback_is_rejected_before_payload_validation() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        let stale = ProposalId(id.get() + 1);

        assert_eq!(
            session.reject_with_feedback(stale, ""),
            Err(SessionError::StaleProposal {
                expected: id,
                received: stale,
            })
        );
        assert_eq!(
            session.pending_proposal(),
            Some(PendingProposal { id, command: "pwd" })
        );
    }

    #[test]
    fn manual_review_records_non_execution_and_returns_to_user_control() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } = session
            .accept_model_reply(&run_reply("find . -maxdepth 1"))
            .unwrap()
        else {
            panic!("expected proposal")
        };

        let command = session
            .edit_for_manual_review(id, "  find . -maxdepth 2  ")
            .unwrap();
        assert_eq!(command, "  find . -maxdepth 2  ");
        assert_eq!(session.state(), AgentState::Ready);
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("manual review"));
        assert!(prompt.contains("it was not executed"));
        assert!(session.approve(id).is_err());
    }

    #[test]
    fn manual_review_rejects_hidden_submission_bytes() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("pwd")).unwrap()
        else {
            panic!("expected proposal")
        };

        assert!(matches!(
            session.edit_for_manual_review(id, "pwd\rwhoami"),
            Err(SessionError::Protocol(ParseError::InvalidCommand(_)))
        ));
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
    }

    #[test]
    fn stale_observation_and_out_of_order_actions_fail() {
        let mut session = AgentSession::new(3);
        assert!(session.approve(ProposalId(1)).is_err());
        session.submit_user("inspect").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("pwd")).unwrap()
        else {
            panic!("expected proposal")
        };
        let _approved = session.approve(id).unwrap();
        assert!(matches!(
            session.observe(ProposalId(id.get() + 1), 0, "wrong"),
            Err(SessionError::StaleProposal { .. })
        ));
    }

    #[test]
    fn malformed_reply_never_becomes_a_proposal() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        assert!(matches!(
            session.accept_model_reply("run: rm -rf /"),
            Err(SessionError::Protocol(_))
        ));
        assert_eq!(session.state(), AgentState::Ready);
        assert!(!session
            .transcript()
            .iter()
            .any(|turn| matches!(turn, Turn::AssistantProposed { .. })));
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("previous Agent turn failed"));
        assert!(!prompt.contains("violated the JSON protocol"));
    }

    #[test]
    fn failed_model_turn_can_retry_without_duplicate_user_input() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        session.model_failed("temporary network error").unwrap();
        assert!(session.can_retry_model());
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("previous Agent turn failed"));
        assert!(prompt.contains("temporary network error"));
        assert!(!prompt.contains("violated the JSON protocol"));
        let transcript_len = session.transcript().len();

        session.retry_model().unwrap();
        assert_eq!(session.state(), AgentState::AwaitingModel);
        assert_eq!(session.transcript().len(), transcript_len);
        assert!(!session.can_retry_model());
    }

    #[test]
    fn repeated_transport_retries_replace_the_previous_failure() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        for index in 0..100 {
            session
                .model_failed(format!(
                    "temporary network error {index} {}",
                    "x".repeat(32 * 1024)
                ))
                .unwrap();
            assert!(session.can_retry_model());
            if index < 99 {
                session.retry_model().unwrap();
            }
        }

        assert_eq!(session.transcript().len(), 2);
        assert!(session.build_user_prompt().len() <= MAX_SESSION_REPLAY_BYTES + 128);
        assert!(session.build_user_prompt().contains("network error 99"));
    }

    #[test]
    fn revised_instructions_cannot_grow_failed_session_without_bound() {
        let mut session = AgentSession::new(3);
        for index in 0..300 {
            session
                .submit_user(format!("revision {index} {}", "x".repeat(1024)))
                .unwrap();
            session
                .model_failed(format!("provider unavailable {index}"))
                .unwrap();
        }

        assert!(session.transcript().len() <= MAX_STORED_TRANSCRIPT_ENTRIES);
        assert!(
            stored_transcript_bytes(session.transcript()) <= MAX_STORED_TRANSCRIPT_BYTES,
            "stored Agent transcript exceeded its byte budget"
        );
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("older Agent activity was omitted"));
        assert!(prompt.contains("provider unavailable 299"));
    }

    #[test]
    fn oversized_user_message_is_rejected_without_starting_a_turn() {
        let mut session = AgentSession::new(3);
        assert_eq!(
            session.submit_user("界".repeat(MAX_MESSAGE_BYTES)),
            Err(SessionError::UserMessageTooLarge)
        );
        assert_eq!(session.state(), AgentState::Ready);
        assert!(session.transcript().is_empty());
    }

    #[test]
    fn successful_turn_is_not_retryable_as_a_failure() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        assert!(matches!(
            session
                .accept_model_reply(r#"{"action":"say","message":"ready"}"#)
                .unwrap(),
            ModelOutcome::Said(_)
        ));
        assert!(!session.can_retry_model());
        assert!(session.retry_model().is_err());
    }

    #[test]
    fn completed_task_can_reopen_for_a_context_preserving_follow_up() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        assert!(matches!(
            session
                .accept_model_reply(r#"{"action":"done","message":"inspection complete"}"#)
                .unwrap(),
            ModelOutcome::Completed(_)
        ));
        let transcript_len = session.transcript().len();
        assert!(session.can_continue_after_completion());

        session.continue_after_completion().unwrap();
        assert_eq!(session.state(), AgentState::Ready);
        assert_eq!(session.transcript().len(), transcript_len);
        session.submit_user("now show a concise summary").unwrap();
        let prompt = session.build_user_prompt();
        assert!(prompt.contains("inspection complete"));
        assert!(prompt.contains("now show a concise summary"));
    }

    #[test]
    fn terminal_session_can_start_a_fresh_task_with_a_reset_budget() {
        let mut session = AgentSession::new(1);
        session.submit_user("inspect").unwrap();
        session
            .accept_model_reply(r#"{"action":"say","message":"one turn used"}"#)
            .unwrap();
        assert_eq!(session.state(), AgentState::TurnLimitReached);
        assert_eq!(session.turns_used(), 1);
        assert!(!session.transcript().is_empty());
        let old_task_token = session.cancellation_token();

        session.start_new_task().unwrap();
        assert!(old_task_token.is_cancelled());
        assert!(!session.cancellation_token().is_cancelled());
        assert_eq!(session.state(), AgentState::Ready);
        assert_eq!(session.turns_used(), 0);
        assert_eq!(session.max_turns(), 1);
        assert!(session.transcript().is_empty());
        session.submit_user("fresh task").unwrap();
    }

    #[test]
    fn task_reset_never_reuses_an_old_approval_binding() {
        let mut session = AgentSession::new(1);
        session.submit_user("first task").unwrap();
        let ModelOutcome::Proposal { id: old_id, .. } = session
            .accept_model_reply(&run_reply("printf old"))
            .unwrap()
        else {
            panic!("expected first proposal")
        };
        session.reject(old_id).unwrap();
        assert_eq!(session.state(), AgentState::TurnLimitReached);

        session.start_new_task().unwrap();
        session.submit_user("second task").unwrap();
        let ModelOutcome::Proposal { id: new_id, .. } = session
            .accept_model_reply(&run_reply("rm -rf important-data"))
            .unwrap()
        else {
            panic!("expected second proposal")
        };
        assert!(new_id.get() > old_id.get());

        assert_eq!(
            session.approve(old_id),
            Err(SessionError::StaleProposal {
                expected: new_id,
                received: old_id,
            })
        );
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval {
                proposal_id: new_id
            }
        );
    }

    #[test]
    fn active_task_cannot_be_reset_or_reopened_accidentally() {
        let mut session = AgentSession::new(3);
        assert!(session.start_new_task().is_err());
        assert!(session.continue_after_completion().is_err());
        session.submit_user("inspect").unwrap();
        assert!(session.start_new_task().is_err());
    }

    #[test]
    fn turn_cap_allows_final_observation_then_seals() {
        let mut session = AgentSession::new(1);
        session.submit_user("pwd").unwrap();
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&run_reply("pwd")).unwrap()
        else {
            panic!("expected proposal")
        };
        let _approved = session.approve(id).unwrap();
        session.observe(id, 0, "/tmp").unwrap();
        assert_eq!(session.state(), AgentState::TurnLimitReached);
        assert!(matches!(
            session.submit_user("again"),
            Err(SessionError::TurnLimitReached)
        ));
    }

    #[test]
    fn turn_cap_allows_final_execution_failure_then_seals() {
        let mut session = AgentSession::new(1);
        session.submit_user("run once").unwrap();
        let id = accept_run_proposal(&mut session, "missing-command");
        let _approved = session.approve(id).unwrap();
        session
            .observe_execution_failure(
                id,
                CommandExecutionFailure::FailedToStart,
                "executable was not found",
            )
            .unwrap();

        assert_eq!(session.state(), AgentState::TurnLimitReached);
        assert!(session
            .build_user_prompt()
            .contains("no normal exit status was available"));
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn restore_rejects_post_limit_model_failure_after_observation() {
        for max_turns in [1, 2] {
            let mut session = AgentSession::new(max_turns);
            session.submit_user("inspect").unwrap();
            let id = accept_run_proposal(&mut session, "pwd");
            let _approved = session.approve(id).unwrap();
            let interrupted = AgentSession::restore(session.snapshot().unwrap()).unwrap();
            assert_snapshot_roundtrips(&interrupted);
            session.observe(id, 0, "/workspace").unwrap();
            assert_snapshot_roundtrips(&session);

            if max_turns == 2 {
                session.model_failed("provider unavailable").unwrap();
                assert_snapshot_roundtrips(&session);
                session.retry_model().unwrap();
                assert!(matches!(
                    session.accept_model_reply("not action JSON"),
                    Err(SessionError::Protocol(_))
                ));
                assert_eq!(session.state(), AgentState::TurnLimitReached);
                assert_snapshot_roundtrips(&session);
                continue;
            }
            assert!(matches!(
                session.model_failed("provider unavailable"),
                Err(SessionError::InvalidTransition {
                    state: AgentState::TurnLimitReached,
                    ..
                })
            ));
            let mut snapshot = session.snapshot().unwrap();
            snapshot
                .transcript
                .push(Turn::ProtocolError("provider unavailable".into()));
            let mut compacted = snapshot.clone();
            compacted.transcript.remove(0);
            compacted.transcript_truncated = true;
            for invalid in [snapshot, compacted] {
                let decoded = AgentSessionSnapshot::from_json(&invalid.to_json().unwrap()).unwrap();
                assert!(matches!(
                    AgentSession::restore(decoded),
                    Err(AgentSnapshotError::Invalid(reason))
                        if reason.contains("model diagnostic follows an exhausted")
                ));
            }
        }
    }

    #[test]
    fn restore_rejects_post_limit_user_input_after_manual_review() {
        for max_turns in [1, 2] {
            let mut session = AgentSession::new(max_turns);
            session.submit_user("inspect").unwrap();
            let id = accept_run_proposal(&mut session, "pwd");
            session.edit_for_manual_review(id, "pwd").unwrap();
            assert_snapshot_roundtrips(&session);

            if max_turns == 2 {
                session.submit_user("again").unwrap();
                session.model_failed("provider unavailable").unwrap();
                assert_snapshot_roundtrips(&session);
                continue;
            }
            assert_eq!(
                session.submit_user("again"),
                Err(SessionError::TurnLimitReached)
            );
            let mut snapshot = session.snapshot().unwrap();
            snapshot.transcript.extend([
                Turn::User("again".into()),
                Turn::ProtocolError("provider unavailable".into()),
            ]);
            let decoded = AgentSessionSnapshot::from_json(&snapshot.to_json().unwrap()).unwrap();
            assert!(matches!(
                AgentSession::restore(decoded),
                Err(AgentSnapshotError::Invalid(reason))
                    if reason.contains("user turn follows an exhausted")
            ));
        }
    }

    #[test]
    fn final_turn_user_input_preserves_pending_review_and_execution() {
        let mut session = AgentSession::new(1);
        session.submit_user("inspect").unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        let before = session.snapshot().unwrap().to_json().unwrap();
        assert!(matches!(
            session.submit_user("another instruction"),
            Err(SessionError::InvalidTransition {
                state: AgentState::AwaitingApproval { .. },
                ..
            })
        ));
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
        assert_snapshot_roundtrips(&session);
        assert_eq!(session.pending_proposal().unwrap().id, id);

        let _approved = session.approve(id).unwrap();
        let before = session.snapshot().unwrap().to_json().unwrap();
        assert!(matches!(
            session.submit_user("another instruction"),
            Err(SessionError::InvalidTransition {
                state: AgentState::AwaitingObservation { .. },
                ..
            })
        ));
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
        assert_snapshot_roundtrips(&session);
        session.observe(id, 0, "/workspace").unwrap();
        assert_eq!(session.state(), AgentState::TurnLimitReached);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn final_turn_user_input_does_not_change_completed_state() {
        let mut session = AgentSession::new(1);
        session.submit_user("inspect").unwrap();
        session
            .accept_model_reply(r#"{"action":"done","message":"complete"}"#)
            .unwrap();
        let before = session.snapshot().unwrap().to_json().unwrap();
        assert!(matches!(
            session.submit_user("again"),
            Err(SessionError::InvalidTransition {
                state: AgentState::Completed,
                ..
            })
        ));
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
        assert_eq!(session.state(), AgentState::Completed);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn final_turn_rejection_feedback_stays_restorable_without_another_request() {
        let mut session = AgentSession::new(1);
        session.submit_user("inspect").unwrap();
        let request = session.model_request_token().unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        session
            .reject_with_feedback(id, "do not run this command")
            .unwrap();
        assert_eq!(session.state(), AgentState::TurnLimitReached);
        assert!(!request.is_active());
        assert!(session.model_request_token().is_none());
        assert!(
            matches!(session.transcript().last(), Some(Turn::User(feedback))
            if feedback == "do not run this command")
        );
        assert_snapshot_roundtrips(&session);

        // A user turn after any other exhausted boundary is still impossible.
        let mut forged = session.snapshot().unwrap();
        let preceding = forged.transcript.len() - 2;
        let Turn::AssistantProposed { status, .. } = &mut forged.transcript[preceding] else {
            panic!("feedback must immediately follow its rejected proposal");
        };
        *status = ProposalStatus::ManualReview;
        assert!(matches!(
            AgentSession::restore(forged),
            Err(AgentSnapshotError::Invalid(_))
        ));
    }

    #[test]
    fn model_request_retry_rejects_late_response_and_failure_atomically() {
        let mut session = AgentSession::new(4);
        assert!(session.model_request_token().is_none());
        session.submit_user("inspect").unwrap();
        let old = session.model_request_token().unwrap();
        assert!(old.is_active());
        session.model_failed_for(&old, "request timed out").unwrap();
        assert!(!old.is_active());
        assert!(session.model_request_token().is_none());
        session.retry_model().unwrap();
        let current = session.model_request_token().unwrap();
        let before = session.snapshot().unwrap().to_json().unwrap();

        assert_eq!(
            session.accept_model_reply_for(&old, &run_reply("printf stale")),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(
            session.model_failed_for(&old, "late failure"),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
        assert_eq!(session.turns_used(), 0);
        assert!(current.is_active());

        let response = crate::response::AgentResponse::NativeTools(tool_reply(
            TOOL_RUN,
            r#"{"command":"pwd"}"#,
        ));
        let ModelOutcome::Proposal { id, .. } = session
            .accept_agent_response_for(&current, &response)
            .unwrap()
        else {
            panic!("current response must become a review proposal");
        };
        assert!(!current.is_active());
        assert!(session.model_request_token().is_none());
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
        let before_duplicate = session.snapshot().unwrap().to_json().unwrap();
        let duplicate = session
            .accept_agent_response_for(&current, &response)
            .unwrap_err();
        assert_eq!(duplicate, ModelRequestError::StaleRequest);
        assert!(std::error::Error::source(&duplicate).is_none());
        assert_eq!(
            session.snapshot().unwrap().to_json().unwrap(),
            before_duplicate
        );
        assert_eq!(session.turns_used(), 1);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn model_request_rejects_another_live_session_before_parsing() {
        let mut first = AgentSession::new(4);
        let mut second = AgentSession::new(4);
        first.submit_user("first").unwrap();
        second.submit_user("second").unwrap();
        let first_request = first.model_request_token().unwrap();
        let second_request = second.model_request_token().unwrap();
        let before = second.snapshot().unwrap().to_json().unwrap();
        assert_eq!(
            second.accept_model_reply_for(&first_request, "invalid json"),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(second.snapshot().unwrap().to_json().unwrap(), before);
        assert!(first_request.is_active());
        assert!(second_request.is_active());
        assert_eq!(second.turns_used(), 0);

        let another_read = second.model_request_token().unwrap();
        second
            .accept_model_reply_for(&another_read, r#"{"action":"say","message":"second"}"#)
            .unwrap();
        assert!(!second_request.is_active());
        assert!(!another_read.is_active());
        assert!(first_request.is_active());
    }

    #[test]
    fn model_request_rotates_after_rejection_and_observation() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let initial = session.model_request_token().unwrap();
        let ModelOutcome::Proposal { id, .. } = session
            .accept_model_reply_for(&initial, &run_reply("pwd"))
            .unwrap()
        else {
            panic!("expected initial proposal");
        };
        assert!(!initial.is_active());
        session
            .reject_with_feedback(id, "show files instead")
            .unwrap();
        let after_rejection = session.model_request_token().unwrap();
        assert!(after_rejection.is_active());
        let reply = tool_reply(TOOL_RUN, r#"{"command":"ls"}"#);
        let ModelOutcome::Proposal { id, .. } = session
            .accept_model_tool_reply_for(&after_rejection, &reply)
            .unwrap()
        else {
            panic!("expected replacement proposal");
        };
        assert!(!after_rejection.is_active());
        let _approved = session.approve(id).unwrap();
        assert!(session.model_request_token().is_none());
        session.observe(id, 0, "Cargo.toml").unwrap();
        let after_output = session.model_request_token().unwrap();
        let before = session.snapshot().unwrap().to_json().unwrap();
        assert_eq!(
            session.accept_model_tool_reply_for(&after_rejection, &reply),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
        assert!(after_output.is_active());
        session
            .accept_model_reply_for(&after_output, r#"{"action":"done","message":"checked"}"#)
            .unwrap();
        assert!(!after_output.is_active());
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn model_request_restore_suspends_until_explicit_rearm() {
        let mut original = AgentSession::new(4);
        original.submit_user("inspect").unwrap();
        let original_request = original.model_request_token().unwrap();
        let encoded = original.snapshot().unwrap().to_json().unwrap();
        let mut restored =
            AgentSession::restore(AgentSessionSnapshot::from_json(&encoded).unwrap()).unwrap();
        assert_eq!(restored.state(), AgentState::Ready);
        assert!(restored.model_request_token().is_none());
        assert!(restored.can_retry_model());
        assert!(
            matches!(restored.transcript().last(), Some(Turn::ProtocolError(note))
            if note.contains("model request has an unknown result"))
        );
        let suspended = restored.snapshot().unwrap().to_json().unwrap();
        let repeated =
            AgentSession::restore(AgentSessionSnapshot::from_json(&suspended).unwrap()).unwrap();
        assert_eq!(repeated.snapshot().unwrap().to_json().unwrap(), suspended);
        assert_eq!(restored.turns_used(), original.turns_used());
        assert_eq!(
            restored.accept_model_reply_for(&original_request, &run_reply("pwd")),
            Err(ModelRequestError::StaleRequest)
        );
        assert!(matches!(
            restored.accept_model_reply(&run_reply("pwd")),
            Err(SessionError::InvalidTransition {
                state: AgentState::Ready,
                ..
            })
        ));
        assert_eq!(restored.snapshot().unwrap().to_json().unwrap(), suspended);
        assert!(original_request.is_active());

        restored.retry_model().unwrap();
        let restored_request = restored.model_request_token().unwrap();
        assert_eq!(
            original.model_failed_for(&restored_request, "another instance failed"),
            Err(ModelRequestError::StaleRequest)
        );
        assert!(original_request.is_active());
        assert!(restored_request.is_active());
        restored
            .accept_model_reply_for(&restored_request, &run_reply("pwd"))
            .unwrap();
        assert!(!restored_request.is_active());
        assert!(original_request.is_active());
        assert_snapshot_roundtrips(&restored);
    }

    #[test]
    fn model_request_cancel_and_drop_retire_transport_handles() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let request = session.model_request_token().unwrap();
        let transcript = session.transcript().to_vec();
        session.cancel();
        assert!(!request.is_active());
        assert!(session.model_request_token().is_none());
        assert_eq!(
            session.accept_model_reply_for(&request, &run_reply("pwd")),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(session.transcript(), transcript);
        assert_eq!(session.turns_used(), 0);

        let dropped = {
            let mut session = AgentSession::new(4);
            session.submit_user("inspect").unwrap();
            session.model_request_token().unwrap()
        };
        assert!(!dropped.is_active());
    }

    #[test]
    fn model_request_task_reset_cannot_reuse_a_finished_callback() {
        let mut session = AgentSession::new(1);
        session.submit_user("first task").unwrap();
        let first = session.model_request_token().unwrap();
        session
            .accept_model_reply_for(&first, r#"{"action":"done","message":"finished"}"#)
            .unwrap();
        session.start_new_task().unwrap();
        assert!(session.model_request_token().is_none());
        session.submit_user("second task").unwrap();
        let second = session.model_request_token().unwrap();
        assert_eq!(
            session.accept_model_reply_for(&first, &run_reply("printf old")),
            Err(ModelRequestError::StaleRequest)
        );
        assert!(!first.is_active());
        assert!(second.is_active());
        assert_eq!(session.turns_used(), 0);
        session
            .accept_model_reply_for(&second, &run_reply("pwd"))
            .unwrap();
        assert!(!second.is_active());
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn model_request_protocol_error_retires_only_its_attempt() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let first = session.model_request_token().unwrap();
        let error = session
            .accept_model_reply_for(&first, "not json")
            .unwrap_err();
        assert!(matches!(
            error,
            ModelRequestError::Session(SessionError::Protocol(_))
        ));
        assert!(std::error::Error::source(&error).is_some());
        assert!(!first.is_active());
        assert_eq!(session.turns_used(), 1);
        assert!(session.can_retry_model());
        assert_transcript_byte_accounting(&session);
        session.retry_model().unwrap();
        let current = session.model_request_token().unwrap();
        assert_eq!(
            session.accept_model_reply_for(&first, "not json"),
            Err(ModelRequestError::StaleRequest)
        );
        assert!(current.is_active());
        assert_eq!(session.turns_used(), 1);
        session
            .model_failed_for(&current, "transport failed")
            .unwrap();
        assert!(!current.is_active());
        assert_eq!(session.turns_used(), 1);
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn legacy_model_callbacks_retire_request_handles_too() {
        let mut session = AgentSession::new(4);
        session.submit_user("inspect").unwrap();
        let first = session.model_request_token().unwrap();
        session.model_failed("transport failed").unwrap();
        assert!(!first.is_active());
        session.retry_model().unwrap();
        let second = session.model_request_token().unwrap();
        let id = accept_run_proposal(&mut session, "pwd");
        assert!(!second.is_active());
        let _approved = session.approve(id).unwrap();
        session
            .observe_execution_failure(id, CommandExecutionFailure::TimedOut, "")
            .unwrap();
        let third = session.model_request_token().unwrap();
        assert!(third.is_active());
        session
            .accept_model_tool_reply(&tool_reply(TOOL_DONE, r#"{"message":"complete"}"#))
            .unwrap();
        assert!(!third.is_active());
        assert!(session.model_request_token().is_none());
        assert_snapshot_roundtrips(&session);
    }

    #[test]
    fn cancellation_token_and_state_are_immediate() {
        let mut session = AgentSession::new(3);
        let token = session.cancellation_token();
        session.submit_user("inspect").unwrap();
        session.cancel();
        assert!(token.is_cancelled());
        assert_eq!(session.state(), AgentState::Cancelled);
        assert!(matches!(
            session.accept_model_reply(&run_reply("pwd")),
            Err(SessionError::Cancelled)
        ));
    }

    fn tool_reply(name: &str, arguments: &str) -> ToolResponse {
        ToolResponse::new(
            "",
            vec![crate::tools::ToolCall {
                id: "call_1".into(),
                name: name.into(),
                arguments: arguments.into(),
            }],
        )
    }

    #[test]
    fn protocol_aware_text_token_limit_never_becomes_a_proposal() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        let response = crate::response::AgentResponse::Text(crate::provider::ChatResponse {
            // This deliberately looks complete: completeness comes from the
            // provider stop reason, not from successfully parsing the bytes.
            text: run_reply("rm -rf important-data"),
            reached_token_limit: true,
            usage: Some(crate::provider::Usage {
                input_tokens: Some(10),
                output_tokens: Some(20),
            }),
        });

        assert_eq!(
            session.accept_agent_response(&response),
            Err(SessionError::Protocol(ParseError::TruncatedResponse))
        );
        assert_eq!(session.state(), AgentState::Ready);
        assert!(session.can_retry_model());
        assert!(!session
            .transcript()
            .iter()
            .any(|turn| matches!(turn, Turn::AssistantProposed { .. })));
    }

    #[test]
    fn protocol_aware_native_response_matches_the_legacy_ingestion_path() {
        let reply = ToolResponse::new(
            "Inspecting first.",
            vec![crate::tools::ToolCall {
                id: "toolu_1".into(),
                name: "run".into(),
                arguments: r#"{"command":"ls -la"}"#.into(),
            }],
        );
        let response = crate::response::AgentResponse::NativeTools(reply.clone());
        let mut direct = AgentSession::new(4);
        let mut protocol_aware = AgentSession::new(4);
        direct.submit_user("show files").unwrap();
        protocol_aware.submit_user("show files").unwrap();

        let direct_outcome = direct.accept_model_tool_reply(&reply).unwrap();
        let protocol_aware_outcome = protocol_aware.accept_agent_response(&response).unwrap();
        assert_eq!(protocol_aware_outcome, direct_outcome);
        assert_eq!(protocol_aware.state(), direct.state());
        assert_eq!(protocol_aware.turns_used(), direct.turns_used());
        assert_eq!(protocol_aware.transcript(), direct.transcript());
    }

    #[test]
    fn native_tool_reply_walks_the_identical_state_machine() {
        let mut session = AgentSession::new(4);
        session.submit_user("show files").unwrap();

        let reply = ToolResponse::new(
            "Listing the directory first.",
            vec![crate::tools::ToolCall {
                id: "toolu_1".into(),
                name: "run".into(),
                arguments: r#"{"command":"ls -la"}"#.into(),
            }],
        );
        let outcome = session.accept_model_tool_reply(&reply).unwrap();
        let ModelOutcome::Proposal { id, command, .. } = outcome else {
            panic!("expected proposal")
        };
        assert_eq!(command, "ls -la");
        // A tool call is a proposal and nothing more: the session parks in
        // AwaitingApproval exactly as the text protocol does.
        assert_eq!(
            session.state(),
            AgentState::AwaitingApproval { proposal_id: id }
        );
        // The accompanying prose is preserved as a visible thought.
        assert!(session
            .transcript()
            .iter()
            .any(|turn| matches!(turn, Turn::AssistantThought(text)
                if text == "Listing the directory first.")));

        let approved = session.approve(id).unwrap();
        assert_eq!(approved.command, "ls -la");
        assert_eq!(approved.proposal_id, id);
        assert_eq!(
            session.state(),
            AgentState::AwaitingObservation { proposal_id: id }
        );

        session.observe(id, 0, "a\nb").unwrap();
        assert_eq!(session.state(), AgentState::AwaitingModel);

        // The turn after can complete via the done tool.
        let outcome = session
            .accept_model_tool_reply(&tool_reply("done", r#"{"message":"listed"}"#))
            .unwrap();
        assert_eq!(outcome, ModelOutcome::Completed("listed".into()));
        assert_eq!(session.state(), AgentState::Completed);
        assert_eq!(session.turns_used(), 2);

        // The transcript renders identically to a text-protocol run.
        let prompt = session.build_user_prompt();
        assert!(prompt.contains(r#"{"action":"run","command":"ls -la"}"#));
        assert!(prompt.contains("user approved"));
    }

    #[test]
    fn malformed_tool_reply_never_becomes_a_proposal() {
        for reply in [
            // No tool call, only prose that describes a command.
            ToolResponse::new("I will run rm -rf / now", Vec::new()),
            // Unknown tool name.
            tool_reply("exec", r#"{"command":"rm -rf /"}"#),
            // Malformed arguments.
            tool_reply("run", "{\"command\":"),
            // Multi-line command smuggling extra PTY input.
            tool_reply("run", "{\"command\":\"ls\\nrm -rf /\"}"),
            // Two calls at once.
            ToolResponse::new(
                "",
                vec![
                    crate::tools::ToolCall {
                        id: "a".into(),
                        name: "run".into(),
                        arguments: r#"{"command":"ls"}"#.into(),
                    },
                    crate::tools::ToolCall {
                        id: "b".into(),
                        name: "run".into(),
                        arguments: r#"{"command":"rm -rf /"}"#.into(),
                    },
                ],
            ),
        ] {
            let mut session = AgentSession::new(3);
            session.submit_user("inspect").unwrap();
            assert!(
                matches!(
                    session.accept_model_tool_reply(&reply),
                    Err(SessionError::Protocol(_))
                ),
                "{reply:?}"
            );
            assert_eq!(session.state(), AgentState::Ready);
            assert!(
                !session
                    .transcript()
                    .iter()
                    .any(|turn| matches!(turn, Turn::AssistantProposed { .. })),
                "{reply:?}"
            );
            // The failed turn is retryable, exactly as a bad JSON reply is.
            assert!(session.can_retry_model());
        }
    }

    #[test]
    fn tool_actions_equal_the_text_protocol_actions() {
        let cases = [
            (
                "run",
                r#"{"command":"ls"}"#,
                r#"{"action":"run","command":"ls"}"#,
            ),
            (
                "say",
                r#"{"message":"which repo?"}"#,
                r#"{"action":"say","message":"which repo?"}"#,
            ),
            (
                "done",
                r#"{"message":"finished","thought":"all green"}"#,
                r#"{"action":"done","message":"finished","thought":"all green"}"#,
            ),
        ];
        for (name, arguments, json) in cases {
            assert_eq!(
                parse_tool_action(name, arguments).unwrap(),
                parse_action(json).unwrap(),
                "{name}"
            );
        }

        // The tool carries the action, so an `action` key in the arguments is
        // an unexpected field rather than a second source of truth.
        assert!(matches!(
            parse_tool_action("run", r#"{"action":"run","command":"ls"}"#),
            Err(ParseError::UnexpectedField(field)) if field == "action"
        ));
        // Absent arguments read as an empty object and fail on the required
        // field rather than inventing one.
        assert_eq!(
            parse_tool_action("run", ""),
            Err(ParseError::MissingField("command"))
        );
    }

    #[test]
    fn user_prompt_tail_follows_the_protocol_without_changing_text_mode() {
        let mut session = AgentSession::new(3);
        session.submit_user("inspect").unwrap();
        assert_eq!(
            session.build_user_prompt_with(AgentProtocol::Text),
            session.build_user_prompt()
        );
        assert!(session
            .build_user_prompt()
            .ends_with("Reply with exactly one JSON object from the protocol; no markdown."));

        let native = session.build_user_prompt_with(AgentProtocol::NativeTools);
        assert!(native.ends_with("Continue by calling exactly one tool: run, say, or done."));
        assert!(!native.contains("JSON object"));
        assert!(native.contains("User: inspect"));
    }

    #[test]
    fn user_prompt_keeps_complete_entries_and_reports_both_omission_budgets() {
        fn assert_matches_joined_prompt(session: &AgentSession) {
            for (protocol, closing) in [
                (
                    AgentProtocol::Text,
                    "Reply with exactly one JSON object from the protocol; no markdown.",
                ),
                (
                    AgentProtocol::NativeTools,
                    "Continue by calling exactly one tool: run, say, or done.",
                ),
            ] {
                let mut entries = Vec::new();
                if session.transcript_truncated {
                    entries.push(
                        "[older Agent activity was omitted by the in-memory safety budget]".into(),
                    );
                }
                entries.extend(session.transcript.iter().map(Turn::to_prompt));
                entries.push(closing.into());
                let joined = entries.join(PROMPT_SEPARATOR);
                let prompt = session.build_user_prompt_with(protocol);
                if joined.len() <= MAX_SESSION_REPLAY_BYTES {
                    assert_eq!(prompt, joined);
                } else {
                    assert!(prompt.len() <= MAX_SESSION_REPLAY_BYTES);
                    assert!(prompt.contains(PROMPT_HISTORY_OMITTED));
                    assert_eq!(
                        prompt.starts_with(STORED_HISTORY_OMITTED),
                        session.transcript_truncated
                    );
                    assert!(prompt.ends_with(closing));
                    for entry in prompt
                        .lines()
                        .filter_map(|line| line.strip_prefix("Assistant: "))
                    {
                        assert!(serde_json::from_str::<Value>(entry).is_ok());
                    }
                }
            }
        }

        let mut session = AgentSession::new(80);
        assert_matches_joined_prompt(&session);
        let payload = "路径🙂=\"a\\b\"\n".repeat(180);
        let reply = serde_json::json!({"action": "say", "message": payload}).to_string();
        for index in 1..=40 {
            session.submit_user(&payload).unwrap();
            session.accept_model_reply(&reply).unwrap();
            if matches!(index, 1 | 7 | 40) {
                assert_matches_joined_prompt(&session);
            }
        }
        assert!(session.transcript_truncated);
    }

    #[test]
    fn prompt_lengths_match_escaped_actions_and_signed_exit_codes() {
        let message = "路径🙂\0\t\n\"\\";
        let command = "printf '%s' '\"\\🙂'";
        let say = Turn::AssistantSay(message.into());
        let run = Turn::AssistantProposed {
            id: ProposalId(1),
            command: command.into(),
            status: ProposalStatus::Approved,
        };
        assert_eq!(say.prompt_len(), say.to_prompt().len());
        assert_eq!(run.prompt_len(), run.to_prompt().len());
        assert_eq!(
            say.to_prompt(),
            format!(
                "Assistant: {}",
                serde_json::json!({"action": "say", "message": message})
            )
        );
        for exit_code in [i32::MIN, -100, -1, 0, 1, 100, i32::MAX] {
            let observation = Turn::Observation {
                proposal_id: ProposalId(1),
                exit_code,
                output_sample: "完成🙂".into(),
            };
            assert_eq!(observation.prompt_len(), observation.to_prompt().len());
        }
    }

    #[test]
    fn observation_sampling_is_bounded_and_utf8_safe() {
        let output = "编译失败🙂".repeat(2_000);
        let sample = sample_observation(&output);
        assert!(sample.contains("bytes elided"));
        assert!(sample.starts_with('编'));
        assert!(sample.ends_with('🙂'));
        assert!(sample.len() <= MAX_OBSERVATION_BYTES);
    }
}
