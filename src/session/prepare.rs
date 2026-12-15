//! One live model attempt with its matching replay, policy and decoder.

use super::{
    ActionLayout, AgentSession, ModelRequestToken, ProposalStatus, SessionPromptReport, Turn,
};
use crate::prompt::{session_system_prompt, user_prompt_with_block_context, SessionStage};
use crate::{
    agent_user_prompt, AgentDelivery, AgentProtocol, AgentRequestSpec, BlockContext, ChatConfig,
    EnvironmentMeta, Message, PreparedAgentRequest, ProviderError, Role,
};
use std::fmt;

/// The protocol, delivery mode and optional user-role context for one live
/// session request. Use [`AgentRequestSpec`] for a custom history or policy.
#[derive(Clone, Copy)]
pub struct SessionTurnSpec<'a> {
    protocol: AgentProtocol,
    delivery: AgentDelivery,
    legacy_prompt: bool,
    replay_budget: Option<usize>,
    environment: Option<&'a EnvironmentMeta>,
    block: Option<&'a BlockContext>,
}

impl<'a> SessionTurnSpec<'a> {
    /// Start with the requested wire mode and no environment or selected block.
    pub fn new(protocol: AgentProtocol, delivery: AgentDelivery) -> Self {
        Self {
            protocol,
            delivery,
            legacy_prompt: false,
            replay_budget: None,
            environment: None,
            block: None,
        }
    }

    /// Use the original built-in system prompt and canonical JSON history
    /// from [`crate::prepare_agent_request`] and
    /// [`AgentSession::build_user_prompt_with`]. This keeps the live attempt,
    /// replay budget, evidence selection, redaction and protocol checks.
    /// Useful when an integration has already evaluated those instructions.
    pub fn legacy_prompt(mut self) -> Self {
        self.legacy_prompt = true;
        self
    }

    /// Opt into a strict ceiling for the UTF-8 session replay. Values above
    /// [the hard cap](super::MAX_SESSION_REPLAY_BYTES) are clamped. This
    /// excludes system text, selected blocks, environment, provider framing
    /// and redaction. Measure tokens separately with the model's tokenizer.
    ///
    /// If the latest user text, most recent command result in this request
    /// and any trailing diagnostic cannot fit with their framing, preparation
    /// returns [`PrepareTurnError::ReplayBudgetTooSmall`]. Without an explicit
    /// ceiling, the existing best-effort replay policy applies.
    pub fn max_replay_bytes(mut self, bytes: usize) -> Self {
        self.replay_budget = Some(bytes);
        self
    }

    /// Include bounded environment metadata in the user role.
    pub fn environment(mut self, environment: &'a EnvironmentMeta) -> Self {
        self.environment = Some(environment);
        self
    }

    /// Include one selected terminal block as untrusted evidence.
    pub fn block(mut self, block: &'a BlockContext) -> Self {
        self.block = Some(block);
        self
    }
}

impl fmt::Debug for SessionTurnSpec<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionTurnSpec")
            .field("protocol", &self.protocol)
            .field("delivery", &self.delivery)
            .field("legacy_prompt", &self.legacy_prompt)
            .field("replay_budget", &self.replay_budget)
            .field("has_environment", &self.environment.is_some())
            .field("has_block", &self.block.is_some())
            .finish()
    }
}

/// Use [`Self::into_transport`] for a single receiver that handles both
/// delivery modes. For direct decoding, keep the attempt with the request and use
/// [`AgentSession::accept_agent_response_for`] or [`AgentSession::model_failed_for`]
/// to deliver the result. A repeated preparation does not create another attempt.
#[derive(Debug)]
#[must_use = "inspect the preparation reports and retain the attempt for the callback"]
pub struct PreparedSessionTurn {
    /// Identity of the live model call at preparation time.
    pub attempt: ModelRequestToken,
    /// Session replay accounting before terminal composition and redaction.
    pub prompt_report: SessionPromptReport,
    /// HTTP request, request-level redaction report and corresponding decoder.
    pub prepared: PreparedAgentRequest,
}

/// A session turn can only be prepared for an existing, live model attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareTurnError {
    /// The caller must wait for a model turn or explicitly rearm a failed one.
    NoActiveRequest,
    /// The caller's replay budget cannot preserve the most recent evidence.
    ReplayBudgetTooSmall {
        /// The effective cap after clamping to the session limit.
        byte_limit: usize,
        /// Smallest replay preserving the required entries. May exceed the
        /// hard cap if a large command expands during JSON escaping.
        minimum: usize,
    },
    /// The provider or request builder rejected this request.
    Provider(ProviderError),
}

impl fmt::Display for PrepareTurnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoActiveRequest => f.write_str("session has no active model request"),
            Self::ReplayBudgetTooSmall {
                byte_limit,
                minimum,
            } => write!(
                f,
                "session replay requires at least {minimum} bytes, limit is {byte_limit}"
            ),
            Self::Provider(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PrepareTurnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NoActiveRequest | Self::ReplayBudgetTooSmall { .. } => None,
            Self::Provider(error) => Some(error),
        }
    }
}

impl From<ProviderError> for PrepareTurnError {
    fn from(error: ProviderError) -> Self {
        Self::Provider(error)
    }
}

impl AgentSession {
    /// Prepare a redacted request directly from a live session. Capture the
    /// model-attempt identity and use the same protocol for the transcript,
    /// system instructions, tool schema and response decoder. The session
    /// instructions distinguish an answer supported by evidence from a
    /// question requiring user input. Guidance for a fresh request without a
    /// selected block or a nonzero exit is selected from structured state.
    /// This performs no dispatch or transition.
    ///
    /// ```
    /// use jagent::{AgentDelivery, AgentProtocol, AgentSession, ChatConfig, Provider, SessionTurnSpec};
    /// let mut session = AgentSession::new(8);
    /// session.submit_user("explain the test failure")?;
    /// let config = ChatConfig::new(Provider::Ollama);
    /// let turn = session.prepare_turn(
    ///     &config,
    ///     SessionTurnSpec::new(AgentProtocol::NativeTools, AgentDelivery::Streaming),
    /// )?;
    /// let stream = turn.prepared.response_stream()?;
    /// assert!(turn.prepared.report.redaction_enabled);
    /// assert!(turn.attempt.is_active());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn prepare_turn(
        &self,
        config: &ChatConfig,
        spec: SessionTurnSpec<'_>,
    ) -> Result<PreparedSessionTurn, PrepareTurnError> {
        let attempt = self
            .model_request_token()
            .ok_or(PrepareTurnError::NoActiveRequest)?;
        config.validate()?;
        crate::provider::validate_request_inputs(config, None)?;
        let actions = if spec.protocol == AgentProtocol::NativeTools && !spec.legacy_prompt {
            ActionLayout::Labels
        } else {
            ActionLayout::Json
        };
        let prompt = self.build_replay(spec.protocol, spec.replay_budget, actions)?;
        let text = match (spec.environment, spec.block) {
            (Some(environment), block) => agent_user_prompt(&prompt.text, environment, block),
            (None, Some(block)) => user_prompt_with_block_context(&prompt.text, Some(block)),
            (None, None) => prompt.text,
        };
        let history = [Message {
            role: Role::User,
            text,
        }];
        let request = AgentRequestSpec::new(&history, spec.protocol)
            .streaming(spec.delivery == AgentDelivery::Streaming);
        let system;
        let request = if spec.legacy_prompt {
            request
        } else {
            system = session_system_prompt(spec.protocol, self.stage(spec.block.is_some()));
            request.system_prompt(Some(&system))
        };
        let prepared = crate::agent::prepare_with_layout(config, request, actions)?;
        Ok(PreparedSessionTurn {
            attempt,
            prompt_report: prompt.report,
            prepared,
        })
    }

    fn stage(&self, has_block: bool) -> SessionStage {
        // Select fixed instructions from structured state only. A selected
        // block can already answer a first request. Its text and status never
        // supply system instructions or count as a session observation.
        match self.transcript() {
            [Turn::User(_)]
                if !has_block && self.turns_used() == 0 && !self.transcript_truncated() =>
            {
                SessionStage::Initial
            }
            [.., Turn::AssistantSay(_)
            | Turn::AssistantProposed {
                status: ProposalStatus::Rejected,
                ..
            }, Turn::User(_)] => SessionStage::UserReply,
            [.., Turn::Observation { exit_code, .. }] if *exit_code != 0 => {
                SessionStage::AfterNonzeroExit
            }
            _ => SessionStage::Continuing,
        }
    }
}
