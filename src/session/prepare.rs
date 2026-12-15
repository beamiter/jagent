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

/// Failure to prepare a session turn within a caller-measured input budget.
/// No variant consumes the live attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenBudgetError {
    /// The session, configuration or initial strict replay ceiling was invalid.
    Prepare(PrepareTurnError),
    /// The host could not count the input tokens for a candidate.
    CountUnavailable,
    /// No measured candidate fit. The smallest count is an observation,
    /// which other renderings might improve on.
    Exceeded {
        /// Maximum input tokens supplied by the host.
        limit: usize,
        /// Smallest measured count, including the minimum strict replay.
        smallest_measured: usize,
    },
}

impl fmt::Display for TokenBudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Prepare(err) => err.fmt(f),
            Self::CountUnavailable => f.write_str("input token count unavailable"),
            Self::Exceeded {
                limit,
                smallest_measured,
            } => write!(
                f,
                "smallest measured input was {smallest_measured} tokens, limit is {limit}"
            ),
        }
    }
}

impl std::error::Error for TokenBudgetError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Prepare(err) => Some(err),
            _ => None,
        }
    }
}

impl AgentSession {
    /// Prepare a turn using the host's model-specific token counter. Returns
    /// the first fitting request and its measured input token count.
    ///
    /// Reserve space for the model's reply before passing the input limit.
    /// The counter receives the final redacted provider JSON body without
    /// HTTP headers. Apply the target chat template, including instructions,
    /// tools and generation prefix. Return `None` if counting fails. Treat
    /// the body as sensitive. The counter must not dispatch a request.
    ///
    /// Uses strict [`SessionTurnSpec::max_replay_bytes`] semantics, including
    /// when no explicit byte ceiling is set. Tries up to six measurements
    /// with progressively smaller replay ceilings, keeping the selected block
    /// and environment attached. The last fallback is the minimum strict
    /// replay. Token counts can vary non-monotonically, so the search neither
    /// guarantees maximal history nor estimates token counts from byte sizes.
    /// Only a directly measured candidate can succeed.
    ///
    /// ```
    /// use jagent::{AgentDelivery, AgentProtocol, AgentSession, ChatConfig, Provider, SessionTurnSpec};
    /// let mut session = AgentSession::new(4);
    /// session.submit_user("Compare these results")?;
    /// let config = ChatConfig::new(Provider::Ollama);
    /// let spec = SessionTurnSpec::new(AgentProtocol::NativeTools, AgentDelivery::Streaming);
    /// let input_limit = 8192usize.saturating_sub(config.max_tokens as usize);
    /// // Offline fixture only. Use the model's actual tokenizer in a host.
    /// let fixture_counter = |body: &str| Some(body.len());
    /// let (turn, tokens) = session.prepare_turn_with_token_budget(
    ///     &config, spec, input_limit, fixture_counter,
    /// )?;
    /// assert!(tokens <= input_limit);
    /// assert!(turn.attempt.is_active());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn prepare_turn_with_token_budget(
        &self,
        config: &ChatConfig,
        spec: SessionTurnSpec<'_>,
        input_limit: usize,
        mut count_tokens: impl FnMut(&str) -> Option<usize>,
    ) -> Result<(PreparedSessionTurn, usize), TokenBudgetError> {
        const MAX_MEASUREMENTS: usize = 6;
        let mut ceiling = spec
            .replay_budget
            .unwrap_or(super::MAX_SESSION_REPLAY_BYTES);
        let mut smallest_measured = usize::MAX;
        let mut previous_bytes = usize::MAX;
        for pass in 1..=MAX_MEASUREMENTS {
            let turn = match self.prepare_turn(config, spec.max_replay_bytes(ceiling)) {
                Ok(turn) => turn,
                // Never raise a caller's ceiling. Only recover from an
                // undershoot during our own search, and avoid recounting a
                // minimum-sized request that already failed.
                Err(PrepareTurnError::ReplayBudgetTooSmall { minimum, .. }) if pass > 1 => {
                    if minimum >= previous_bytes {
                        break;
                    }
                    self.prepare_turn(config, spec.max_replay_bytes(minimum))
                        .map_err(TokenBudgetError::Prepare)?
                }
                Err(err) => return Err(TokenBudgetError::Prepare(err)),
            };
            let tokens = count_tokens(&turn.prepared.request.body)
                .ok_or(TokenBudgetError::CountUnavailable)?;
            if tokens <= input_limit {
                return Ok((turn, tokens));
            }
            smallest_measured = smallest_measured.min(tokens);
            previous_bytes = turn.prompt_report.prompt_bytes;
            // Scale the actual replay, which may already be far below its
            // ceiling. After the first probe, ensure progress even when fixed
            // context dominates. Zero asks the strict planner for its floor.
            ceiling = if pass >= MAX_MEASUREMENTS - 1 {
                0
            } else {
                let scaled =
                    (previous_bytes as u128 * input_limit as u128 / tokens as u128) as usize;
                if pass == 1 {
                    scaled
                } else {
                    scaled.min(previous_bytes * 3 / 4)
                }
            };
        }
        Err(TokenBudgetError::Exceeded {
            limit: input_limit,
            smallest_measured,
        })
    }
}
