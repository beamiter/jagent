//! A response collector that travels with one transport attempt.

use super::{
    AgentSession, ModelOutcome, ModelRequestError, ModelRequestToken, PreparedSessionTurn,
};
use crate::provider::MAX_RESPONSE_JSON_BYTES;
use crate::{
    AgentProtocol, AgentResponse, AgentStream, HttpRequest, Provider, ProviderError,
    StreamProgress, Usage,
};
use std::fmt;

/// Whether the transport should keep reading the current response body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResponseStatus {
    /// Continue feeding bytes. Complete JSON bodies always need EOF.
    Receiving,
    /// A stream ended successfully. Action validation still awaits finish.
    Complete,
    /// Stop reading and call [`SessionResponse::finish`] to record the error.
    Failed,
    /// The originating attempt is no longer active. Discard this response.
    Stale,
}

/// Why [`SessionResponse::finish`] did not produce an outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FinishTurnError {
    /// A provider envelope failed validation. A fixed diagnostic was recorded
    /// without consuming a model turn.
    Provider(ProviderError),
    /// A stale callback or a session error, including an invalid action.
    Request(ModelRequestError),
}

impl fmt::Display for FinishTurnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provider(err) => err.fmt(f),
            Self::Request(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for FinishTurnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Provider(err) => Some(err),
            Self::Request(err) => Some(err),
        }
    }
}

impl From<ModelRequestError> for FinishTurnError {
    fn from(err: ModelRequestError) -> Self {
        Self::Request(err)
    }
}

enum Body {
    Complete {
        provider: Provider,
        protocol: AgentProtocol,
        bytes: Vec<u8>,
    },
    Streaming(Box<AgentStream>),
    TooLarge,
}

/// Bounded, process-local receiver for a successful HTTP response body.
/// The request identity and decoder travel together without retaining the
/// URL, headers or prompt. Dropping it leaves the attempt active.
///
/// Use [`crate::PreparedAgentRequest::response_stream`] directly if your UI
/// needs raw deltas. This receiver only exposes status and counters until
/// the session has checked the response.
#[must_use = "finish the response or record a transport failure"]
pub struct SessionResponse {
    attempt: ModelRequestToken,
    body: Body,
}

impl fmt::Debug for SessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionResponse")
            .field("status", &self.status())
            .field("stream_progress", &self.stream_progress())
            .finish_non_exhaustive()
    }
}

impl PreparedSessionTurn {
    /// After inspecting the preparation reports, move the HTTP request into
    /// the transport and keep the matching receiver for its callback.
    /// Does not dispatch anything. Check the HTTP status before feeding bytes.
    ///
    /// ```
    /// use jagent::{AgentDelivery, AgentProtocol, AgentSession, ChatConfig, ModelOutcome,
    ///              Provider, SessionTurnSpec};
    /// let mut session = AgentSession::new(4);
    /// session.submit_user("What is 2 + 2?")?;
    /// let turn = session.prepare_turn(
    ///     &ChatConfig::new(Provider::Ollama),
    ///     SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete),
    /// )?;
    /// let (request, mut reply) = turn.into_transport();
    /// // The transport posts request and checks the HTTP status.
    /// let body = br#"{"message":{"content":"{\"action\":\"done\",\"message\":\"4\"}"},"done":true,"done_reason":"stop"}"#;
    /// for chunk in body.chunks(7) {
    ///     reply.push(chunk);
    /// }
    /// let (outcome, usage) = reply.finish(&mut session)?;
    /// assert_eq!(outcome, ModelOutcome::Completed("4".into()));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn into_transport(self) -> (HttpRequest, SessionResponse) {
        let prepared = self.prepared;
        let provider = prepared.provider();
        let protocol = prepared.protocol();
        let body = if prepared.is_streaming() {
            Body::Streaming(Box::new(AgentStream::new(provider, protocol)))
        } else {
            Body::Complete {
                provider,
                protocol,
                bytes: Vec::new(),
            }
        };
        (
            prepared.request,
            SessionResponse {
                attempt: self.attempt,
                body,
            },
        )
    }
}

impl SessionResponse {
    /// Current read status. The owning session verifies identity again at finish.
    pub fn status(&self) -> ResponseStatus {
        if !self.attempt.is_active() {
            return ResponseStatus::Stale;
        }
        match &self.body {
            Body::TooLarge => ResponseStatus::Failed,
            Body::Streaming(stream) if stream.progress().is_failed => ResponseStatus::Failed,
            Body::Streaming(stream) if stream.is_complete() => ResponseStatus::Complete,
            _ => ResponseStatus::Receiving,
        }
    }

    /// Content-free parser counters for streaming delivery.
    pub fn stream_progress(&self) -> Option<StreamProgress> {
        match &self.body {
            Body::Streaming(stream) => Some(stream.progress()),
            _ => None,
        }
    }

    /// Supply an arbitrary body fragment. Complete responses buffer at most
    /// [`MAX_RESPONSE_JSON_BYTES`] bytes. Streaming responses use the incremental
    /// [`AgentStream`] limits. Terminal and retired receivers ignore further input.
    pub fn push(&mut self, chunk: &[u8]) -> ResponseStatus {
        if !self.attempt.is_active() {
            return ResponseStatus::Stale;
        }
        match &mut self.body {
            Body::Complete { bytes, .. } => {
                if chunk.len() > MAX_RESPONSE_JSON_BYTES - bytes.len() {
                    self.body = Body::TooLarge;
                } else {
                    bytes.extend_from_slice(chunk);
                }
            }
            Body::Streaming(stream) => {
                stream.push_without_events(chunk);
            }
            Body::TooLarge => {}
        }
        self.status()
    }

    /// At EOF or a terminal status, validate the reply and apply exactly one
    /// checked callback. A proposal still requires explicit approval.
    ///
    /// Envelope failures record a fixed diagnostic and allow explicit retry.
    /// Invalid or truncated actions consume a turn, as with
    /// [`AgentSession::accept_agent_response_for`]. A stale or foreign response
    /// never changes the session. No retry or dispatch happens automatically.
    pub fn finish(
        self,
        session: &mut AgentSession,
    ) -> Result<(ModelOutcome, Option<Usage>), FinishTurnError> {
        session.expect_model_request(&self.attempt)?;
        let result = match self.body {
            Body::Complete {
                provider,
                protocol,
                bytes,
            } => AgentResponse::parse_bytes(provider, protocol, &bytes),
            Body::Streaming(mut stream) => {
                stream.finish_without_events();
                stream.into_response()
            }
            Body::TooLarge => Err(ProviderError::ResponseTooLarge {
                limit: MAX_RESPONSE_JSON_BYTES,
            }),
        };
        match result {
            Ok(response) => {
                let outcome = session.accept_agent_response_for(&self.attempt, &response)?;
                Ok((outcome, response.usage()))
            }
            Err(err) => {
                session
                    .model_failed_for(&self.attempt, "provider response could not be decoded")?;
                Err(FinishTurnError::Provider(err))
            }
        }
    }

    /// Record an HTTP or transport failure instead of finishing a partial body.
    /// Only pass a non-sensitive diagnostic suitable for replay to the model.
    pub fn fail(
        self,
        session: &mut AgentSession,
        diagnostic: impl Into<String>,
    ) -> Result<(), ModelRequestError> {
        session.model_failed_for(&self.attempt, diagnostic)
    }
}
