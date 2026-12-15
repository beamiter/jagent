use jagent::provider::MAX_RESPONSE_JSON_BYTES;
use jagent::{
    AgentDelivery, AgentProtocol, AgentSession, AgentState, ChatConfig, FinishTurnError,
    ModelOutcome, ModelRequestError, ParseError, Provider, ProviderError, ResponseStatus,
    SessionError, SessionResponse, SessionTurnSpec, Usage,
};

const BODY: &[u8] = br#"{"message":{"content":"{\"action\":\"done\",\"message\":\"4\"}"},"done":true,"done_reason":"stop","prompt_eval_count":7,"eval_count":9}"#;

fn session() -> AgentSession {
    let mut session = AgentSession::new(3);
    session.submit_user("What is 2 + 2?").unwrap();
    session
}

fn receiver(session: &AgentSession, delivery: AgentDelivery) -> SessionResponse {
    session
        .prepare_turn(
            &ChatConfig::new(Provider::Ollama),
            SessionTurnSpec::new(AgentProtocol::Text, delivery),
        )
        .unwrap()
        .into_transport()
        .1
}

#[test]
fn complete_limit_is_inclusive_and_overflow_is_sticky_and_retryable() {
    let mut session = session();
    let padding = vec![b' '; MAX_RESPONSE_JSON_BYTES - BODY.len()];
    for overflow in [true, false] {
        let mut reply = receiver(&session, AgentDelivery::Complete);
        reply.push(&padding);
        assert_eq!(reply.push(BODY), ResponseStatus::Receiving);
        if overflow {
            assert_eq!(reply.push(b" "), ResponseStatus::Failed);
            assert_eq!(reply.push(BODY), ResponseStatus::Failed);
            assert_eq!(
                reply.finish(&mut session),
                Err(FinishTurnError::Provider(ProviderError::ResponseTooLarge {
                    limit: MAX_RESPONSE_JSON_BYTES,
                }))
            );
            assert_eq!(session.turns_used(), 0);
            session.retry_model().unwrap();
        } else {
            let (outcome, usage) = reply.finish(&mut session).unwrap();
            assert_eq!(outcome, ModelOutcome::Completed("4".into()));
            assert_eq!(
                usage,
                Some(Usage {
                    input_tokens: Some(7),
                    output_tokens: Some(9)
                })
            );
            assert_eq!(session.turns_used(), 1);
        }
    }
}

#[test]
fn decoding_failures_keep_untrusted_details_out_of_retry_history() {
    for delivery in [AgentDelivery::Complete, AgentDelivery::Streaming] {
        let mut session = session();
        let mut reply = receiver(&session, delivery);
        let status = reply.push(b"{\"error\":\"private-fixture\"}\n");
        if delivery == AgentDelivery::Streaming {
            assert_eq!(status, ResponseStatus::Failed);
            assert_eq!(reply.push(BODY), ResponseStatus::Failed);
        }
        assert!(matches!(
            reply.finish(&mut session),
            Err(FinishTurnError::Provider(_))
        ));
        assert!(session.can_retry_model());
        assert_eq!(session.turns_used(), 0);
        assert!(!session
            .snapshot()
            .unwrap()
            .to_json()
            .unwrap()
            .contains("private-fixture"));
        session.retry_model().unwrap();

        // A valid envelope with a generation limit must use the existing
        // action failure path, even though the entire JSON action was received.
        let mut reply = receiver(&session, delivery);
        let truncated = std::str::from_utf8(BODY).unwrap().replace("stop", "length");
        reply.push(truncated.as_bytes());
        assert_eq!(
            reply.finish(&mut session),
            Err(FinishTurnError::Request(ModelRequestError::Session(
                SessionError::Protocol(ParseError::TruncatedResponse)
            )))
        );
        assert_eq!(session.turns_used(), 1);
        assert!(session.can_retry_model());
    }
}

#[test]
fn foreign_and_late_receivers_cannot_fail_or_advance_the_current_attempt() {
    for delivery in [AgentDelivery::Complete, AgentDelivery::Streaming] {
        let mut owner = session();
        let mut other = session();
        let mut late = receiver(&owner, delivery);
        let foreign = receiver(&owner, delivery);
        let timeout = receiver(&owner, delivery);
        let stale = Err(FinishTurnError::Request(ModelRequestError::StaleRequest));
        assert_eq!(foreign.finish(&mut other), stale);
        assert_eq!(other.state(), AgentState::AwaitingModel);
        assert_eq!(other.transcript().len(), 1);
        assert_eq!(late.push(&BODY[..5]), ResponseStatus::Receiving);
        timeout.fail(&mut owner, "deadline exceeded").unwrap();
        owner.retry_model().unwrap();
        let before = owner.snapshot().unwrap().to_json().unwrap();
        let progress = late.stream_progress();
        assert_eq!(late.push(&BODY[5..]), ResponseStatus::Stale);
        assert_eq!(late.stream_progress(), progress);
        assert_eq!(late.finish(&mut owner), stale);
        assert_eq!(owner.snapshot().unwrap().to_json().unwrap(), before);

        let mut good = receiver(&owner, delivery);
        let duplicate = receiver(&owner, delivery);
        good.push(BODY); // The final NDJSON line has no newline.
        assert_eq!(
            good.finish(&mut owner).unwrap().0,
            ModelOutcome::Completed("4".into())
        );
        assert_eq!(
            duplicate.fail(&mut owner, "late error"),
            Err(ModelRequestError::StaleRequest)
        );
        assert_eq!(owner.state(), AgentState::Completed);
    }
}

#[test]
fn transport_failure_discards_even_a_parseable_body_and_cancellation_retires_input() {
    let mut session = session();
    let mut reply = receiver(&session, AgentDelivery::Streaming);
    reply.push(BODY);
    reply.fail(&mut session, "transport interrupted").unwrap();
    assert_eq!(session.turns_used(), 0);
    session.retry_model().unwrap();
    let mut reply = receiver(&session, AgentDelivery::Complete);
    session.cancel();
    assert_eq!(reply.push(BODY), ResponseStatus::Stale);
    assert_eq!(
        reply.finish(&mut session),
        Err(FinishTurnError::Request(ModelRequestError::StaleRequest))
    );
    assert_eq!(session.state(), AgentState::Cancelled);
}
