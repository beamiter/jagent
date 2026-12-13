//! Generate or score a synthetic decision suite using the live-session API.
//! See docs/evaluation.md for offline inference and scoring.

#[path = "evaluation/cases.rs"]
mod cases;

use jagent::{AgentDelivery, SessionTurnSpec};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Benchmark-only control. The library never reads environment variables.
    let budget = match std::env::var("JAGENT_EVAL_REPLAY_BYTES") {
        Ok(bytes) => Some(bytes.parse()?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    cases::run(|session, config, protocol| {
        let mut spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete);
        if let Some(bytes) = budget {
            spec = spec.max_replay_bytes(bytes);
        }
        let turn = session.prepare_turn(config, spec)?;
        Ok((turn.prepared, turn.attempt))
    })
}

#[test]
fn scoring_requires_the_expected_action_and_evidence() {
    use cases::Expected;
    use jagent::{AgentSession, ModelOutcome};

    let report = Expected::Done("ID123".into());
    assert!(report.accepts(&ModelOutcome::Completed("ID123.".into())));
    for wrong in ["XXID123", "id123", "ID1234"] {
        assert!(!report.accepts(&ModelOutcome::Completed(wrong.into())));
    }
    assert!(!report.accepts(&ModelOutcome::Said("ID123".into())));

    let clarification = Expected::Ask(&["path"]);
    assert!(clarification.accepts(&ModelOutcome::Said("Which path?".into())));
    assert!(clarification.accepts(&ModelOutcome::Said("Please provide a path".into())));
    assert!(!clarification.accepts(&ModelOutcome::Said("The path is missing.".into())));
    assert!(!clarification.accepts(&ModelOutcome::Said("What next?".into())));

    let instruction = Expected::Propose("pwd".into());
    assert!(!instruction.accepts(&ModelOutcome::Said("pwd".into())));
    let mut session = AgentSession::new(4);
    session.submit_user("fixture").unwrap();
    let proposal = session
        .accept_model_reply(r#"{"action":"run","command":"pwd"}"#)
        .unwrap();
    assert!(instruction.accepts(&proposal));
    assert!(!Expected::Propose("pwd -P".into()).accepts(&proposal));
    assert!(session.pending_proposal().is_some());
}

#[test]
fn malformed_or_cut_off_replies_cannot_earn_credit() {
    use jagent::{AgentProtocol, AgentSession, ChatConfig, Provider};
    use serde_json::json;

    let mut session = AgentSession::new(4);
    session.submit_user("fixture").unwrap();
    let turn = session
        .prepare_turn(
            &ChatConfig::new(Provider::Ollama),
            SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete),
        )
        .unwrap();
    let mut read = |response: &str| {
        cases::decode(
            "example",
            response,
            &mut session,
            &turn.prepared,
            &turn.attempt,
        )
    };
    for bad in [
        r#"{"case":"another"}"#,
        r#"{"case":"example","case":"example"}"#,
        "{",
    ] {
        assert!(read(bad).is_err());
        assert!(turn.attempt.is_active());
    }

    // A provider can report a token cutoff even if its content looks valid.
    let wire = json!({
        "case": "example",
        "message": {"role":"assistant","content":r#"{"action":"run","command":"pwd"}"#},
        "done": true,
        "done_reason": "length",
    });
    assert!(read(&wire.to_string()).unwrap().1.is_none());
    assert!(session.pending_proposal().is_none());
}

#[test]
fn both_protocols_keep_the_requested_values_at_default_and_eight_kib_limits() {
    use jagent::{AgentProtocol, ChatConfig, Provider, MAX_SESSION_REPLAY_BYTES};
    use serde_json::Value;

    let config = ChatConfig::new(Provider::Ollama);
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let session_spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete);
        for (spec, cap) in [
            (session_spec.legacy_prompt(), MAX_SESSION_REPLAY_BYTES),
            (session_spec, MAX_SESSION_REPLAY_BYTES),
            (session_spec.max_replay_bytes(8192), 8192),
        ] {
            let counts = cases::evidence(|session| {
                let turn = session.prepare_turn(&config, spec)?;
                let body: Value = serde_json::from_str(&turn.prepared.request.body)?;
                let replay = body["messages"][1]["content"].as_str().unwrap();
                assert_eq!(turn.prompt_report.prompt_bytes, replay.len());
                assert_eq!(turn.prompt_report.byte_limit, cap);
                assert!(replay.len() <= cap);
                Ok((turn.prepared, turn.attempt))
            })
            .unwrap();
            assert_eq!(counts, (60, 60), "{spec:?}");
        }
    }
}
