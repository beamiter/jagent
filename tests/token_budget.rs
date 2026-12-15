//! Host tokenizers are injected. Fixtures use one token per Unicode scalar in
//! the serialized body so input counts are exact and reproducible offline.
use jagent::{
    AgentDelivery, AgentProtocol, AgentSession, BlockContext, ChatConfig, EnvironmentMeta,
    ModelOutcome, ModelRequestError, PrepareTurnError, Provider, SessionTurnSpec, TokenBudgetError,
};
use serde_json::json;

fn count(body: &str) -> Option<usize> {
    Some(body.chars().count())
}

fn history() -> AgentSession {
    let mut session = AgentSession::new(32);
    session
        .submit_user("比较结果 password=synthetic-setting")
        .unwrap();
    for index in 0..15 {
        let action = json!({"action":"run","command":format!("collect {index}")});
        let ModelOutcome::Proposal { id, .. } =
            session.accept_model_reply(&action.to_string()).unwrap()
        else {
            unreachable!()
        };
        let approved = session.approve(id).unwrap();
        session
            .observe(
                approved.proposal_id,
                0,
                &format!("sample-{index} {}", "data ".repeat(300)),
            )
            .unwrap();
    }
    session
}

fn replay_floor(session: &AgentSession, config: &ChatConfig, spec: SessionTurnSpec<'_>) -> usize {
    let PrepareTurnError::ReplayBudgetTooSmall { minimum, .. } = session
        .prepare_turn(config, spec.max_replay_bytes(0))
        .unwrap_err()
    else {
        unreachable!()
    };
    minimum
}

#[test]
fn measures_exact_redacted_body_and_keeps_the_actual_attempt_across_wire_modes() {
    let environment = EnvironmentMeta {
        cwd: "/work/编译".into(),
        ..EnvironmentMeta::default()
    };
    let block = BlockContext {
        cmd: "read local".into(),
        output: "selected evidence apiKey=synthetic-block".into(),
        cwd: None,
        exit_code: 0,
        truncated: false,
    };
    for provider in [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ] {
        let config = ChatConfig {
            api_key: Some("fixture-key".into()),
            ..ChatConfig::new(provider)
        };
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            for delivery in [AgentDelivery::Complete, AgentDelivery::Streaming] {
                let mut session = history();
                let spec = SessionTurnSpec::new(protocol, delivery)
                    .environment(&environment)
                    .block(&block);
                let original = session.prepare_turn(&config, spec).unwrap();
                let full = count(&original.prepared.request.body).unwrap();
                let mut calls = 0;
                let (same, measured) = session
                    .prepare_turn_with_token_budget(&config, spec, full, |body| {
                        calls += 1;
                        count(body)
                    })
                    .unwrap();
                assert_eq!(calls, 1);
                assert_eq!(same.prepared, original.prepared);
                assert_eq!(measured, full);

                let before = session.snapshot().unwrap().to_json().unwrap();
                let mut candidates = Vec::new();
                let (turn, tokens) = session
                    .prepare_turn_with_token_budget(&config, spec, full / 2, |body| {
                        assert!(body.contains("比较结果"));
                        assert!(body.contains("sample-14"));
                        assert!(body.contains("collect 14"));
                        assert!(body.contains("/work/编译"));
                        assert!(body.contains("selected evidence"));
                        assert_eq!(
                            body.contains("\"tools\":"),
                            protocol == AgentProtocol::NativeTools
                        );
                        assert_eq!(body.matches("[REDACTED:credential]").count(), 2);
                        assert!(!body.contains("synthetic-"));
                        assert!(!body.contains("fixture-key"));
                        candidates.push(body.to_owned());
                        count(body)
                    })
                    .unwrap();
                assert!((2..=6).contains(&candidates.len()));
                assert_eq!(candidates.last().unwrap(), &turn.prepared.request.body);
                assert_eq!(Some(tokens), count(&turn.prepared.request.body));
                assert!(tokens <= full / 2);
                assert!(turn.prompt_report.prompt_bytes < original.prompt_report.prompt_bytes);
                assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
                let (_, reply) = turn.into_transport();
                reply.fail(&mut session, "deadline").unwrap();
                assert!(!original.attempt.is_active());
                assert_eq!(
                    session.model_failed_for(&same.attempt, "late"),
                    Err(ModelRequestError::StaleRequest)
                );
            }
        }
    }
}

#[test]
fn strict_minimum_is_measured_even_if_counts_rise_as_history_shrinks() {
    let session = history();
    let config = ChatConfig::new(Provider::Ollama);
    let spec = SessionTurnSpec::new(AgentProtocol::NativeTools, AgentDelivery::Streaming)
        .legacy_prompt()
        .max_replay_bytes(15_000);
    let minimum = replay_floor(&session, &config, spec);
    let floor = session
        .prepare_turn(&config, spec.max_replay_bytes(minimum))
        .unwrap();
    let first = session.prepare_turn(&config, spec).unwrap();
    let before = session.snapshot().unwrap().to_json().unwrap();
    let mut calls = 0;
    let (turn, tokens) = session
        .prepare_turn_with_token_budget(&config, spec, 100, |body| {
            calls += 1;
            if calls == 1 {
                assert_eq!(body, first.prepared.request.body);
            }
            Some(if body == floor.prepared.request.body {
                100
            } else {
                100 + calls
            })
        })
        .unwrap();
    assert!((2..=6).contains(&calls));
    assert_eq!(tokens, 100);
    assert_eq!(turn.prepared, floor.prepared);
    let mut seen = Vec::new();
    let err = session
        .prepare_turn_with_token_budget(&config, spec, usize::MAX - 10, |body| {
            seen.push(body.to_owned());
            Some(if seen.len() == 2 {
                usize::MAX - 1
            } else {
                usize::MAX
            })
        })
        .unwrap_err();
    assert_eq!(
        err,
        TokenBudgetError::Exceeded {
            limit: usize::MAX - 10,
            smallest_measured: usize::MAX - 1
        }
    );
    assert!((2..=6).contains(&seen.len()));
    assert_eq!(seen.last().unwrap(), &floor.prepared.request.body);
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
    assert!(first.attempt.is_active());
}

#[test]
fn no_count_or_insufficient_budget_never_weakens_evidence_requirements() {
    let mut session = history();
    let config = ChatConfig::new(Provider::Ollama);
    let spec = SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete);
    let minimum = replay_floor(&session, &config, spec);
    let before = session.snapshot().unwrap().to_json().unwrap();
    let err = session
        .prepare_turn_with_token_budget(
            &config,
            spec.max_replay_bytes(minimum - 1),
            usize::MAX,
            |_| panic!("must not count an invalid replay"),
        )
        .unwrap_err();
    assert_eq!(
        err,
        TokenBudgetError::Prepare(PrepareTurnError::ReplayBudgetTooSmall {
            byte_limit: minimum - 1,
            minimum,
        })
    );
    let mut calls = 0;
    assert_eq!(
        session
            .prepare_turn_with_token_budget(&config, spec, 0, |_| {
                calls += 1;
                (calls == 1).then_some(usize::MAX)
            })
            .unwrap_err(),
        TokenBudgetError::CountUnavailable
    );
    assert_eq!(calls, 2);
    let mut counts = Vec::new();
    let err = session
        .prepare_turn_with_token_budget(&config, spec.max_replay_bytes(minimum), 0, |body| {
            counts.push(body.len());
            Some(body.len())
        })
        .unwrap_err();
    assert_eq!(counts.len(), 1);
    assert_eq!(
        err,
        TokenBudgetError::Exceeded {
            limit: 0,
            smallest_measured: counts[0]
        }
    );
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
    assert!(session.model_request_token().unwrap().is_active());
    session.cancel();
    assert_eq!(
        session
            .prepare_turn_with_token_budget(&config, spec, 0, |_| unreachable!())
            .unwrap_err(),
        TokenBudgetError::Prepare(PrepareTurnError::NoActiveRequest)
    );
}
