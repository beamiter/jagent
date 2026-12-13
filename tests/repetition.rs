use jagent::{
    AgentProtocol, AgentSession, AgentState, CommandExecutionFailure, ModelOutcome, ProposalId,
    Repetition,
};
use serde_json::json;

fn session() -> AgentSession {
    let mut session = AgentSession::new(96);
    session.submit_user("diagnose").unwrap();
    session
}

fn propose(session: &mut AgentSession, command: &str) -> ProposalId {
    let reply = json!({"action":"run", "command":command, "thought":format!("note {}", session.turns_used())});
    let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply.to_string()).unwrap()
    else {
        unreachable!()
    };
    assert!(session.repetition().is_none());
    id
}

fn record(session: &mut AgentSession, command: &str, status: i32, sample: &str) {
    let id = propose(session, command);
    let approved = session.approve(id).unwrap();
    assert!(session.repetition().is_none());
    session
        .observe(approved.proposal_id, status, sample)
        .unwrap();
}

#[test]
fn shortest_repeated_suffix_is_reported_without_consuming_a_turn() {
    for period in 1..=9 {
        let mut s = session();
        record(&mut s, "prelude", 0, "before");
        for i in 0..4 * period {
            let item = i % period;
            record(&mut s, &format!("inspect {item}"), 0, &"z".repeat(3000));
            let expected = (period <= 8 && i + 1 >= 3 * period).then_some(Repetition {
                period,
                cycles: (i + 1) / period,
                has_rejection: false,
                has_failure: false,
            });
            assert_eq!(s.repetition(), expected, "period {period} step {i}");
            let token = s.model_request_token().unwrap();
            let turns = s.turns_used();
            for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
                let prompt = s.build_user_prompt_with_report(protocol);
                assert_eq!(prompt.report.repetition, expected);
                assert!(prompt.text.len() <= 32 * 1024);
                assert_eq!(prompt.text.contains("If stuck,"), expected.is_some());
                assert_eq!(
                    prompt.text.ends_with("no markdown."),
                    protocol == AgentProtocol::Text
                );
            }
            assert!(token.is_active());
            assert_eq!(s.turns_used(), turns);
        }
    }
}

#[test]
fn changes_in_command_status_evidence_or_review_reset_identical_steps() {
    for variant in 0..6 {
        let mut s = session();
        for _ in 0..2 {
            record(&mut s, "check", 1, "same");
        }
        match variant {
            0 => record(&mut s, "check", 0, "same"),
            1 => record(&mut s, "check", 1, "different"),
            2 => record(&mut s, "check other", 1, "same"),
            3 => {
                let id = propose(&mut s, "check");
                s.reject(id).unwrap();
            }
            4 => {
                let id = propose(&mut s, "check");
                let approved = s.edit_and_approve(id, "check new").unwrap();
                s.observe(approved.proposal_id, 1, "same").unwrap();
            }
            _ => {
                s.model_failed("retry").unwrap();
                s.retry_model().unwrap();
                record(&mut s, "check", 1, "same");
            }
        }
        assert_eq!(s.repetition(), None, "variant {variant}");
    }
}

#[test]
fn rejection_feedback_breaks_a_mixed_failure_cycle() {
    let mut s = session();
    for _ in 0..3 {
        let id = propose(&mut s, "slow");
        let approved = s.approve(id).unwrap();
        s.observe_execution_failure(
            approved.proposal_id,
            CommandExecutionFailure::TimedOut,
            "partial",
        )
        .unwrap();
        let id = propose(&mut s, "fallback");
        s.reject(id).unwrap();
    }
    assert_eq!(
        s.repetition(),
        Some(Repetition {
            period: 2,
            cycles: 3,
            has_rejection: true,
            has_failure: true,
        })
    );
    let id = propose(&mut s, "slow");
    s.reject_with_feedback(id, "use another approach").unwrap();
    assert!(s.repetition().is_none());
    for _ in 0..3 {
        record(&mut s, "check", 7, "unchanged");
    }
    assert!(s.repetition().unwrap().has_failure);
    assert!(!s.repetition().unwrap().has_rejection);
    s.cancel();
    assert!(s.repetition().is_none());
}

#[test]
fn compaction_gaps_cannot_manufacture_a_cycle_from_older_failed_commands() {
    let mut s = session();
    // The failed observation remains as an anchor. Removing intervening
    // proposals from a saved transcript must not make nonconsecutive IDs
    // look like three consecutive attempts.
    for _ in 0..3 {
        record(&mut s, "test", 1, "unchanged");
    }
    let mut value = serde_json::to_value(s.snapshot().unwrap()).unwrap();
    let entries = value["transcript"].as_array_mut().unwrap();
    for entry in entries {
        if entry["AssistantProposed"]["id"] == 3 {
            entry["AssistantProposed"]["id"] = json!(12);
        }
        if entry["Observation"]["proposal_id"] == 3 {
            entry["Observation"]["proposal_id"] = json!(12);
        }
    }
    value["max_turns"] = json!(12);
    value["turns_used"] = json!(12);
    value["state"] = json!("TurnLimitReached");
    value["transcript_truncated"] = json!(true);
    value["next_proposal_id"] = json!(13);
    let restored =
        AgentSession::restore(jagent::AgentSessionSnapshot::from_json(&value.to_string()).unwrap())
            .unwrap();
    assert_eq!(restored.state(), AgentState::TurnLimitReached);
    assert!(restored.repetition().is_none());
}

#[test]
fn a_new_task_and_an_unknown_result_never_inherit_repetition() {
    let mut s = AgentSession::new(3);
    s.submit_user("repeat").unwrap();
    for _ in 0..3 {
        record(&mut s, "inspect", 0, "steady");
    }
    assert_eq!(s.state(), AgentState::TurnLimitReached);
    assert_eq!(s.repetition().unwrap().cycles, 3);
    s.start_new_task().unwrap();
    s.submit_user("fresh").unwrap();
    assert!(s.repetition().is_none());
    for _ in 0..2 {
        record(&mut s, "inspect", 0, "steady");
    }
    let id = propose(&mut s, "inspect");
    let _approved = s.approve(id).unwrap();
    let s = AgentSession::restore(s.snapshot().unwrap()).unwrap();
    assert!(s.repetition().is_none());
}

#[test]
fn only_complete_cycles_visible_after_compaction_are_counted() {
    let mut s = session();
    for i in 0..32 {
        record(&mut s, &format!("inspect {}", i % 8), 0, &"x".repeat(4096));
    }
    assert!(s.transcript_truncated());
    assert_eq!(s.repetition().unwrap().cycles, 3);
}
