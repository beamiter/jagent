//! Prepare live session requests and ingest arbitrarily split command output.
//! Every response, review decision and output chunk is a local fixture.

use jagent::{
    AgentDelivery, AgentProtocol, AgentSession, AgentState, ChatConfig, EnvironmentMeta,
    ModelOutcome, Provider, SessionTurnSpec, MAX_OBSERVATION_BYTES,
};
use serde_json::json;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut session = AgentSession::new(16);
    session.submit_user("Review the 12 build reports and identify the first compiler error.")?;

    let config = ChatConfig::new(Provider::Ollama);
    let environment = EnvironmentMeta {
        cwd: "/workspace".into(),
        shell: "bash".into(),
        os: "linux".into(),
        git: None,
    };
    let spec = SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete)
        .max_replay_bytes(12 * 1024)
        .environment(&environment);

    for index in 1..=12 {
        let turn = session.prepare_turn(&config, spec)?;
        assert!(turn.prompt_report.prompt_bytes <= 12 * 1024);
        assert!(turn.prepared.report.redaction_enabled);

        // A transport would return a bounded body for this exact attempt.
        let expected = format!("check-report {index}");
        let body = json!({
            "message": {
                "role": "assistant",
                "content": json!({"action":"run", "command":expected}).to_string()
            },
            "done": true
        });
        let response = turn.prepared.parse_response(&serde_json::to_vec(&body)?)?;
        let ModelOutcome::Proposal {
            id,
            command,
            danger,
        } = session.accept_agent_response_for(&turn.attempt, &response)?
        else {
            panic!("expected a reviewable fixture proposal");
        };

        // A real UI shows the exact proposal and waits for an explicit choice.
        // This fixture simulates an approval and never executes the command.
        assert_eq!(command, expected);
        assert!(danger.is_none());
        let approved = session.approve(id)?;
        let mut output = session.observation_stream(approved.proposal_id)?;
        for _ in 0..256 {
            output.push(b"Reading workspace metadata...\n");
        }
        let exit = if index == 2 {
            output.push(b"src/lib.rs:11: err");
            output.push(b"or: missing module renderer password=synthetic-build-setting\n");
            1
        } else {
            0
        };
        for _ in 0..256 {
            output.push(b"Reading dependency metadata...\n");
        }
        let report = output.finish(&mut session, Ok(exit))?;
        assert!(report.elided);
        assert!(report.sample_bytes <= MAX_OBSERVATION_BYTES);
        assert_eq!(report.diagnostic_preserved, index == 2);
    }

    let turn = session.prepare_turn(&config, spec)?;
    assert!(turn.prompt_report.masked_observations > 0);
    assert!(turn
        .prepared
        .request
        .body
        .contains("missing module renderer"));
    assert!(!turn
        .prepared
        .request
        .body
        .contains("synthetic-build-setting"));
    assert_eq!(turn.prepared.report.history.changed_history_turns, 1);
    let body = br#"{
        "message":{"role":"assistant","content":"{\"action\":\"done\",\"message\":\"Report 2 shows a missing renderer module at src/lib.rs:11.\"}"},
        "done":true
    }"#;
    let answer = turn.prepared.parse_response(body)?;
    let outcome = session.accept_agent_response_for(&turn.attempt, &answer)?;
    assert!(matches!(outcome, ModelOutcome::Completed(_)));
    assert_eq!(session.state(), AgentState::Completed);
    println!(
        "Reviewed 12 reports. Kept the compiler error and masked {} older outputs in a {}-byte replay.",
        turn.prompt_report.masked_observations, turn.prompt_report.prompt_bytes
    );
    Ok(())
}
