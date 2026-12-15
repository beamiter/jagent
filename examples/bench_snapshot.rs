//! Local cost of consuming a typed snapshot. See docs/performance.md.

use jagent::{
    AgentSession, AgentSessionSnapshot, CommandExecutionFailure, CommandExecutionOutcome,
    ModelOutcome,
};
use std::hint::black_box;
use std::time::Instant;

fn fixture(outcome: CommandExecutionOutcome) -> AgentSessionSnapshot {
    // One instruction plus 63 proposal/result pairs fills 127 of 128 entries.
    // End at the turn limit so restoration has no pending work to reconcile.
    let mut session = AgentSession::new(63);
    session.submit_user("Check the reports.").unwrap();
    for _ in 0..session.max_turns() {
        let reply = r#"{"action":"run","command":"inspect report"}"#;
        let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(reply).unwrap() else {
            unreachable!()
        };
        // Simulate review and a result without executing a command.
        let approved = session.approve(id).unwrap();
        session
            .observe_execution(approved.proposal_id, outcome.clone())
            .unwrap();
    }
    session.snapshot().unwrap()
}

fn median_ns(snapshot: &AgentSessionSnapshot) -> u128 {
    const ROUNDS: u32 = 300;
    let operation = || {
        let copy = black_box(snapshot).clone();
        black_box(AgentSession::restore(copy).unwrap());
    };
    for _ in 0..3 {
        operation();
    }
    let mut samples = [0; 11];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..ROUNDS {
            operation();
        }
        *sample = start.elapsed().as_nanos() / u128::from(ROUNDS);
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn main() {
    let normal = CommandExecutionOutcome::exited(0, "report data");
    let cancelled =
        CommandExecutionOutcome::failed(CommandExecutionFailure::Cancelled, "report data");
    println!("outcome,entries,json_bytes,clone_restore_drop_ns");
    for (name, outcome) in [("normal", normal), ("cancelled", cancelled)] {
        let snapshot = fixture(outcome);
        let encoded = snapshot.to_json().unwrap();
        let restored = AgentSession::restore(snapshot.clone()).unwrap();
        assert_eq!(restored.snapshot().unwrap().to_json().unwrap(), encoded);
        let entries = snapshot.transcript().len();
        let bytes = encoded.len();
        let ns = median_ns(&snapshot);
        println!("{name},{entries},{bytes},{ns}");
    }
}
