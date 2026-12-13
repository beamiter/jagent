//! Reproducible context-retention evaluation using synthetic, reviewed trajectories.
//! Uses only the public API so the same fixture can be run on older revisions.

use jagent::{
    prepare_agent_request, AgentProtocol, AgentRequestSpec, AgentSession, AgentSessionSnapshot,
    ChatConfig, Message, ModelOutcome, Provider, Role,
};
use serde_json::{json, Value};

const GOAL: &str = "Find the build regression. Keep the public interface stable.";
const FEEDBACK: &str = "Use the local fixtures only. Do not fetch extra inputs.";
const FAILURE: &str = "fixture mismatch in module 17";
const LATEST: &str = "final fixture recorded";

fn propose(session: &mut AgentSession, command: &str) -> jagent::ProposalId {
    let reply = json!({"action": "run", "command": command}).to_string();
    let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply).unwrap() else {
        unreachable!()
    };
    id
}

fn trajectory(steps: usize, output: &str, feedback: bool) -> AgentSession {
    let mut session = AgentSession::new(200);
    session.submit_user(GOAL).unwrap();
    if feedback {
        let id = propose(&mut session, "list-fixtures --all");
        session.reject_with_feedback(id, FEEDBACK).unwrap();
    }
    for i in 1..=steps {
        let id = propose(&mut session, &format!("check-fixture {i}"));
        // Simulate explicit review and a local result. No command is run.
        let approved = session.approve(id).unwrap();
        let (exit, detail) = if i == steps {
            (0, LATEST)
        } else if i + 10 == steps {
            (1, FAILURE)
        } else {
            (0, "pass")
        };
        session
            .observe(approved.proposal_id, exit, &format!("{detail}\n{output}"))
            .unwrap();
    }
    session
}

#[derive(Default)]
struct Scores {
    cases: usize,
    goals: usize,
    corrections: usize,
    with_correction: usize,
    failures: usize,
    latest: usize,
    commands: usize,
    steps: usize,
    bytes: usize,
}

impl Scores {
    fn evaluate(&mut self, session: &AgentSession, steps: usize, feedback: bool) {
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let history = [Message {
                role: Role::User,
                text: session.build_user_prompt_with(protocol),
            }];
            let prepared = prepare_agent_request(
                &ChatConfig::new(Provider::Ollama),
                AgentRequestSpec::new(&history, protocol),
            )
            .unwrap();
            let body: Value = serde_json::from_str(&prepared.request.body).unwrap();
            let prompt = body["messages"][1]["content"].as_str().unwrap();
            self.cases += 1;
            self.goals += usize::from(prompt.contains(GOAL));
            self.with_correction += usize::from(feedback);
            self.corrections += usize::from(
                feedback && prompt.contains(FEEDBACK) && prompt.contains("list-fixtures --all"),
            );
            self.failures += usize::from(prompt.contains(FAILURE));
            self.latest += usize::from(prompt.contains(LATEST));
            self.commands += prompt.matches("check-fixture ").count();
            self.steps += steps;
            self.bytes += prompt.len();
            assert!(prompt.len() <= 32 * 1024);
        }
    }

    fn print(&self, label: &str) {
        println!(
            "{label:>8}  goal {}/{}  correction {}/{}  failure {}/{}  latest {}/{}  commands {}/{}  mean_bytes {}",
            self.goals, self.cases, self.corrections, self.with_correction, self.failures,
            self.cases, self.latest, self.cases, self.commands, self.steps, self.bytes / self.cases
        );
    }
}

fn evaluate() -> (Scores, Scores) {
    let mut live = Scores::default();
    let mut restored = Scores::default();
    for steps in [12, 24, 48, 96] {
        for output in [
            "ok".to_owned(),
            "compiling dependency\n".repeat(160),
            "\u{1}日志🙂".repeat(400),
        ] {
            for feedback in [false, true] {
                let session = trajectory(steps, &output, feedback);
                live.evaluate(&session, steps, feedback);
                let saved = session.snapshot().unwrap().to_json().unwrap();
                let mut resumed =
                    AgentSession::restore(AgentSessionSnapshot::from_json(&saved).unwrap())
                        .unwrap();
                // Simulate reconciliation with the previous request owner.
                resumed.retry_model().unwrap();
                restored.evaluate(&resumed, steps, feedback);
            }
        }
    }
    (live, restored)
}

fn main() {
    let (live, restored) = evaluate();
    live.print("live");
    restored.print("restored");
}

#[test]
fn live_and_restored_requests_keep_evidence_within_the_replay_budget() {
    let (live, restored) = evaluate();
    for scores in [live, restored] {
        assert_eq!(scores.cases, 48);
        assert_eq!(scores.goals, scores.cases);
        assert_eq!(scores.with_correction, 24);
        assert_eq!(scores.corrections, scores.with_correction);
        assert_eq!(scores.failures, scores.cases);
        assert_eq!(scores.latest, scores.cases);
        // Keep at least 60% of the reviewed commands across all lengths
        // without using more than half of the 32 KiB cap on average.
        assert_eq!(scores.steps, 2160);
        assert!(scores.commands * 5 >= scores.steps * 3);
        assert!(scores.bytes <= scores.cases * 16 * 1024);
    }
}
