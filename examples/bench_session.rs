//! Local CPU cost of session maintenance and complete request preparation.
//! This fixture runs on the baseline as well. See docs/performance.md.

use jagent::{
    prepare_agent_request, AgentProtocol, AgentRequestSpec, AgentSession, ChatConfig, Message,
    ModelOutcome, Provider, Role,
};
use std::hint::black_box;
use std::time::Instant;

fn prepare(session: &AgentSession, config: &ChatConfig) {
    // The common caller-managed path isolates replay and history changes.
    let history = [Message {
        role: Role::User,
        text: session.build_user_prompt(),
    }];
    let _ = black_box(
        prepare_agent_request(config, AgentRequestSpec::new(&history, AgentProtocol::Text))
            .unwrap(),
    );
}

fn trajectory(steps: usize, output: &str, config: Option<&ChatConfig>) -> AgentSession {
    let mut session = AgentSession::new(1_000);
    session
        .submit_user("Read all the reports and summarize the results.")
        .unwrap();
    for index in 0..steps {
        if let Some(config) = config {
            prepare(&session, config);
        }
        let reply = format!(r#"{{"action":"run","command":"inspect report-{index}"}}"#);
        let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply).unwrap() else {
            unreachable!()
        };
        // Simulate review and a successful command without processing any
        // actual terminal inputs or executing the proposal.
        let approved = session.approve(id).unwrap();
        session.observe(approved.proposal_id, 0, output).unwrap();
    }
    if let Some(config) = config {
        prepare(&session, config);
    }
    session
}

fn median_ns(rounds: u32, mut operation: impl FnMut()) -> u128 {
    for _ in 0..3 {
        operation();
    }
    let mut samples = [0; 11];
    for time in &mut samples {
        let start = Instant::now();
        for _ in 0..rounds {
            operation();
        }
        *time = start.elapsed().as_nanos() / u128::from(rounds);
    }
    samples.sort_unstable();
    samples[samples.len() / 2]
}

fn main() {
    let config = ChatConfig::new(Provider::Ollama);
    println!("steps,output_bytes,final_prompt_bytes,maintain_ns,final_request_ns,full_loop_ns");
    for (steps, bytes) in [(5, 40), (60, 40), (240, 40), (60, 3900), (240, 3900)] {
        let output = "x".repeat(bytes);
        let session = trajectory(steps, &output, None);
        let maintain = median_ns(1200 / steps as u32, || {
            black_box(trajectory(steps, &output, None));
        });
        let final_request = median_ns(100, || prepare(black_box(&session), &config));
        let full = median_ns(240 / steps as u32, || {
            black_box(trajectory(steps, &output, Some(&config)));
        });
        let prompt = session.build_user_prompt().len();
        println!("{steps},{bytes},{prompt},{maintain},{final_request},{full}");
    }
}
