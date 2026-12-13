//! Run the same tasks and grading on revisions predating prepare_turn.
//! See docs/evaluation.md for how to compare two checkouts.

#[path = "evaluation/cases.rs"]
mod cases;

use jagent::{prepare_agent_request, AgentRequestSpec, Message, Role};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    cases::run(|session, config, protocol| {
        let token = session.model_request_token().ok_or("missing attempt")?;
        let history = [Message {
            role: Role::User,
            text: session.build_user_prompt_with(protocol),
        }];
        let prepared = prepare_agent_request(config, AgentRequestSpec::new(&history, protocol))?;
        Ok((prepared, token))
    })
}
