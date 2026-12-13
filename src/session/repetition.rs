//! Repeated terminal steps are a cue to reassess, never a transition or an
//! execution decision. Compare borrowed, validated transcript data directly.

use super::{
    execution_diagnostic, prompt_unit_start, AgentSession, AgentState, ExecutionDiagnostic,
    ProposalStatus, Turn, COMMAND_EXECUTION_DIAGNOSTIC_PREFIX,
};

const MIN_CYCLES: usize = 3;
const MAX_PERIOD: usize = 8;

/// A repeated suffix of reviewed steps. Only the retained output samples are
/// compared. Polling, identical samples of different outputs, and deliberate
/// retries can all produce this signal. It does not establish a lack of progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Repetition {
    /// Number of proposals in the shortest repeating sequence (1 through 8).
    pub period: usize,
    /// Number of consecutive complete copies at the end of retained history.
    pub cycles: usize,
    /// A step in each cycle exited unsuccessfully or lacked a normal status.
    pub has_failure: bool,
    /// A step in each cycle was rejected without user feedback.
    pub has_rejection: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome<'a> {
    Exited(i32, &'a str),
    Failed(&'a str),
    Rejected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Step<'a> {
    command: &'a str,
    outcome: Outcome<'a>,
}

fn last_step(turns: &[Turn]) -> Option<(&[Turn], u64, Step<'_>)> {
    if turns.is_empty() {
        return None;
    }
    let start = prompt_unit_start(turns);
    let Turn::AssistantProposed {
        id,
        command,
        status,
    } = &turns[start]
    else {
        return None;
    };
    let outcome = match (status, &turns[start + 1..]) {
        (ProposalStatus::Rejected, []) => Outcome::Rejected,
        (
            ProposalStatus::Approved,
            [Turn::Observation {
                exit_code,
                output_sample,
                ..
            }],
        ) => Outcome::Exited(*exit_code, output_sample),
        (ProposalStatus::Approved, [turn @ Turn::ProtocolError(message)])
            if execution_diagnostic(Some(turn), *id) == Some(ExecutionDiagnostic::Failure) =>
        {
            // The per-proposal identifier is necessarily different. Compare
            // the complete failure type and detail following the validated ID.
            let (_, failure) = message
                .strip_prefix(COMMAND_EXECUTION_DIAGNOSTIC_PREFIX)?
                .split_once(' ')?;
            Outcome::Failed(failure)
        }
        // Feedback, manual review, interrupted results, and pending approvals
        // all break the suffix. Never infer execution from a proposed command.
        _ => return None,
    };
    let prefix = match &turns[..start] {
        [prefix @ .., Turn::AssistantThought(_)] => prefix,
        prefix => prefix,
    };
    Some((prefix, id.get(), Step { command, outcome }))
}

impl AgentSession {
    /// Detect a short cycle repeated at least three times at the latest
    /// model-request or turn-limit boundary. Commands, outcomes and retained
    /// samples must match exactly. User input, a model diagnostic, an unknown
    /// execution result, or a gap in proposal IDs breaks the comparison.
    /// No text, hash, new persisted state or extra model call is required.
    pub fn repetition(&self) -> Option<Repetition> {
        if self.turns_used < MIN_CYCLES as u32
            || !matches!(
                self.state,
                AgentState::AwaitingModel | AgentState::TurnLimitReached
            )
        {
            return None;
        }
        let mut turns = self.transcript();
        let mut newer = None;
        let mut steps = std::iter::from_fn(move || {
            let (prefix, id, step) = last_step(turns)?;
            if newer.is_some_and(|next| id.checked_add(1) != Some(next)) {
                return None;
            }
            newer = Some(id);
            turns = prefix;
            Some(step)
        });
        // Grow the candidate pattern from the newest step. Clone the cursor
        // to count matching older steps without copying the transcript. With
        // distinct commands only the newest MAX_PERIOD + 1 steps are visited.
        let mut candidate = [steps.next()?; MAX_PERIOD];
        for period in 1..=MAX_PERIOD.min(self.turns_used as usize / MIN_CYCLES) {
            if period > 1 {
                candidate[period - 1] = steps.next()?;
            }
            let pattern = &candidate[..period];
            let matched = steps
                .clone()
                .zip(pattern.iter().cycle())
                .take_while(|(step, expected)| step == *expected)
                .count();
            let cycles = 1 + matched / period;
            if cycles >= MIN_CYCLES {
                return Some(Repetition {
                    period,
                    cycles,
                    has_failure: pattern.iter().any(|step| {
                        !matches!(step.outcome, Outcome::Exited(0, _) | Outcome::Rejected)
                    }),
                    has_rejection: pattern.iter().any(|step| step.outcome == Outcome::Rejected),
                });
            }
        }
        None
    }
}
