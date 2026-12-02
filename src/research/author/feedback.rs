//! Typed host observations, never model-supplied measurements or instructions.
use crate::research::{
    completed, decimal::exact_score_eq, finite, integer, object, require, trial_id,
    wire::ScoredRow, ResearchError, Result,
};
use serde_json::Value;
use std::collections::HashSet;

fn status(value: &Value) -> Result<&str> {
    let value = value.as_str().ok_or(ResearchError("expected status"))?;
    require(
        matches!(
            value,
            "kept"
                | "archived"
                | "screened_out"
                | "invalid"
                | "failed"
                | "interrupted"
                | "author_failed"
        ),
        "invalid feedback category",
    )?;
    Ok(value)
}

fn validate_visible_trial(record: &Value, trial: &Value) -> Result<()> {
    require(
        record["status"] == trial["status"],
        "feedback status contradicts visible trial",
    )?;
    for stage in ["screen", "confirm"] {
        // A missing context score and a null feedback score both mean no evidence.
        require(
            record["scores"][stage].is_null() == trial["scores"][stage].is_null(),
            "feedback scores contradict visible trial",
        )?;
    }
    Ok(())
}

pub(super) fn reconcile_scores(
    feedback: &[ScoredRow],
    visible: &[ScoredRow],
    pairs: &[(usize, usize)],
) -> Result<()> {
    for &(record, trial) in pairs {
        for stage in ["screen", "confirm"] {
            require(
                match (feedback[record].score(stage), visible[trial].score(stage)) {
                    (Some(a), Some(b)) => exact_score_eq(a, b),
                    (None, None) => true,
                    _ => false,
                },
                "feedback scores contradict visible trial",
            )?;
        }
    }
    Ok(())
}

pub(super) fn validate(
    value: &Value,
    version: u64,
    snapshot: &Value,
    omitted_trial_ids: &HashSet<&str>,
) -> Result<Vec<(usize, usize)>> {
    let records = value
        .as_array()
        .ok_or(ResearchError("expected feedback array"))?;
    require(records.len() <= 4, "too many feedback records")?;
    if version == 1 {
        for record in records {
            status(record)?;
        }
        return Ok(Vec::new());
    }

    let visible = snapshot["recent_trials"]
        .as_array()
        .expect("validated context trials");
    let best = snapshot["best"]["id"].as_str();
    let mut omitted_identities = omitted_trial_ids.len() as u64;
    let mut previous = 0;
    let mut previous_visible_trial = None;
    let mut trials = HashSet::new();
    let mut score_pairs = Vec::with_capacity(records.len());
    for (record_index, record) in records.iter().enumerate() {
        object(
            record,
            &[
                "attempt",
                "status",
                "stage",
                "failure_code",
                "trial_id",
                "scores",
            ],
        )?;
        let attempt = integer(&record["attempt"], 1, 1000)?;
        require(attempt > previous, "feedback is not in attempt order")?;
        previous = attempt;
        let outcome = status(&record["status"])?;
        require(
            matches!(
                record["stage"].as_str(),
                Some(
                    "prepare"
                        | "model_request"
                        | "validate_plan"
                        | "commit_candidate"
                        | "submit"
                        | "evaluate"
                        | "finished"
                        | "recovered_without_replay"
                )
            ),
            "invalid feedback stage",
        )?;
        let code = &record["failure_code"];
        let stage = record["stage"].as_str().expect("validated stage");
        let valid_code = match outcome {
            "kept" | "archived" | "screened_out" => code.is_null(),
            "failed" => code == "evaluation_failed",
            "invalid" => code == "evaluation_invalid",
            "interrupted" => code == "interrupted",
            _ => matches!(
                (stage, code.as_str()),
                // Older ledgers without a stage use the host's prepare placeholder.
                ("prepare", Some("preparation_failed" | "legacy_unknown"))
                    | ("model_request", Some("transport_failed"))
                    | ("validate_plan", Some("plan_rejected"))
                    | ("commit_candidate", Some("candidate_rejected"))
                    | ("submit", Some("admission_rejected"))
                    | ("evaluate", Some("evaluation_unresolved"))
                    | ("recovered_without_replay", Some("legacy_unknown"))
            ),
        };
        require(valid_code, "feedback failure code contradicts status")?;
        let id = if record["trial_id"].is_null() {
            None
        } else {
            let id = trial_id(&record["trial_id"])?;
            require(trials.insert(id), "duplicate feedback trial")?;
            require(
                matches!(
                    stage,
                    "submit" | "evaluate" | "finished" | "recovered_without_replay"
                ),
                "feedback trial precedes admission",
            )?;
            Some(id)
        };
        let bound = id.is_some();
        object(&record["scores"], &["screen", "confirm"])?;
        for stage in ["screen", "confirm"] {
            let score = &record["scores"][stage];
            if !score.is_null() {
                require(bound, "unbound feedback cannot carry scores")?;
                finite(score, -1e100)?;
            }
        }
        require(
            record["scores"]["confirm"].is_null() || !record["scores"]["screen"].is_null(),
            "confirmation feedback lacks screen evidence",
        )?;
        if matches!(outcome, "kept" | "archived" | "screened_out") {
            require(
                bound
                    && !record["scores"]["screen"].is_null()
                    && matches!(
                        record["stage"].as_str(),
                        Some("finished" | "recovered_without_replay")
                    ),
                "successful evaluation lacks completed evidence",
            )?;
            require(
                if outcome == "screened_out" {
                    record["scores"]["confirm"].is_null()
                } else {
                    !record["scores"]["confirm"].is_null()
                },
                "feedback confirmation evidence contradicts status",
            )?;
        }
        if matches!(outcome, "failed" | "invalid") {
            require(bound, "evaluation failure lacks a trial identity")?;
            require(
                matches!(stage, "finished" | "recovered_without_replay"),
                "evaluation failure lacks a completed stage",
            )?;
        }
        if let Some(id) = id {
            if let Some((trial_index, trial)) = visible
                .iter()
                .enumerate()
                .find(|(_, trial)| trial["id"] == id)
            {
                // Recovery can link an earlier attempt to a later admission.
                if stage != "recovered_without_replay" {
                    require(
                        previous_visible_trial.is_none_or(|previous| previous < trial_index),
                        "feedback contradicts visible trial order",
                    )?;
                    previous_visible_trial = Some(trial_index);
                }
                validate_visible_trial(record, trial)?;
                if !record["scores"]["screen"].is_null() {
                    score_pairs.push((record_index, trial_index));
                }
            } else if Some(id) == best {
                // `kept` is the only incumbent status in the feedback vocabulary.
                require(
                    id != "baseline" && outcome == "kept",
                    "feedback status contradicts omitted incumbent",
                )?;
            } else if omitted_trial_ids.contains(id) {
                require(
                    completed(outcome),
                    "feedback status contradicts omitted parent",
                )?;
            } else {
                omitted_identities += 1;
            }
        }
    }
    require(
        omitted_identities
            <= snapshot["omitted_trials"]
                .as_u64()
                .expect("validated omitted count"),
        "feedback trial identities exceed omitted history",
    )?;
    Ok(score_pairs)
}
