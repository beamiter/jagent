//! Compact JSON for model messages, with the original spelling of validated numbers.

use super::{decimal, require, ResearchError, Result};
use decimal::Minimum;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{value::RawValue, Value};
use std::collections::BTreeMap;

type Numbers = BTreeMap<String, Box<RawValue>>;

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ContextNumbers {
    budget: Numbers,
    objective: ObjectiveNumbers,
    pub(super) recent_trials: Vec<ScoredRow>,
}

#[derive(Debug, Clone, Deserialize)]
struct ObjectiveNumbers {
    min_delta: Box<RawValue>,
}

#[derive(Debug, Clone, Deserialize)]
pub(super) struct ScoredRow {
    scores: Numbers,
}

impl ScoredRow {
    pub(super) fn score(&self, stage: &str) -> Option<&RawValue> {
        self.scores
            .get(stage)
            .map(Box::as_ref)
            .filter(|score| score.get() != "null")
    }

    pub(super) fn validate_bounds(&self, scores: &Value) -> Result<()> {
        for stage in ["screen", "confirm"] {
            if let Some(raw) = self.score(stage) {
                validate_bound(raw, &scores[stage], Minimum::Signed)?;
            }
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(super) struct EditNumberInput<'a> {
    pub(super) context: ContextNumbers,
    #[serde(borrow)]
    pub(super) feedback: &'a RawValue,
}

#[derive(Debug, Clone)]
pub(super) struct EditNumbers {
    pub(super) context: ContextNumbers,
    pub(super) feedback: Vec<ScoredRow>,
}

pub(super) fn parse_numbers<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T> {
    // Only call this after checking the decoded shape and duplicate members.
    serde_json::from_slice(bytes).map_err(|_| ResearchError("cannot decode research numbers"))
}

fn validate_bound(raw: &RawValue, decoded: &Value, minimum: Minimum) -> Result<()> {
    let decoded = decoded.as_f64().expect("validated finite number");
    require(
        decimal::within_fixed_bounds(raw, decoded, minimum),
        "number out of range",
    )
}

impl EditNumbers {
    pub(super) fn project<'a>(&'a self, value: &'a Value) -> Projection<'a> {
        Projection::object(value, |key, decoded| match key {
            "context" => self.context.project(decoded),
            "feedback" if !self.feedback.is_empty() => {
                Projection::scored_rows(decoded, &self.feedback)
            }
            _ => Projection::Plain(decoded),
        })
    }
}

impl ContextNumbers {
    pub(super) fn validate_bounds(&self, context: &Value) -> Result<()> {
        validate_bound(
            &self.objective.min_delta,
            &context["objective"]["min_delta"],
            Minimum::NonNegative,
        )?;
        for (field, minimum) in [
            ("max_seconds", Minimum::Tenth),
            ("charged_seconds", Minimum::NonNegative),
            ("trial_reservation_seconds", Minimum::Tenth),
        ] {
            validate_bound(
                self.budget.get(field).expect("validated budget field"),
                &context["budget"][field],
                minimum,
            )?;
        }
        let trials = context["recent_trials"]
            .as_array()
            .expect("validated trials");
        for (trial, numbers) in trials.iter().zip(&self.recent_trials) {
            numbers.validate_bounds(&trial["scores"])?;
        }
        Ok(())
    }

    pub(super) fn project<'a>(&'a self, value: &'a Value) -> Projection<'a> {
        Projection::object(value, |key, decoded| match key {
            "budget" => Projection::numbers(decoded, &self.budget),
            "objective" => Projection::object(decoded, |key, decoded| match key {
                "min_delta" => Projection::Raw(&self.objective.min_delta),
                _ => Projection::Plain(decoded),
            }),
            "recent_trials" => Projection::scored_rows(decoded, &self.recent_trials),
            _ => Projection::Plain(decoded),
        })
    }
}

/// Borrow the validated tree in its existing field order, replacing only numeric
/// leaves. Serialize directly to JSON so `RawValue` numbers keep their spelling.
pub(super) enum Projection<'a> {
    Plain(&'a Value),
    Raw(&'a RawValue),
    Object(Vec<(&'a str, Self)>),
    Array(Vec<Self>),
}

impl<'a> Projection<'a> {
    fn object(value: &'a Value, mut field: impl FnMut(&'a str, &'a Value) -> Self) -> Self {
        Self::Object(
            value
                .as_object()
                .expect("validated research object")
                .iter()
                .map(|(key, value)| (key.as_str(), field(key, value)))
                .collect(),
        )
    }

    fn numbers(value: &'a Value, numbers: &'a Numbers) -> Self {
        Self::object(value, |key, decoded| {
            if decoded.is_number() {
                Self::Raw(numbers.get(key).expect("validated number"))
            } else {
                // Feedback explicitly uses null for unavailable stage scores.
                Self::Plain(decoded)
            }
        })
    }

    fn scored_rows(value: &'a Value, numbers: &'a [ScoredRow]) -> Self {
        let rows = value.as_array().expect("validated research rows");
        debug_assert_eq!(rows.len(), numbers.len());
        Self::Array(
            rows.iter()
                .zip(numbers)
                .map(|(row, numbers)| {
                    Self::object(row, |key, decoded| match key {
                        "scores" => Self::numbers(decoded, &numbers.scores),
                        _ => Self::Plain(decoded),
                    })
                })
                .collect(),
        )
    }
}

impl Serialize for Projection<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Plain(value) => value.serialize(serializer),
            Self::Raw(value) => value.serialize(serializer),
            Self::Object(fields) => {
                serializer.collect_map(fields.iter().map(|(key, value)| (*key, value)))
            }
            Self::Array(items) => serializer.collect_seq(items),
        }
    }
}
