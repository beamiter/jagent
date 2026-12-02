//! Sans-IO remote executor response boundary. This does NOT authenticate a
//! response: the host must first verify TLS, the gateway signature, and its
//! live durable reservation. Candidate/model code must not hold signing keys.
use super::{
    decimal, decode, finite, hex, integer, object, require, text, valid_metric_name, ResearchError,
    Result,
};
use serde::Deserialize;
use serde_json::{value::RawValue, Map, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt::Write};

/// Version shared with the jsh remote gateway.
pub const REMOTE_PROTOCOL: &str = "jsh.research.remote/v1";
/// Limit before decoding any remote response.
pub const MAX_REMOTE_RESPONSE_BYTES: usize = 256 * 1024;

/// Host-owned expectations. Never take these values from a model response.
#[derive(Debug, Clone)]
pub struct RemoteBinding<'a> {
    /// SHA-256 of the immutable, canonical execution request.
    pub request_digest: &'a str,
    /// Fresh, nonblank nonce for this exchange, with no NUL character.
    pub nonce: &'a str,
    /// Persisted provider job ID, if already acknowledged.
    pub job_id: Option<&'a str>,
    /// Absolute lease start.
    pub created_at: u64,
    /// Absolute lease end, strictly after the start. Polling and recovery preserve it.
    pub expires_at: u64,
    /// Host clock at verification.
    pub now: u64,
    /// Durable cancellation intent; late success cannot become evidence.
    pub cancel_requested: bool,
}

/// Structurally bound observation, still not proof of scientific correctness.
#[derive(Debug, Clone)]
pub struct RemoteObservation {
    value: Value,
    metrics_artifact: Option<String>,
}

impl RemoteObservation {
    /// Parse after transport authentication and verify the successful result's
    /// metrics digest. The caller validates manifest metrics, guardrails, and
    /// live ledger transitions before saving or using measurements.
    pub fn from_authenticated_json(bytes: &[u8], binding: &RemoteBinding<'_>) -> Result<Self> {
        // Check the authenticated wire size before accepting one UTF-8 BOM.
        require(
            bytes.len() <= MAX_REMOTE_RESPONSE_BYTES,
            "research JSON byte limit exceeded",
        )?;
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        let value = decode(bytes, MAX_REMOTE_RESPONSE_BYTES)?;
        object(
            &value,
            &[
                "protocol",
                "nonce",
                "request_digest",
                "job_id",
                "status",
                "result",
            ],
        )?;
        require(
            value["protocol"] == REMOTE_PROTOCOL,
            "unsupported remote protocol",
        )?;
        hex(&value["request_digest"], &[64])?;
        let nonce = text(&value["nonce"], MAX_REMOTE_RESPONSE_BYTES)?;
        require(
            value["request_digest"] == binding.request_digest && nonce == binding.nonce,
            "foreign or stale remote observation",
        )?;
        require(
            binding.created_at < binding.expires_at,
            "invalid remote lease interval",
        )?;
        let job = text(&value["job_id"], 128)?;
        require(
            job.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid remote job identity",
        )?;
        require(
            binding.job_id.is_none_or(|expected| expected == job),
            "remote job changed",
        )?;
        let status = text(&value["status"], 16)?;
        require(
            matches!(
                status,
                "pending" | "running" | "succeeded" | "failed" | "cancelled" | "expired"
            ),
            "unknown remote status",
        )?;
        let metrics_artifact = if status == "succeeded" {
            require(
                !binding.cancel_requested
                    && binding.created_at <= binding.now
                    && binding.now < binding.expires_at,
                "expired or cancelled remote result",
            )?;
            let result = &value["result"];
            object(
                result,
                &[
                    "request_digest",
                    "job_id",
                    "finished_at",
                    "metrics",
                    "metrics_sha256",
                ],
            )?;
            require(
                result["request_digest"] == binding.request_digest && result["job_id"] == job,
                "foreign remote result",
            )?;
            integer(
                &result["finished_at"],
                binding.created_at,
                binding.now.min(binding.expires_at),
            )?;
            hex(&result["metrics_sha256"], &[64])?;
            let metrics = result["metrics"]
                .as_object()
                .ok_or(ResearchError("invalid remote metrics"))?;
            require(
                !metrics.is_empty() && metrics.len() <= 128,
                "invalid remote metrics",
            )?;
            for (name, metric) in metrics {
                require(valid_metric_name(name), "invalid remote metric name")?;
                finite(metric, -1e100)?;
            }
            let digest = result["metrics_sha256"].as_str().expect("validated digest");
            Some(verified_metrics_artifact(bytes, metrics, digest)?)
        } else {
            require(value["result"].is_null(), "unexpected remote result")?;
            None
        };
        Ok(Self {
            value,
            metrics_artifact,
        })
    }

    /// Bound observation for the host's manifest and transition checks.
    ///
    /// Numbers use `serde_json`'s representation. Use
    /// [`Self::metrics_artifact_json`] to retain exact verified metric values.
    pub fn value(&self) -> &Value {
        &self.value
    }

    /// Return the exact canonical metrics artifact verified by `metrics_sha256`.
    /// A successful result has an artifact and all other statuses return `None`.
    pub fn metrics_artifact_json(&self) -> Option<&str> {
        self.metrics_artifact.as_deref()
    }
}

#[derive(Deserialize)]
struct MetricEnvelope<'a> {
    #[serde(borrow)]
    result: MetricResult<'a>,
}

#[derive(Deserialize)]
struct MetricResult<'a> {
    #[serde(borrow)]
    metrics: BTreeMap<String, &'a RawValue>,
}

fn verified_metrics_artifact(
    bytes: &[u8],
    metrics: &Map<String, Value>,
    expected: &str,
) -> Result<String> {
    // The response size, object uniqueness, and metric shapes were checked
    // above. Read the original numeric lexemes to preserve integer precision
    // and the integer/float distinction in the jsh artifact.
    let wire: MetricEnvelope<'_> = serde_json::from_slice(bytes)
        .map_err(|_| ResearchError("cannot decode remote metrics for digest"))?;
    let mut canonical = String::from(r#"{"metrics":{"#);
    for (index, (name, value)) in wire.result.metrics.into_iter().enumerate() {
        if index != 0 {
            canonical.push(',');
        }
        push_ascii_json_string(&mut canonical, &name);
        canonical.push(':');
        let number = value.get();
        if number.contains(['.', 'e', 'E']) {
            let float: f64 = number
                .parse()
                .map_err(|_| ResearchError("invalid remote metric"))?;
            require(float.is_finite(), "invalid remote metric")?;
            push_python_float(&mut canonical, float)?;
        } else {
            let decoded = metrics[&name].as_f64().expect("validated metric");
            require(
                decimal::within_fixed_bounds(value, decoded, decimal::Minimum::Signed),
                "number out of range",
            )?;
            canonical.push_str(if number == "-0" { "0" } else { number });
        }
    }
    canonical.push_str(r#"},"valid":true}"#);
    require(
        format!("{:x}", Sha256::digest(canonical.as_bytes())) == expected,
        "remote metrics digest mismatch",
    )?;
    Ok(canonical)
}

fn push_ascii_json_string(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str(r#"\""#),
            '\\' => out.push_str(r"\\"),
            '\u{8}' => out.push_str(r"\b"),
            '\u{c}' => out.push_str(r"\f"),
            '\n' => out.push_str(r"\n"),
            '\r' => out.push_str(r"\r"),
            '\t' => out.push_str(r"\t"),
            ' '..='~' => out.push(ch),
            _ => {
                for unit in ch.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}").expect("write to String");
                }
            }
        }
    }
    out.push('"');
}

fn push_python_float(out: &mut String, value: f64) -> Result<()> {
    // Use the JSON formatter's shortest round-trip digits. Normalize the
    // notation to CPython's repr thresholds and signed, padded exponents.
    let spelling =
        serde_json::to_string(&value).map_err(|_| ResearchError("cannot encode remote metric"))?;
    let unsigned = if let Some(unsigned) = spelling.strip_prefix('-') {
        out.push('-');
        unsigned
    } else {
        spelling.as_str()
    };
    if value == 0.0 {
        out.push_str("0.0");
        return Ok(());
    }

    let (coefficient, exponent) = unsigned.split_once('e').unwrap_or((unsigned, "0"));
    let exponent: i32 = exponent
        .parse()
        .map_err(|_| ResearchError("invalid remote exponent"))?;
    let decimal = coefficient.find('.').unwrap_or(coefficient.len());
    let digits = coefficient.replace('.', "");
    let significant = digits.trim_start_matches('0');
    let leading_zeroes = digits.len() - significant.len();
    let exponent = exponent + decimal as i32 - leading_zeroes as i32 - 1;
    let digits = significant.trim_end_matches('0');

    if !(-4..16).contains(&exponent) {
        out.push_str(&digits[..1]);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        write!(out, "e{exponent:+03}").expect("write to String");
    } else if exponent < 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', (-1 - exponent) as usize));
        out.push_str(digits);
    } else {
        let decimal = exponent as usize + 1;
        let whole = decimal.min(digits.len());
        out.push_str(&digits[..whole]);
        out.extend(std::iter::repeat_n('0', decimal - whole));
        out.push('.');
        out.push_str(if whole == digits.len() {
            "0"
        } else {
            &digits[whole..]
        });
    }
    Ok(())
}
