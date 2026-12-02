use jagent::research::remote::{
    RemoteBinding, RemoteObservation, MAX_REMOTE_RESPONSE_BYTES, REMOTE_PROTOCOL,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn response() -> Value {
    json!({"protocol": REMOTE_PROTOCOL, "nonce": "fresh", "request_digest": "a".repeat(64),
        "job_id": "dlc-mock-1", "status": "succeeded", "result": {
        "request_digest": "a".repeat(64), "job_id": "dlc-mock-1", "finished_at": 110,
        "metrics": {"loss": 1.0},
        "metrics_sha256": "965fdc02788cbed6101848ce2f22a6ac2f13928375ea6feb7a9de9d1a1abd7b6"}})
}

#[test]
fn remote_utf8_bom_counts_toward_the_signed_response_limit() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let encoded = response().to_string();
    let mut wire = b"\xef\xbb\xbf".to_vec();
    wire.extend_from_slice(encoded.as_bytes());
    wire.resize(MAX_REMOTE_RESPONSE_BYTES, b' ');
    let result = RemoteObservation::from_authenticated_json(&wire, &binding).unwrap();
    assert_eq!(
        result.metrics_artifact_json(),
        Some(r#"{"metrics":{"loss":1.0},"valid":true}"#),
    );

    wire.push(b' ');
    let error = RemoteObservation::from_authenticated_json(&wire, &binding).unwrap_err();
    assert_eq!(error.to_string(), "research JSON byte limit exceeded");
}

#[test]
fn remote_bom_keeps_json_structure_validation() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let encoded = response().to_string();
    let utf16: Vec<u8> = [0xff, 0xfe]
        .into_iter()
        .chain(encoded.encode_utf16().flat_map(u16::to_le_bytes))
        .collect();
    for wire in [
        format!("\u{feff}\u{feff}{encoded}").into_bytes(),
        format!(" \u{feff}{encoded}").into_bytes(),
        format!("\u{feff}{{\"protocol\":\"duplicate\",{}", &encoded[1..]).into_bytes(),
        utf16,
    ] {
        let error = RemoteObservation::from_authenticated_json(&wire, &binding).unwrap_err();
        assert_eq!(error.to_string(), "invalid research JSON object");
    }
}

#[test]
fn remote_metric_digest_matches_jsh_canonical_numbers_and_keys() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let mut value = response();
    value["result"]["metrics"] = Value::Null;
    // Generated with jsh_research.digest, including a float whose shortest
    // spelling differs from Rust's Default Debug formatter.
    value["result"]["metrics_sha256"] =
        json!("af594f3a4484c7efb309649fafa4cdbff667ad87937020b4c81df117503c9255");
    let metrics = r#"{"\ud83d\ude42\u007f\"\\\t":1e16,"tiny":0.00001,"edge":1e-7,"-zero":-0e7,
        "wide":18446744073709551617,"integer-zero":-0,"precise":-1720597372637100.25,"測":1.000e0}"#;
    let wire = value
        .to_string()
        .replace("\"metrics\":null", &format!("\"metrics\":{metrics}"));
    assert!(RemoteObservation::from_authenticated_json(wire.as_bytes(), &binding).is_ok());

    for changed in [
        wire.replace("18446744073709551617", "18446744073709551616"),
        wire.replace("\"測\":1.000e0", "\"測\":1"),
        wire.replace("af594f", "bf594f"),
    ] {
        let error =
            RemoteObservation::from_authenticated_json(changed.as_bytes(), &binding).unwrap_err();
        assert_eq!(error.to_string(), "remote metrics digest mismatch");
    }
}

#[test]
fn remote_observation_exposes_the_exact_verified_metrics_artifact() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let mut value = response();
    value["result"]["metrics"] = Value::Null;
    value["result"]["metrics_sha256"] =
        json!("b720581f0b82233590774e1a6987c1bbcb0b208d28b72e9b93e2efd68d2e965a");
    let wire = value.to_string().replace(
        "\"metrics\":null",
        r#""metrics":{"wide":18446744073709551617,"negative":-9223372036854775809}"#,
    );
    let observation =
        RemoteObservation::from_authenticated_json(wire.as_bytes(), &binding).unwrap();
    assert_eq!(
        observation.metrics_artifact_json(),
        Some(
            r#"{"metrics":{"negative":-9223372036854775809,"wide":18446744073709551617},"valid":true}"#
        )
    );
    assert_eq!(observation.value()["status"], "succeeded");
}

#[test]
fn remote_integer_metric_limits_are_exact_without_changing_float_rounding() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let limit = format!("1{}", "0".repeat(100));
    let beyond = format!("1{}1", "0".repeat(99));
    for sign in ["", "-"] {
        for (number, canonical, accepted) in [
            (limit.as_str(), limit.as_str(), true),
            (beyond.as_str(), beyond.as_str(), false),
            ("1.00000000000000000001e100", "1e+100", true),
        ] {
            let artifact = format!(r#"{{"metrics":{{"loss":{sign}{canonical}}},"valid":true}}"#);
            let mut value = response();
            value["result"]["metrics"] = Value::Null;
            value["result"]["metrics_sha256"] = json!(format!("{:x}", Sha256::digest(&artifact)));
            let wire = value.to_string().replace(
                "\"metrics\":null",
                &format!(r#""metrics":{{"loss":{sign}{number}}}"#),
            );
            let observation = RemoteObservation::from_authenticated_json(wire.as_bytes(), &binding);
            if accepted {
                assert_eq!(
                    observation.unwrap().metrics_artifact_json(),
                    Some(artifact.as_str()),
                );
            } else {
                assert_eq!(observation.unwrap_err().to_string(), "number out of range");
            }
        }
    }
}

fn binding(request_digest: &str) -> RemoteBinding<'_> {
    RemoteBinding {
        request_digest,
        nonce: "fresh",
        job_id: Some("dlc-mock-1"),
        created_at: 100,
        expires_at: 200,
        now: 120,
        cancel_requested: false,
    }
}

#[test]
fn remote_binding_rejects_replay_and_identity_changes() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    assert!(RemoteObservation::from_authenticated_json(
        &serde_json::to_vec(&response()).unwrap(),
        &binding
    )
    .is_ok());
    for field in ["nonce", "job_id", "request_digest", "protocol", "status"] {
        let mut value = response();
        value[field] = json!("foreign");
        assert!(RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&value).unwrap(),
            &binding
        )
        .is_err());
    }
    for field in ["job_id", "request_digest", "metrics_sha256"] {
        let mut value = response();
        value["result"][field] = json!("foreign");
        assert!(RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&value).unwrap(),
            &binding
        )
        .is_err());
    }
    for now in [99, 200, 201] {
        let other = RemoteBinding {
            now,
            ..binding.clone()
        };
        assert!(RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&response()).unwrap(),
            &other
        )
        .is_err());
    }
    let cancelled = RemoteBinding {
        cancel_requested: true,
        ..binding.clone()
    };
    assert!(RemoteObservation::from_authenticated_json(
        &serde_json::to_vec(&response()).unwrap(),
        &cancelled
    )
    .is_err());
    let mut value = response();
    value["result"]["finished_at"] = json!(121);
    assert!(RemoteObservation::from_authenticated_json(
        &serde_json::to_vec(&value).unwrap(),
        &binding
    )
    .is_err());
    value["result"]["finished_at"] = json!(110);
    value["result"]["metrics"]["loss"] = json!(true);
    assert!(RemoteObservation::from_authenticated_json(
        &serde_json::to_vec(&value).unwrap(),
        &binding
    )
    .is_err());
}

#[test]
fn matching_but_unusable_remote_nonces_are_rejected() {
    let digest = "a".repeat(64);
    for nonce in ["", " \t\n", "fresh\0nonce"] {
        let binding = RemoteBinding {
            nonce,
            ..binding(&digest)
        };
        let mut value = response();
        value["nonce"] = json!(nonce);
        assert!(RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&value).unwrap(),
            &binding
        )
        .is_err());
        value["status"] = json!("running");
        value["result"] = Value::Null;
        assert!(RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&value).unwrap(),
            &binding
        )
        .is_err());
    }
}

#[test]
fn remote_observations_require_a_positive_lease_interval() {
    let digest = "a".repeat(64);
    let mut value = response();
    value["result"] = Value::Null;
    for status in ["pending", "running", "failed", "cancelled", "expired"] {
        value["status"] = json!(status);
        let bytes = serde_json::to_vec(&value).unwrap();
        for expires_at in [99, 100] {
            let binding = RemoteBinding {
                expires_at,
                ..binding(&digest)
            };
            assert!(
                RemoteObservation::from_authenticated_json(&bytes, &binding).is_err(),
                "accepted {status} for lease end {expires_at} at or before lease start"
            );
        }
    }
}

#[test]
fn remote_binding_preserves_first_acknowledgement_and_late_reconciliation() {
    let digest = "a".repeat(64);
    let mut value = response();
    let initial = RemoteBinding {
        nonce: "opaque+/=_nonce",
        job_id: None,
        ..binding(&digest)
    };
    value["nonce"] = json!(initial.nonce);
    assert!(RemoteObservation::from_authenticated_json(
        &serde_json::to_vec(&value).unwrap(),
        &initial
    )
    .is_ok());

    let reconciling = RemoteBinding {
        now: 201,
        cancel_requested: true,
        ..binding(&digest)
    };
    value["nonce"] = json!(reconciling.nonce);
    value["result"] = Value::Null;
    for status in ["pending", "running", "failed", "cancelled", "expired"] {
        value["status"] = json!(status);
        let observation = RemoteObservation::from_authenticated_json(
            &serde_json::to_vec(&value).unwrap(),
            &reconciling,
        )
        .unwrap();
        assert_eq!(observation.metrics_artifact_json(), None, "{status}");
    }
}

#[test]
fn remote_metrics_follow_the_host_evaluation_bounds() {
    let digest = "a".repeat(64);
    let binding = binding(&digest);
    let parse = |metrics: Value, digest: &str| {
        let mut value = response();
        value["result"]["metrics"] = metrics;
        value["result"]["metrics_sha256"] = json!(digest);
        RemoteObservation::from_authenticated_json(&serde_json::to_vec(&value).unwrap(), &binding)
    };

    for (invalid, message) in [
        (json!({"loss": 1.01e100}), "number out of range"),
        (json!({"loss": -1.01e100}), "number out of range"),
        (json!({"loss\0extra": 0}), "invalid remote metric name"),
        (json!({("测".repeat(129)): 0}), "invalid remote metric name"),
    ] {
        assert_eq!(parse(invalid, &digest).unwrap_err().to_string(), message);
    }
    assert!(parse(
        json!({
            ("测".repeat(128)): -1e100, "loss": 1e100, " \t\n": 0
        }),
        "276b12b3ae2a7635db48ca086b0932d346691329a63cf1352e8c863736955e7d"
    )
    .is_ok());

    let mut metrics: serde_json::Map<String, Value> = (0..128)
        .map(|index| (format!("metric_{index}"), json!(0)))
        .collect();
    assert!(parse(
        Value::Object(metrics.clone()),
        "a6bf1fd1ae7a13afc5709c46721cfcc03ac91fa964571c6f41cc0a43fc1d2817"
    )
    .is_ok());
    metrics.insert("one_over_limit".into(), json!(0));
    assert_eq!(
        parse(Value::Object(metrics), &digest)
            .unwrap_err()
            .to_string(),
        "invalid remote metrics"
    );
}
