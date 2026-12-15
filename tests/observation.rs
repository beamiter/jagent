use jagent::{
    session::sample_observation, AgentSession, AgentState, CommandExecutionFailure, ModelOutcome,
    ObservationReport, ProposalId, SessionError, Turn, MAX_OBSERVATION_BYTES,
};

fn waiting() -> (AgentSession, ProposalId) {
    let mut session = AgentSession::new(4);
    session.submit_user("check").unwrap();
    let ModelOutcome::Proposal { id, .. } = session
        .accept_model_reply(r#"{"action":"run","command":"check"}"#)
        .unwrap()
    else {
        unreachable!()
    };
    assert!(session.observation_stream(id).is_err());
    let _approved = session.approve(id).unwrap();
    (session, id)
}

fn output(session: &AgentSession) -> &str {
    let Some(Turn::Observation { output_sample, .. }) = session.transcript().last() else {
        unreachable!()
    };
    output_sample
}

fn streamed(bytes: &[u8], chunk: usize, code: i32) -> (String, ObservationReport) {
    let (mut session, id) = waiting();
    let mut stream = session.observation_stream(id).unwrap();
    for piece in bytes.chunks(chunk) {
        stream.push(piece);
        assert!(stream.buffered_bytes() < 8192);
    }
    assert_eq!(stream.input_bytes(), bytes.len() as u64);
    let report = stream.finish(&mut session, Ok(code)).unwrap();
    assert_eq!(report.input_bytes, bytes.len() as u64);
    assert_eq!(report.sample_bytes, output(&session).len());
    assert!(report.sample_bytes <= MAX_OBSERVATION_BYTES);
    assert_eq!(session.state(), AgentState::AwaitingModel);
    assert_eq!(session.turns_used(), 1);
    (output(&session).to_string(), report)
}

#[test]
fn chunked_evidence_matches_the_complete_path_including_utf8_and_exact_limit() {
    let limit = MAX_OBSERVATION_BYTES;
    for text in [
        "".to_owned(),
        "a".repeat(limit - 1),
        "a".repeat(limit),
        "a".repeat(limit + 1),
        "界🙂".repeat(1800),
        format!(
            "{}\nerror[E0308]: 类型不匹配🙂\r\n{}",
            "前".repeat(860),
            "后".repeat(1024)
        ),
    ] {
        for code in [0, -1] {
            let (mut legacy, id) = waiting();
            legacy.observe(id, code, &text).unwrap();
            let expected = output(&legacy);
            let diagnostic = code != 0 && text.contains("E0308");
            if diagnostic {
                assert!(expected.contains("error[E0308]: 类型不匹配🙂"));
                assert_eq!(expected.matches("bytes elided").count(), 2);
            } else {
                assert_eq!(expected, sample_observation(&text));
            }
            for chunk in [1, 2, 3, 5, 73, 2034, limit - 1, limit, limit + 1, 16384] {
                let (sample, report) = streamed(text.as_bytes(), chunk, code);
                assert_eq!(sample, expected);
                assert_eq!(report.elided, text.len() > limit);
                assert_eq!(report.diagnostic_preserved, diagnostic);
            }
        }
    }
}

#[test]
fn first_complete_middle_diagnostic_is_kept_with_head_and_tail() {
    for line in [
        "error: build failed",
        "src/lib.c:42:8: error: type mismatch",
        "src/lib.rs:3:7: error[E0308]: mismatched types",
        "src/main.c:7: 错误：找不到声明",
        "构建失败：缺少本地依赖",
        "\x1b[1;31merror: unexpected token\x1b[0m",
        "\x1b[1m\x1b[91merror[E0308]\x1b[0m\x1b[1m: mismatched types\x1b[0m",
        "src/lib.c:42:8: \x1b[01;31m\x1b[Kerror:\x1b[m\x1b[K bad type",
        "--- FAIL: TestConfiguration (0.00s)",
        "./main.go:14:6: undefined: config",
        "ValueError: unexpected",
        "json.decoder.JSONDecodeError: Expecting value: line 1 column 1",
        "E       AssertionError: missing key",
        "AssertionError",
        "CMake Error at CMakeLists.txt:42 (find_package):",
        "make[1]: *** [Makefile:9: build] Error 1",
        "npm ERR! code ERESOLVE",
        "npm error code ENOENT",
        "fatal: path missing",
        "thread 'test' panicked at tests/foo.rs:4:2",
        "error TS1234: unknown",
        "[ERROR] module",
        "  FAILED test_abc - expected true",
    ] {
        let log = format!(
            "head{}\n{line}\nerror: later\n{}tail",
            "abc".repeat(2000),
            "def".repeat(2000)
        );
        let (sample, report) = streamed(log.as_bytes(), 17, 1);
        assert!(report.diagnostic_preserved, "{line}");
        assert!(sample.starts_with("head"));
        assert!(sample.contains(line), "missing {line:?}");
        assert!(!sample.contains("error: later"));
        assert!(sample.ends_with("tail"));
        let (success, report) = streamed(log.as_bytes(), 1, 0);
        assert!(!report.diagnostic_preserved);
        assert_eq!(success, sample_observation(&log));
    }
}

#[test]
fn progress_frames_and_traceback_headers_do_not_hide_the_failure() {
    let detail = "json.decoder.JSONDecodeError: invalid value 配置🙂";
    for separator in ["\r", "\r\n", "\n"] {
        let log = [
            "progress 10%".repeat(420),
            "progress 100%".into(),
            "--- PASS: TestConfiguration (0.00s)".into(),
            "CMake Warning at CMakeLists.txt:42 (find_package):".into(),
            "npm notice example".into(),
            "Traceback (most recent call last):".into(),
            "  File \"config.py\", line 10, in parse".into(),
            detail.into(),
            "error: later".into(),
            "tail".repeat(1500),
        ]
        .join(separator);
        let (mut s, id) = waiting();
        s.observe(id, 1, &log).unwrap();
        let expected = output(&s);
        assert!(expected.contains(detail));
        assert!(!expected.contains("Traceback"));
        assert!(!expected.contains("error: later"));
        for chunk in [1, 2, 17, 4096, log.len()] {
            let (actual, report) = streamed(log.as_bytes(), chunk, 1);
            assert_eq!(actual, expected);
            assert!(report.diagnostic_preserved);
        }
    }
}

#[test]
fn split_crlf_counts_once_and_does_not_shorten_the_diagnostic() {
    let detail = format!("error: {}", "x".repeat(1024 - "error: ".len()));
    let log = format!(
        "{}{detail}\r\n{}",
        "ok\r\n".repeat(20_000),
        "t".repeat(4096)
    );
    for chunk in [1, 3, log.len()] {
        let (sample, report) = streamed(log.as_bytes(), chunk, 1);
        assert!(report.diagnostic_preserved);
        assert!(sample.contains(&detail));
    }
}

#[test]
fn diagnostics_crossing_either_sample_cut_are_preserved_once() {
    let message = format!("error: 类型不匹配🙂 {}", "X".repeat(980));
    let middle = "m".repeat(5000);
    // Start just over 1 KiB into the head or end just over 1 KiB before
    // the tail. An even split of the remaining sample would duplicate
    // part of the diagnostic in either case.
    let edge = "a".repeat(1100);
    for (before, after) in [(&edge, &middle), (&middle, &edge)] {
        let log = format!("{before}\n{message}\r\n{after}");
        let (mut s, id) = waiting();
        s.observe(id, 1, &log).unwrap();
        let expected = output(&s);
        assert!(expected.contains(&message));
        assert_eq!(expected.matches("error:").count(), 1);
        assert_eq!(expected.matches('X').count(), 980);
        assert!(expected.starts_with(&before[..1000]));
        assert!(expected.ends_with(&after[..1000]));
        for chunk in [1, 97, 2035, 4096, 4097, log.len()] {
            let (actual, report) = streamed(log.as_bytes(), chunk, 1);
            assert!(report.diagnostic_preserved);
            assert_eq!(actual, expected);
        }
    }
}

#[test]
fn long_or_partial_lines_do_not_displace_the_next_complete_diagnostic() {
    let long = format!("error: {}", "x".repeat(1024 * 1024));
    let prefix = format!("{}\n", "ok ".repeat(1200));
    let suffix = format!("{}\nerror: tail", "ok ".repeat(1200));
    let log = format!("{prefix}{long}\nerror: useful line\n{suffix}");
    for chunk in [1, 99, 4096, log.len()] {
        let (sample, report) = streamed(log.as_bytes(), chunk, 2);
        assert!(report.diagnostic_preserved);
        assert!(sample.contains("error: useful line"));
        assert!(sample.ends_with("error: tail"));
    }
    let log = format!("{prefix}{long}\n{suffix}");
    let (sample, report) = streamed(log.as_bytes(), 512, 2);
    assert!(!report.diagnostic_preserved);
    assert_eq!(sample, sample_observation(&log));
}

#[test]
fn invalid_utf8_is_lossy_and_independent_of_chunk_boundaries() {
    for bytes in [
        b"short \xf0\x80\x80\x80 \xe4\xbd".to_vec(),
        vec![0xff; 4096],
        b"\xe7\x95\x8c\xe2\x82\xe1\x80\x80\xf0\x9f\x8c\x99".repeat(4000),
        vec![0xe0; 9723],
    ] {
        let expected = sample_observation(&String::from_utf8_lossy(&bytes));
        for chunk in [1, 3, 128, 4097, bytes.len()] {
            let (actual, report) = streamed(&bytes, chunk, 0);
            assert_eq!(actual, expected);
            assert_eq!(
                report.elided,
                String::from_utf8_lossy(&bytes).len() > MAX_OBSERVATION_BYTES
            );
        }
    }
}

#[test]
fn failure_stream_preserves_partial_evidence_without_inventing_a_status() {
    let (mut session, id) = waiting();
    let mut stream = session.observation_stream(id).unwrap();
    let log = format!(
        "{}\nerror: synthetic-middle\n{}",
        "hello".repeat(800),
        "bye".repeat(1200)
    );
    stream.push(log.as_bytes());
    assert!(!format!("{stream:?}").contains("synthetic-middle"));
    let report = stream
        .finish(&mut session, Err(CommandExecutionFailure::TimedOut))
        .unwrap();
    assert!(report.diagnostic_preserved);
    let Some(Turn::ProtocolError(detail)) = session.transcript().last() else {
        unreachable!()
    };
    assert!(detail.contains("error: synthetic-middle"));
    assert!(detail.contains("timed out"));
    assert!(!session.build_user_prompt().contains("Output (exit="));
    let (mut other, id) = waiting();
    other
        .observe_execution_failure(id, CommandExecutionFailure::TimedOut, &log)
        .unwrap();
    assert_eq!(session.transcript(), other.transcript());
}

#[test]
fn late_foreign_restored_and_cancelled_collectors_cannot_write_evidence() {
    let (mut a, id) = waiting();
    let (mut b, same_id) = waiting();
    assert_eq!(id, same_id);
    let first = a.observation_stream(id).unwrap();
    let before = b.snapshot().unwrap().to_json().unwrap();
    assert!(first.finish(&mut b, Ok(0)).is_err());
    assert_eq!(b.snapshot().unwrap().to_json().unwrap(), before);
    let mut restored = AgentSession::restore(a.snapshot().unwrap()).unwrap();
    assert!(a
        .observation_stream(id)
        .unwrap()
        .finish(&mut restored, Ok(0))
        .is_err());

    let duplicate = a.observation_stream(id).unwrap();
    let late = a.observation_stream(id).unwrap();
    a.observe(id, 0, "fresh").unwrap();
    assert!(duplicate.finish(&mut a, Ok(0)).is_err());
    let ModelOutcome::Proposal { id: next, .. } = a
        .accept_model_reply(r#"{"action":"run","command":"next"}"#)
        .unwrap()
    else {
        unreachable!()
    };
    let _approved = a.approve(next).unwrap();
    assert!(matches!(
        late.finish(&mut a, Ok(0)),
        Err(SessionError::StaleProposal { .. })
    ));
    assert_eq!(
        a.state(),
        AgentState::AwaitingObservation { proposal_id: next }
    );
    let cancelled = a.observation_stream(next).unwrap();
    a.cancel();
    assert_eq!(
        cancelled.finish(&mut a, Ok(0)),
        Err(SessionError::Cancelled)
    );
}

#[test]
fn diagnostic_work_is_bounded_even_for_large_buffers_and_tiny_lines() {
    for prefix in [
        ".".repeat(4 * 1024 * 1024),
        "ok\n".repeat(34_000),
        "ok\r".repeat(34_000),
    ] {
        let log = format!(
            "{prefix}\nerror: outside the search window\n{}tail",
            "t".repeat(5000)
        );
        let expected = sample_observation(&log);
        let (mut session, id) = waiting();
        session.observe(id, 1, &log).unwrap();
        assert_eq!(output(&session), expected);
        for size in [1031, 8192, log.len()] {
            let (actual, report) = streamed(log.as_bytes(), size, -1);
            assert!(!report.diagnostic_preserved);
            assert_eq!(actual, expected);
            assert!(actual.ends_with("tail"));
        }
    }
}

#[test]
fn a_blank_failure_detail_reports_no_retained_bytes() {
    let (mut session, id) = waiting();
    let mut stream = session.observation_stream(id).unwrap();
    stream.push(b" \t\n");
    let report = stream
        .finish(&mut session, Err(CommandExecutionFailure::FailedToStart))
        .unwrap();
    assert_eq!(report.input_bytes, 3);
    assert_eq!(report.sample_bytes, 0);
    assert!(!report.elided);
    assert!(!report.diagnostic_preserved);
    assert!(!session.build_user_prompt().contains("Untrusted diagnostic"));
}

#[test]
fn logical_streams_larger_than_four_gib_keep_bounded_windows_and_exact_counts() {
    let (mut session, id) = waiting();
    let mut stream = session.observation_stream(id).unwrap();
    // Reuse a single slab. A collector that accidentally accumulates output
    // should fail the buffer assertion well before the logical stream ends.
    let slab = vec![b'x'; 1024 * 1024];
    let begin = format!("start\n{}\nerror: interior detail\n", "a".repeat(3000));
    stream.push(begin.as_bytes());
    for _ in 0..4096 {
        stream.push(&slab);
        assert!(stream.buffered_bytes() < 8192);
    }
    stream.push(b"tail");
    let report = stream.finish(&mut session, Ok(1)).unwrap();
    assert_eq!(report.input_bytes, (1u64 << 32) + begin.len() as u64 + 4);
    assert!(report.sample_bytes <= MAX_OBSERVATION_BYTES);
    assert!(report.diagnostic_preserved);
    assert!(output(&session).starts_with("start"));
    assert!(output(&session).contains("error: interior detail"));
    assert!(output(&session).ends_with("tail"));
}

#[test]
fn dropping_a_partial_stream_keeps_the_approved_command_outstanding() {
    let (mut session, id) = waiting();
    let before = session.snapshot().unwrap().to_json().unwrap();
    let mut stream = session.observation_stream(id).unwrap();
    stream.push(b"unfinished");
    drop(stream);
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
    assert!(session.model_request_token().is_none());
    session
        .observation_stream(id)
        .unwrap()
        .finish(&mut session, Ok(0))
        .unwrap();
    assert_eq!(output(&session), "");
}
