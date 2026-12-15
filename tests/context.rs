//! Public session replay and snapshot retention at the three distinct budgets.

use jagent::{
    prepare_agent_request, AgentProtocol, AgentRequestSpec, AgentSession, AgentSessionSnapshot,
    AgentState, ChatConfig, CommandExecutionFailure, Message, ModelOutcome, ProposalId, Provider,
    Role, Turn, MAX_AGENT_SNAPSHOT_JSON_BYTES, MAX_COMMAND_BYTES,
};
use serde_json::{json, Value};

fn propose(session: &mut AgentSession, command: &str) -> ProposalId {
    let reply = json!({"action":"run", "command": command}).to_string();
    let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply).unwrap() else {
        unreachable!()
    };
    id
}

fn result(session: &mut AgentSession, command: &str, code: i32, output: &str) {
    let id = propose(session, command);
    let approved = session.approve(id).unwrap();
    session.observe(approved.proposal_id, code, output).unwrap();
}

fn restore(session: &AgentSession) -> AgentSession {
    let encoded = session.snapshot().unwrap().to_json().unwrap();
    assert!(encoded.len() <= MAX_AGENT_SNAPSHOT_JSON_BYTES);
    let decoded = AgentSessionSnapshot::from_json(&encoded).unwrap();
    assert_eq!(decoded.version(), 1);
    let resumed = AgentSession::restore(decoded).unwrap();
    assert_eq!(resumed.turns_used(), session.turns_used());
    assert_eq!(resumed.max_turns(), session.max_turns());
    resumed
}

#[test]
fn verbose_outputs_yield_to_commands_and_latest_failure_only_on_pressure() {
    let mut session = AgentSession::new(16);
    session.submit_user("audit the fixture").unwrap();
    let sample = "路径🙂".repeat(390);
    for i in 0..12 {
        let detail = format!("{i:02} {sample}");
        let exit = if i == 2 { i32::MIN } else { 0 };
        result(&mut session, &format!("inspect item-{i:02}"), exit, &detail);
        if i == 6 {
            let prompt = session.build_user_prompt_with_report(AgentProtocol::Text);
            assert_eq!(prompt.report.masked_observations, 0);
            assert_eq!(prompt.report.omitted_turns, 0);
            assert_eq!(prompt.text.matches(&sample).count(), 7);
        }
    }
    let before = session.snapshot().unwrap().to_json().unwrap();
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let prompt = session.build_user_prompt_with_report(protocol);
        let report = prompt.report;
        assert_eq!(prompt.text, session.build_user_prompt_with(protocol));
        assert_eq!(report.prompt_bytes, prompt.text.len());
        assert!(!report.transcript_truncated);
        assert!(report.prompt_bytes <= 32 * 1024);
        assert_eq!(report.included_turns, session.transcript().len());
        assert_eq!(report.omitted_turns, 0);
        assert_eq!(report.masked_observations, 8);
        assert_eq!(report.masked_output_bytes, 8 * (3 + sample.len()));
        assert_eq!(prompt.text.matches("inspect item-").count(), 12);
        assert_eq!(prompt.text.matches("[earlier output omitted]").count(), 8);
        assert_eq!(prompt.text.matches(&sample).count(), 4);
        assert!(prompt.text.contains("Output (exit=-2147483648):\n02 "));
        for i in 9..12 {
            assert!(prompt
                .text
                .contains(&format!("Output (exit=0):\n{i:02} {sample}")));
        }
        let debug = format!("{prompt:?}");
        assert!(!debug.contains("audit"));
        assert!(!debug.contains("inspect"));
        assert!(!debug.contains(&sample));
    }
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
}

#[test]
fn execution_without_exit_status_survives_entry_byte_and_snapshot_pressure() {
    let mut session = AgentSession::new(120);
    session
        .submit_user("keep the public interface stable")
        .unwrap();
    let rejected = propose(&mut session, "check --all");
    session
        .reject_with_feedback(rejected, "local checks only")
        .unwrap();
    let timeout = propose(&mut session, "check slow");
    let approved = session.approve(timeout).unwrap();
    session
        .observe_execution_failure(
            approved.proposal_id,
            CommandExecutionFailure::TimedOut,
            "deadline detail",
        )
        .unwrap();
    for i in 1..=90 {
        let output = if i < 75 {
            "ok".to_owned()
        } else {
            "\u{1}".repeat(4096)
        };
        result(&mut session, &format!("check {i}"), 0, &output);
    }
    assert!(session.transcript_truncated());
    assert!(
        serde_json::to_vec(session.transcript()).unwrap().len() > MAX_AGENT_SNAPSHOT_JSON_BYTES
    );
    let mut resumed = restore(&session);
    assert_eq!(resumed.state(), AgentState::Ready);
    resumed.retry_model().unwrap();
    let prompt = resumed.build_user_prompt_with_report(AgentProtocol::Text);
    assert!(prompt.report.transcript_truncated);
    assert!(prompt.report.masked_observations > 0);
    for expected in [
        "keep the public interface stable",
        "check --all",
        "local checks only",
        "check slow",
        "timed out",
        "deadline detail",
        "check 90",
        "unknown result",
    ] {
        assert!(prompt.text.contains(expected), "missing {expected}");
    }
    assert!(prompt.text.find("timed out").unwrap() < prompt.text.find("check 90").unwrap());
    assert_eq!(resumed.turns_used(), 92);
    let id = propose(&mut resumed, "check final");
    let mut review = restore(&resumed);
    assert_eq!(review.pending_proposal().unwrap().id, id);
    assert!(review.approve(timeout).is_err());
    let approved = review.approve(id).unwrap();
    assert_eq!(approved.command, "check final");
    let interrupted = restore(&review);
    assert!(interrupted.pending_proposal().is_none());
    assert!(interrupted.can_retry_model());
}

#[test]
fn newest_failure_replaces_stale_evidence_and_followup_releases_old_anchors() {
    let mut session = AgentSession::new(180);
    session.submit_user("old objective").unwrap();
    let id = propose(&mut session, "old proposal");
    session.reject_with_feedback(id, "old correction").unwrap();
    result(&mut session, "old failure", 8, "old evidence");
    for i in 0..70 {
        result(&mut session, "check", 0, &i.to_string());
    }
    assert!(session.build_user_prompt().contains("old evidence"));
    result(&mut session, "new failure", 9, "new evidence");
    let prompt = restore(&session).build_user_prompt();
    assert!(prompt.contains("new evidence"));
    assert!(!prompt.contains("old evidence"));
    session
        .accept_model_reply(r#"{"action":"say","message":"continue?"}"#)
        .unwrap();
    session.submit_user("new objective").unwrap();
    for _ in 0..70 {
        result(&mut session, "check new", 0, "observed");
    }
    let resumed = restore(&session);
    let prompt = resumed.build_user_prompt();
    assert!(prompt.contains("new objective"));
    for old in [
        "old objective",
        "old proposal",
        "old correction",
        "new evidence",
    ] {
        assert!(!prompt.contains(old));
    }
}

#[test]
fn oversized_correction_never_leaves_a_detached_thought_or_a_partial_action() {
    let mut session = AgentSession::new(5);
    session.submit_user("diagnose").unwrap();
    let reply = json!({
        "action":"run", "thought":"review note", "command":"x".repeat(MAX_COMMAND_BYTES)
    });
    let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply.to_string()).unwrap()
    else {
        unreachable!()
    };
    let feedback = "y".repeat(16 * 1024);
    session.reject_with_feedback(id, &feedback).unwrap();
    let prompt = session.build_user_prompt_with_report(AgentProtocol::Text);
    assert!(prompt.text.contains(&feedback));
    assert!(prompt.text.contains("diagnose"));
    assert!(!prompt.text.contains("review note"));
    assert!(!prompt.text.contains("Assistant: "));
    assert_eq!(prompt.report.omitted_turns, 2);
    assert_eq!(prompt.report.included_turns, 2);
    assert_eq!(
        restore(&session).transcript()[..4],
        session.transcript()[..]
    );
}

#[test]
fn redaction_runs_after_selection_for_every_provider_without_rewriting_history() {
    let mut session = AgentSession::new(50);
    session
        .submit_user("diagnose password=synthetic-objective")
        .unwrap();
    result(&mut session, "check first", 1, "password=synthetic-failure");
    for _ in 0..36 {
        result(&mut session, "check local", 0, &"a".repeat(4000));
    }
    let before = session.snapshot().unwrap().to_json().unwrap();
    for provider in [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ] {
        let mut config = ChatConfig::new(provider);
        config.api_key = Some("fixture".to_owned());
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let history = [Message {
                role: Role::User,
                text: session.build_user_prompt_with(protocol),
            }];
            let prepared =
                prepare_agent_request(&config, AgentRequestSpec::new(&history, protocol)).unwrap();
            assert_eq!(prepared.report.history.changed_history_turns, 1);
            let body: Value = serde_json::from_str(&prepared.request.body).unwrap();
            let text = body["messages"].as_array().unwrap().last().unwrap()["content"]
                .as_str()
                .unwrap();
            assert!(!text.contains("synthetic-"));
            assert!(text.contains("diagnose"));
            assert!(text.contains("check first"));
            assert_eq!(text.matches("[REDACTED:credential]").count(), 2);
        }
    }
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
    assert!(
        matches!(session.transcript().first(), Some(Turn::User(message)) if message.contains("synthetic-objective"))
    );
}

#[test]
fn command_words_from_the_active_request_preserve_one_named_observation() {
    let mut session = AgentSession::new(95);
    session
        .submit_user("Collect version IDs from the local configuration.")
        .unwrap();
    let rejected = propose(&mut session, "list --everything");
    session
        .reject_with_feedback(rejected, "Only report the ID in `settings/渲染.toml`.")
        .unwrap();
    result(
        &mut session,
        "cat settings/渲染.toml",
        0,
        &format!("version MK-093\n{}", "界".repeat(1200)),
    );
    for i in 0..79 {
        // The output text cannot assign itself retrieval priority.
        result(
            &mut session,
            &format!("cat other-{i}.toml"),
            0,
            &format!(
                "settings/渲染.toml\nversion other-{i}\n{}",
                "x".repeat(3500)
            ),
        );
    }
    assert!(session.transcript_truncated());
    let mut resumed = restore(&session);
    resumed.retry_model().unwrap();
    let prompt = resumed.build_user_prompt_with_report(AgentProtocol::NativeTools);
    assert!(prompt.report.masked_observations > 0);
    assert!(prompt.text.contains("cat settings/渲染.toml"));
    assert!(prompt.text.contains("version MK-093"));
    assert!(prompt.text.contains("version other-78"));
    assert!(prompt.text.len() <= 32 * 1024);
}

#[test]
fn comparison_keeps_both_named_results_across_compaction_and_restore() {
    let mut s = AgentSession::new(120);
    s.submit_user("Report the build ID in previous-release.lock.")
        .unwrap();
    result(&mut s, "cat previous-release.lock", 0, "superseded goal");
    let id = propose(&mut s, "inspect everything");
    s.reject_with_feedback(id, "Compare `配置/left.toml` and `right.toml` instead.")
        .unwrap();
    result(&mut s, "cat right.toml", 0, "outdated version");
    for (path, version) in [("配置/left.toml", "left V25"), ("right.toml", "right V36")] {
        result(
            &mut s,
            &format!("cat {path}"),
            0,
            &format!("{version}\n{}", "x".repeat(1500)),
        );
    }
    let fill = |s: &mut AgentSession| {
        for i in 0..40 {
            result(s, &format!("check {i}"), 0, &"\u{1}".repeat(3500));
        }
    };
    fill(&mut s);
    assert!(s.transcript_truncated());
    assert!(serde_json::to_vec(s.transcript()).unwrap().len() > MAX_AGENT_SNAPSHOT_JSON_BYTES);
    let mut restored = restore(&s);
    restored.retry_model().unwrap();
    for session in [&s, &restored] {
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let (text, _) = prepare_with_limit(session, protocol, 8192).unwrap();
            for value in [
                "cat 配置/left.toml",
                "left V25",
                "cat right.toml",
                "right V36",
            ] {
                assert_eq!(
                    text.matches(value).count(),
                    1,
                    "missing or duplicated {value}"
                );
            }
            assert!(!text.contains("superseded goal"));
            assert!(!text.contains("outdated version"));
        }
    }

    // A later failure for one side invalidates that read alone.
    result(&mut restored, "cat 配置/left.toml", 1, "left missing");
    fill(&mut restored);
    let prompt = restore(&restored).build_user_prompt();
    assert!(prompt.contains("left missing"));
    assert!(prompt.contains("right V36"));
    assert!(!prompt.contains("left V25"));
}

#[test]
fn comparison_finds_filenames_touching_chinese_prose_but_matches_whole_command_words() {
    let mut session = AgentSession::new(48);
    session
        .submit_user("请比较src/old.toml和new.toml的版本。")
        .unwrap();
    result(&mut session, "cat src/old.toml", 0, "first build");
    result(&mut session, "cat new.toml", 0, "second build");
    result(&mut session, "cat another/new.toml", 0, "unrelated build");
    for i in 0..40 {
        result(&mut session, &format!("scan {i}"), 0, &"x".repeat(3900));
    }
    let text = restore(&session).build_user_prompt();
    assert!(text.contains("first build"));
    assert!(text.contains("second build"));
    assert!(!text.contains("unrelated build"));
}

#[test]
fn a_newer_read_supersedes_the_pinned_version_of_a_file() {
    let mut session = AgentSession::new(90);
    session
        .submit_user("Inspect config.toml after each change.")
        .unwrap();
    for version in ["obsolete", "current"] {
        result(
            &mut session,
            "cat config.toml",
            0,
            &format!("version {version}\n{}", "a".repeat(3700)),
        );
        for _ in 0..16 {
            result(&mut session, "inspect other", 0, &"x".repeat(3300));
        }
    }
    let prompt = session.build_user_prompt_with_report(AgentProtocol::Text);
    assert!(prompt.text.contains("version current"));
    assert!(!prompt.text.contains("version obsolete"));
    assert!(prompt.report.masked_observations > 0);
    result(&mut session, "cat config.toml", 1, "file unavailable");
    let prompt = session.build_user_prompt();
    assert!(prompt.contains("file unavailable"));
    assert!(!prompt.contains("version current"));
}

#[test]
fn a_newly_named_file_outranks_a_longer_original_reference() {
    let mut session = AgentSession::new(72);
    session
        .submit_user("Report the value of initial-settings.toml.")
        .unwrap();
    result(&mut session, "cat initial-settings.toml", 0, "old value");
    let id = propose(&mut session, "scan initial-settings.toml");
    session
        .reject_with_feedback(id, "Use new.toml instead.")
        .unwrap();
    result(&mut session, "cat new.toml", 0, "corrected value");
    for i in 0..60 {
        result(
            &mut session,
            &format!("scan file-{i}"),
            0,
            &"x".repeat(4096),
        );
    }
    let prompt = restore(&session).build_user_prompt();
    assert!(prompt.contains("Use new.toml instead."));
    assert!(prompt.contains("cat new.toml"));
    assert!(prompt.contains("corrected value"));
    assert!(!prompt.contains("old value"));
}

#[test]
fn a_large_rejected_command_cannot_displace_the_latest_approved_result() {
    let mut session = AgentSession::new(4);
    session.submit_user("determine the actual result").unwrap();
    let rejected = propose(&mut session, &"x".repeat(MAX_COMMAND_BYTES));
    let feedback = "y".repeat(14 * 1024);
    session.reject_with_feedback(rejected, &feedback).unwrap();
    result(&mut session, "check local", 1, &"z".repeat(4096));

    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let prompt = session.build_user_prompt_with_report(protocol);
        assert!(prompt.text.contains("determine the actual result"));
        assert!(prompt.text.contains(&feedback));
        assert!(prompt.text.contains("check local"));
        assert!(prompt.text.contains(&"z".repeat(4096)));
        assert!(!prompt.text.contains(&"x".repeat(64)));
        assert_eq!(prompt.report.omitted_turns, 1);
        assert_eq!(prompt.report.included_turns, 4);
        assert!(prompt.text.len() <= 32 * 1024);
    }
}

#[test]
fn short_clarifications_keep_the_request_and_question_under_pressure() {
    for with_note in [false, true] {
        let mut s = AgentSession::new(92);
        s.submit_user("Report the build ID in release.lock for my project.")
            .unwrap();
        let mut question = json!({"action":"say", "message":"Which project?"});
        if with_note {
            question["thought"] = json!("review the path");
        }
        s.accept_model_reply(&question.to_string()).unwrap();
        s.submit_user("renderer").unwrap();
        result(
            &mut s,
            "cat release.lock",
            0,
            &format!("build V8592\n{}", "x".repeat(3000)),
        );
        for i in 0..80 {
            result(&mut s, &format!("verify {i}"), 0, &"\u{1}".repeat(3500));
        }
        assert!(s.transcript_truncated());
        let mut resumed = restore(&s);
        resumed.retry_model().unwrap();
        let prompt = resumed.build_user_prompt_with_report(AgentProtocol::Text);
        for expected in [
            "Report the build ID",
            "Which project?",
            "renderer",
            "cat release.lock",
            "build V8592",
            "verify 79",
        ] {
            assert!(prompt.text.contains(expected), "missing {expected}");
        }
        assert!(prompt.text.len() <= 32 * 1024);
    }
}

#[test]
fn oversized_latest_result_does_not_substitute_an_older_answer() {
    let mut session = AgentSession::new(4);
    session.submit_user("Read release.toml again.").unwrap();
    result(&mut session, "cat release.toml", 0, "obsolete version");
    // A visible command at the input limit can exceed the replay limit
    // after its backslashes are JSON escaped.
    result(
        &mut session,
        &"\\".repeat(MAX_COMMAND_BYTES),
        0,
        "latest version",
    );
    let prompt = session.build_user_prompt_with_report(AgentProtocol::Text);
    assert!(prompt.text.contains("Read release.toml again."));
    assert!(!prompt.text.contains("obsolete version"));
    assert!(!prompt.text.contains("latest version"));
    assert!(!prompt.text.contains("Assistant: "));
    assert_eq!(prompt.report.included_turns, 1);
    assert_eq!(prompt.report.omitted_turns, 4);
    assert!(prompt.text.len() <= 32 * 1024);
    assert_eq!(session.transcript().len(), 5);
}

fn prepare_with_limit(
    session: &AgentSession,
    protocol: AgentProtocol,
    limit: usize,
) -> Result<(String, jagent::SessionPromptReport), jagent::PrepareTurnError> {
    use jagent::{AgentDelivery, SessionTurnSpec};

    let spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete).max_replay_bytes(limit);
    let request = session.prepare_turn(&ChatConfig::new(Provider::Ollama), spec)?;
    let wire: Value = serde_json::from_str(&request.prepared.request.body).unwrap();
    let text = wire["messages"][1]["content"].as_str().unwrap();
    assert_eq!(text.len(), request.prompt_report.prompt_bytes);
    assert!(text.len() <= request.prompt_report.byte_limit);
    assert_eq!(
        request.prompt_report.byte_limit,
        limit.min(jagent::MAX_SESSION_REPLAY_BYTES)
    );
    assert!(request.attempt.is_active());
    Ok((text.to_owned(), request.prompt_report))
}

fn check_minimum(session: &AgentSession, protocol: AgentProtocol) -> (String, usize) {
    use jagent::PrepareTurnError;

    let token = session.model_request_token().unwrap();
    let before = session.snapshot().unwrap().to_json().unwrap();
    let error = prepare_with_limit(session, protocol, 0).unwrap_err();
    let PrepareTurnError::ReplayBudgetTooSmall {
        byte_limit: 0,
        minimum,
    } = error
    else {
        panic!("unexpected budget error {error}")
    };
    assert!(minimum > 0);
    assert!(minimum <= jagent::MAX_SESSION_REPLAY_BYTES);
    assert_eq!(
        prepare_with_limit(session, protocol, minimum - 1).unwrap_err(),
        PrepareTurnError::ReplayBudgetTooSmall {
            byte_limit: minimum - 1,
            minimum
        }
    );
    let (text, report) = prepare_with_limit(session, protocol, minimum).unwrap();
    assert_eq!(text.len(), minimum);
    assert_eq!(
        report.included_turns + report.omitted_turns,
        session.transcript().len()
    );
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before);
    assert!(token.is_active());
    (text, minimum)
}

#[test]
fn explicit_replay_budget_has_an_exact_minimum_and_preserves_a_live_attempt() {
    let mut s = AgentSession::new(12);
    s.submit_user("目标🙂").unwrap();
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let (text, _) = check_minimum(&s, protocol);
        assert_eq!(s.build_user_prompt_with(protocol), text);
        assert_eq!(
            prepare_with_limit(&s, protocol, usize::MAX).unwrap().0,
            text
        );
    }
    for _ in 0..3 {
        result(&mut s, "inspect \"项目\"", 1, &"失败🙂".repeat(420));
    }
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let (text, _) = check_minimum(&s, protocol);
        assert_eq!(text.matches("inspect ").count(), 1);
        assert!(text.contains("目标🙂"));
        assert!(text.contains(&jagent::session::sample_observation(&"失败🙂".repeat(420))));
        assert!(text.contains("If stuck,"));
    }
}

#[test]
fn oversized_optional_thought_does_not_hide_recent_results_that_fit() {
    let mut s = AgentSession::new(8);
    s.submit_user("Compare the two build IDs.").unwrap();
    let rejected = propose(&mut s, "scan remote");
    s.reject_with_feedback(rejected, "Use local data only.")
        .unwrap();
    result(&mut s, "read first", 0, "build V25");
    let reply = json!({
        "action": "run", "thought": "x".repeat(4096), "command": "read second",
    });
    let ModelOutcome::Proposal { id, .. } = s.accept_model_reply(&reply.to_string()).unwrap()
    else {
        unreachable!()
    };
    let approved = s.approve(id).unwrap();
    s.observe(approved.proposal_id, 0, "build V36").unwrap();
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let (required, minimum) = check_minimum(&s, protocol);
        assert!(required.contains("Use local data only."));
        assert!(required.contains("read second"));
        assert!(required.contains("build V36"));

        let (text, report) = prepare_with_limit(&s, protocol, minimum + 512).unwrap();
        assert_eq!(report.omitted_turns, 1);
        assert!(!text.contains("Assistant (thought)"));
        for entry in [
            "Compare the two build IDs.",
            "scan remote",
            "Use local data only.",
            "read first",
            "build V25",
            "read second",
            "build V36",
        ] {
            assert!(text.contains(entry), "missing {entry}");
        }
    }
}

#[test]
fn a_small_replay_preserves_the_latest_user_text_and_result_after_restoration() {
    let mut s = AgentSession::new(90);
    s.submit_user("original request").unwrap();
    for i in 0..70 {
        result(&mut s, &format!("scan {i}"), 0, &"a".repeat(2000));
    }
    let rejected = propose(&mut s, &"x".repeat(8000));
    s.reject_with_feedback(rejected, "请只读最后一项。")
        .unwrap();
    result(&mut s, "verify last", 0, "last result");
    assert!(s.transcript_truncated());
    let mut restored = restore(&s);
    restored.retry_model().unwrap();
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let (text, minimum) = check_minimum(&restored, protocol);
        assert!(minimum < 1024);
        for expected in [
            "请只读最后一项。",
            "verify last",
            "last result",
            "unknown result",
        ] {
            assert!(text.contains(expected));
        }
        assert!(!text.contains("scan 69"));
        let (larger, report) = prepare_with_limit(&restored, protocol, 1024).unwrap();
        assert!(report.transcript_truncated);
        assert!(report.omitted_turns > 0);
        assert!(larger.contains("original request"));
        assert!(!larger.contains(&"x".repeat(32)));
    }
}

#[test]
fn an_explicit_limit_can_require_more_than_the_hard_cap() {
    use jagent::{PrepareTurnError, MAX_SESSION_REPLAY_BYTES};

    let mut s = AgentSession::new(3);
    s.submit_user("read fixture").unwrap();
    result(&mut s, &"\\".repeat(MAX_COMMAND_BYTES), 0, "large");
    let token = s.model_request_token().unwrap();
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        assert!(matches!(
            prepare_with_limit(&s, protocol, usize::MAX),
            Err(PrepareTurnError::ReplayBudgetTooSmall { byte_limit: MAX_SESSION_REPLAY_BYTES, minimum })
                if minimum > MAX_SESSION_REPLAY_BYTES
        ));
        let fallback = s.build_user_prompt_with_report(protocol);
        assert_eq!(fallback.report.byte_limit, MAX_SESSION_REPLAY_BYTES);
        assert_eq!(fallback.report.omitted_turns, 2);
        assert!(fallback.text.contains("read fixture"));
    }
    assert!(token.is_active());
}

#[test]
fn tight_replays_keep_reviewed_commands_behind_large_recent_logs() {
    let mut s = AgentSession::new(18);
    s.submit_user("audit the fixture").unwrap();
    for i in 1..=12 {
        let detail = format!("report-{i:02} {}", "x".repeat(4090));
        result(&mut s, &format!("check {i}"), i32::from(i == 2), &detail);
    }
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let (text, report) = prepare_with_limit(&s, protocol, 12 * 1024).unwrap();
        assert_eq!(report.omitted_turns, 0);
        assert_eq!(report.masked_observations, 10);
        assert_eq!(text.matches("check ").count(), 12);
        assert_eq!(text.matches("Output (exit=").count(), 12);
        assert!(text.contains("Output (exit=1):\nreport-02"));
        assert!(text.contains("Output (exit=0):\nreport-12"));
        assert!(!text.contains("report-11"));
    }
}

#[test]
fn original_prompt_option_matches_caller_managed_requests_in_every_mode() {
    use jagent::{
        agent_user_prompt, AgentDelivery, BlockContext, EnvironmentMeta, SessionTurnSpec,
    };

    let env = EnvironmentMeta {
        cwd: "/sample".into(),
        ..EnvironmentMeta::default()
    };
    let block = BlockContext {
        cmd: "inspect".into(),
        output: "PASSWORD='block fixture'".into(),
        cwd: None,
        exit_code: 3,
        truncated: false,
    };
    let check = |session: &AgentSession| {
        let snapshot = session.snapshot().unwrap().to_json().unwrap();
        for provider in [
            Provider::Anthropic,
            Provider::OpenAiCompatible,
            Provider::Ollama,
        ] {
            let config = ChatConfig {
                api_key: Some("example".into()),
                ..ChatConfig::new(provider)
            };
            for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
                let replay = session.build_user_prompt_with_report(protocol);
                for delivery in [AgentDelivery::Complete, AgentDelivery::Streaming] {
                    let spec = SessionTurnSpec::new(protocol, delivery).legacy_prompt();
                    for attach in [false, true] {
                        let (spec, text) = if attach {
                            (
                                spec.environment(&env).block(&block),
                                agent_user_prompt(&replay.text, &env, Some(&block)),
                            )
                        } else {
                            (spec, replay.text.clone())
                        };
                        let history = [Message {
                            role: Role::User,
                            text,
                        }];
                        let direct = prepare_agent_request(
                            &config,
                            AgentRequestSpec::new(&history, protocol)
                                .streaming(delivery == AgentDelivery::Streaming),
                        )
                        .unwrap();
                        let turn = session.prepare_turn(&config, spec).unwrap();
                        assert!(turn.attempt.is_active());
                        assert_eq!(turn.prompt_report, replay.report);
                        assert_eq!(turn.prepared, direct);
                        assert!(matches!(
                            session.prepare_turn(&config, spec.max_replay_bytes(0)),
                            Err(jagent::PrepareTurnError::ReplayBudgetTooSmall { .. })
                        ));
                    }
                }
            }
        }
        assert_eq!(session.snapshot().unwrap().to_json().unwrap(), snapshot);
    };
    let mut s = AgentSession::new(25);
    s.submit_user("Review the build.").unwrap();
    check(&s);
    s.accept_model_reply(r#"{"action":"say","message":"Which folder?"}"#)
        .unwrap();
    s.submit_user("Use the fixtures.").unwrap();
    check(&s);
    let id = propose(&mut s, "list all");
    s.reject_with_feedback(id, "Inspect only the current build.")
        .unwrap();
    check(&s);
    result(&mut s, "inspect", 1, "error: build missing");
    check(&s);
    for i in 0..15 {
        result(&mut s, &format!("scan {i}"), 0, &"log".repeat(1500));
    }
    check(&s);
}

#[test]
fn native_session_replays_quoted_values_and_redacts_decoded_fields() {
    use jagent::{AgentDelivery, EnvironmentMeta, SessionTurnSpec};

    let mut s = AgentSession::new(8);
    s.submit_user("Check the fixture.").unwrap();
    let question =
        "Which folder?\nPASSWORD=\"fake say-tail\"\n-----BEGIN PRIVATE KEY-----\nfake key body";
    s.accept_model_reply(&json!({"action":"say", "message":question}).to_string())
        .unwrap();
    s.submit_user("Use src.").unwrap();
    let id = propose(&mut s, "PASSWORD='fake command-tail' list \"src\"");
    s.reject_with_feedback(id, "Only the current folder.")
        .unwrap();
    result(&mut s, "inspect \"项目\"", 1, "no data");
    let protocol = AgentProtocol::NativeTools;
    let original = s.build_user_prompt_with(protocol);
    assert!(original.contains(r#"Assistant: {"action":"run","command":"#));
    assert!(original.contains("fake command-tail"));
    let env = EnvironmentMeta {
        cwd: "/work".into(),
        ..EnvironmentMeta::default()
    };
    let spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete);
    for spec in [spec, spec.environment(&env)] {
        let turn = s
            .prepare_turn(&ChatConfig::new(Provider::Ollama), spec)
            .unwrap();
        let body: Value = serde_json::from_str(&turn.prepared.request.body).unwrap();
        let text = body["messages"][1]["content"].as_str().unwrap();
        assert!(!text.contains("fake"));
        assert!(!text.contains("Assistant: {"));
        let field = |prefix: &str| {
            text.lines()
                .filter_map(|line| line.strip_prefix(prefix))
                .map(|value| serde_json::from_str::<String>(value).unwrap())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            field("Assistant message: "),
            ["Which folder?\nPASSWORD=[REDACTED:credential]\n[REDACTED:private-key]"]
        );
        assert_eq!(
            field("Proposed command: "),
            [
                "PASSWORD=[REDACTED:credential] list \"src\"",
                "inspect \"项目\""
            ]
        );
        assert!(text.contains("[user rejected this proposal]"));
        assert!(text.contains("Output (exit=1):\nno data"));
        assert_eq!(turn.prepared.report.history.changed_history_turns, 1);
        assert!(turn.prompt_report.prompt_bytes < original.len());
        assert_eq!(s.build_user_prompt_with(protocol), original);
    }
}

#[test]
fn tool_record_lookalikes_inside_a_private_key_stay_redacted() {
    use jagent::{AgentDelivery, SessionTurnSpec};
    let mut s = AgentSession::new(8);
    s.submit_user("Inspect this note.").unwrap();
    result(
        &mut s,
        "inspect",
        0,
        concat!(
            "before\n-----BEGIN PRIVATE KEY-----\n",
            "Proposed command: \"fixture-hidden\"\n",
            "Assistant message: \"fixture-hidden\"\n",
            "-----END PRIVATE KEY-----\nafter",
        ),
    );
    let turn = s
        .prepare_turn(
            &ChatConfig::new(Provider::Ollama),
            SessionTurnSpec::new(AgentProtocol::NativeTools, AgentDelivery::Streaming),
        )
        .unwrap();
    let body: Value = serde_json::from_str(&turn.prepared.request.body).unwrap();
    let text = body["messages"][1]["content"].as_str().unwrap();
    assert!(text.contains("before\n[REDACTED:private-key]\nafter"));
    assert!(!text.contains("fixture-hidden"));
    assert_eq!(text.matches("Proposed command: ").count(), 1);
}
