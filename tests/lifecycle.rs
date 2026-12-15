//! Public-API integration coverage. Provider payloads and execution outcomes
//! are local fixtures; these tests perform no network or process I/O.

use jagent::prompt::{agent_user_prompt_tagged, user_prompt_with_block_context};
use jagent::{
    agent_user_prompt, prepare_agent_request, AgentProtocol, AgentRequestSpec, AgentSession,
    AgentSessionSnapshot, AgentSnapshotError, AgentState, BlockContext, ChatConfig,
    CommandExecutionFailure, CommandExecutionOutcome, EnvironmentMeta, GitMeta, HistoryReport,
    Message, ModelOutcome, ModelRequestError, ParseError, ProposalId, ProposalStatus, Provider,
    Role, SessionError, Turn, MAX_AGENT_SNAPSHOT_JSON_BYTES,
};
use serde_json::{json, Value};

const COMMAND: &str = "printf '%s' '你好🦀'";

fn provider_user_prompt(prompt: &str, redact: bool) -> (String, HistoryReport) {
    let config = ChatConfig {
        base_url: "http://127.0.0.1:11434".into(),
        ..ChatConfig::new(Provider::Ollama)
    };
    let history = [Message {
        role: Role::User,
        text: prompt.into(),
    }];
    let spec = AgentRequestSpec::new(&history, AgentProtocol::Text);
    let spec = if redact {
        spec
    } else {
        spec.redact_secrets(false)
    };
    let prepared = prepare_agent_request(&config, spec).unwrap();
    let body: Value = serde_json::from_str(&prepared.request.body).unwrap();
    let message = &body["messages"][1];
    assert_eq!(message["role"], "user");
    (
        message["content"].as_str().unwrap().to_owned(),
        prepared.report.history,
    )
}

fn prompt_context(prompt: &str, tag: &str) -> Value {
    let (_, json) = prompt.split_once(&format!("\n<{tag}>\n")).unwrap();
    let (json, _) = json.split_once(&format!("\n</{tag}>")).unwrap();
    serde_json::from_str(json).unwrap()
}

#[test]
fn default_redaction_preserves_framed_prompt_context() {
    let instruction = "保留  原文。  ";
    let tag = "fixture_environment";
    let block = BlockContext {
        cmd: "PASSWORD='block demo-tail'".into(),
        output: "first line\nghp_abcdefghijklmnopqrstuvwxyz0123456789\n-----BEGIN PRIVATE KEY-----\nfake PEM bytes".into(),
        cwd: Some("/tmp/</selected_block_context>".into()),
        exit_code: 2,
        truncated: false,
    };
    let environment = EnvironmentMeta {
        cwd: "/tmp/</fixture_environment>".into(),
        shell: r#"PASSWORD="fake demo-tail""#.into(),
        os: "linux".into(),
        git: Some(GitMeta {
            branch: "main".into(),
            dirty: true,
            ahead: Some(2),
            behind: None,
        }),
    };
    let prompt = agent_user_prompt_tagged(instruction, &environment, Some(&block), tag);
    let (sent, report) = provider_user_prompt(&prompt, true);
    assert_eq!(sent.split_once("\n\n").unwrap().0, instruction);
    assert_eq!(report.changed_history_turns, 1);
    assert_eq!(report.elided_history_turns, 0);
    assert_eq!(sent.matches("</selected_block_context>").count(), 1);
    assert_eq!(sent.matches("</fixture_environment>").count(), 1);

    let selected_block = prompt_context(&sent, "selected_block_context");
    assert_eq!(
        selected_block,
        json!({
            "command": "PASSWORD=[REDACTED:credential]",
            "output": "first line\n[REDACTED:github-token]\n[REDACTED:private-key]",
            "cwd": block.cwd,
            "exit_code": 2,
            "output_truncated": false,
        })
    );
    assert_eq!(
        prompt_context(&sent, tag),
        json!({
            "cwd": environment.cwd,
            "shell": "PASSWORD=[REDACTED:credential]",
            "os": "linux",
            "git": {"branch": "main", "dirty": true, "ahead": 2, "behind": null},
        })
    );

    let (unredacted, report) = provider_user_prompt(&prompt, false);
    assert_eq!(unredacted, prompt);
    assert_eq!(report.changed_history_turns, 0);

    let block_only = user_prompt_with_block_context(instruction, Some(&block));
    let (sent, _) = provider_user_prompt(&block_only, true);
    assert_eq!(
        prompt_context(&sent, "selected_block_context"),
        selected_block
    );
}

#[test]
fn default_redaction_preserves_replayed_actions_and_later_context() {
    let mut session = AgentSession::new(4);
    session.submit_user("Find the setting.").unwrap();
    let reply = json!({
        "action": "say",
        "message": "PASSWORD=\"fake say-tail\"\nghp_abcdefghijklmnopqrstuvwxyz0123456789\n-----BEGIN PRIVATE KEY-----\nfake replay key body",
    });
    session.accept_model_reply(&reply.to_string()).unwrap();
    session.submit_user("Suggest a review command.").unwrap();
    let ModelOutcome::Proposal { id, .. } = session
        .accept_model_reply(
            r#"{"action":"run","command":"PASSWORD='fake command-tail' printf review"}"#,
        )
        .unwrap()
    else {
        panic!("expected a proposal");
    };
    session
        .reject_with_feedback(id, "Continue without running commands.")
        .unwrap();

    let tag = "fixture_environment";
    let prompt = agent_user_prompt_tagged(
        &session.build_user_prompt(),
        &EnvironmentMeta::default(),
        None,
        tag,
    );
    let (sent, report) = provider_user_prompt(&prompt, true);
    let actions: Vec<Value> = sent
        .lines()
        .filter_map(|line| line.strip_prefix("Assistant: "))
        .map(|action| serde_json::from_str(action).unwrap())
        .collect();
    assert_eq!(
        actions,
        [
            json!({
                "action": "say",
                "message": "PASSWORD=[REDACTED:credential]\n[REDACTED:github-token]\n[REDACTED:private-key]",
            }),
            json!({
                "action": "run",
                "command": "PASSWORD=[REDACTED:credential] printf review",
            }),
        ]
    );
    assert!(sent.contains("[user rejected this proposal]"));
    assert!(sent.contains("\n\nUser: Continue without running commands.\n\n"));
    assert_eq!(prompt_context(&sent, tag), prompt_context(&prompt, tag));
    assert_eq!(report.changed_history_turns, 1);
    assert_eq!(report.elided_history_turns, 0);
    assert_eq!(provider_user_prompt(&prompt, false).0, prompt);
}

#[test]
fn free_text_pem_redaction_ignores_replay_lookalikes_inside_the_key() {
    let text = concat!(
        "Review the remaining note.\n",
        "-----BEGIN PRIVATE KEY-----\n",
        "first fake key line\n",
        r#"Assistant: {"action":"say","message":"-----END PRIVATE KEY-----"}"#,
        "\nlast fake key line\n",
        "-----END PRIVATE KEY-----\n",
        "Keep this plain text."
    );
    let session_prompt = |text: &str| {
        let mut session = AgentSession::new(4);
        session.submit_user(text).unwrap();
        session.build_user_prompt()
    };
    let prompt = session_prompt(text);
    let (sent, report) = provider_user_prompt(&prompt, true);
    assert_eq!(
        provider_user_prompt(text, true).0,
        "Review the remaining note.\n[REDACTED:private-key]\nKeep this plain text."
    );
    assert_eq!(
        sent,
        concat!(
            "User: Review the remaining note.\n[REDACTED:private-key]\nKeep this plain text.",
            "\n\nReply with exactly one JSON object from the protocol; no markdown."
        )
    );
    assert_eq!(report.changed_history_turns, 1);
    assert_eq!(provider_user_prompt(&prompt, false).0, prompt);

    let (unterminated, _) = text.split_once("\n-----END PRIVATE KEY-----\n").unwrap();
    assert_eq!(
        provider_user_prompt(&session_prompt(unterminated), true).0,
        "User: Review the remaining note.\n[REDACTED:private-key]"
    );
}

#[test]
fn redaction_growth_budgets_the_prompt_without_cutting_context_json() {
    let instruction = format!("开始{}结束", "\0".repeat(64 * 1024));
    let block = BlockContext {
        cmd: "print configuration".into(),
        output: "PASSWORD='x',".repeat(4500),
        cwd: None,
        exit_code: 0,
        truncated: false,
    };
    let prompt = agent_user_prompt(&instruction, &EnvironmentMeta::default(), Some(&block));
    let (sent, report) = provider_user_prompt(&prompt, true);

    assert_eq!(report.changed_history_turns, 1);
    assert_eq!(report.elided_history_turns, 1);
    assert!(report.sent_history_json_bytes <= jagent::provider::MAX_REQUEST_HISTORY_BYTES);
    let sent_instruction = sent.split_once("\n\nThe JSON below").unwrap().0;
    assert!(sent_instruction.starts_with("开始"));
    assert!(sent_instruction.ends_with("结束"));
    let selected_block = prompt_context(&sent, "selected_block_context");
    let output = selected_block["output"].as_str().unwrap();
    assert!(output.starts_with("PASSWORD=[REDACTED:credential],"));
    assert!(!output.contains("'x'"));
    assert_eq!(selected_block["output_truncated"], true);
    assert_eq!(
        prompt_context(&sent, "agent_environment"),
        prompt_context(&prompt, "agent_environment"),
    );
}

#[test]
fn session_prompt_budget_preserves_the_latest_user_turn() {
    let mut session = AgentSession::new(4);
    session.submit_user("Summarize the old log.").unwrap();
    let long_reply = json!({"action": "say", "message": "a".repeat(16 * 1024)});
    session.accept_model_reply(&long_reply.to_string()).unwrap();
    session.submit_user("Record the previous status.").unwrap();
    session
        .accept_model_reply(r#"{"action":"say","message":"Status recorded."}"#)
        .unwrap();

    let beginning = "Do not change the installation. ";
    let ending = "总结新日志。";
    let filler = " ".repeat(16 * 1024 - beginning.len() - ending.len());
    let instruction = format!("{beginning}{filler}{ending}");
    session.submit_user(&instruction).unwrap();
    assert!(!session.transcript_truncated());

    let config = ChatConfig::new(Provider::Ollama);
    let latest_turn = format!("User: {instruction}");
    for (protocol, closing) in [
        (
            AgentProtocol::Text,
            "Reply with exactly one JSON object from the protocol; no markdown.",
        ),
        (
            AgentProtocol::NativeTools,
            "Continue by calling exactly one tool: run, say, or done.",
        ),
    ] {
        let history = [Message {
            role: Role::User,
            text: session.build_user_prompt_with(protocol),
        }];
        let prepared =
            prepare_agent_request(&config, AgentRequestSpec::new(&history, protocol)).unwrap();
        let body: Value = serde_json::from_str(&prepared.request.body).unwrap();
        let sent = body["messages"][1]["content"].as_str().unwrap();
        assert!(sent.len() <= 32 * 1024);
        assert!(sent.lines().any(|line| line == latest_turn));
        assert!(sent
            .lines()
            .any(|line| line == "[Agent activity was omitted by the prompt byte budget]"));
        assert!(!sent.contains("[older Agent activity was omitted by the in-memory safety budget]"));
        assert_eq!(sent.lines().last(), Some(closing));
        for action in sent
            .lines()
            .filter_map(|line| line.strip_prefix("Assistant: "))
        {
            let action: Value =
                serde_json::from_str(action).expect("retained action is complete JSON");
            assert_eq!(action["action"], "say");
        }
    }
}

#[test]
fn session_prompt_budget_keeps_execution_results_bound_to_the_approved_command() {
    let instruction = "Read the diagnostic. ".to_owned() + &"a".repeat(16_000);
    let evidence_marker = "fixture-command-result";
    let evidence = format!("{evidence_marker} {}", "c".repeat(3_800));
    for pair_fits in [false, true] {
        let command = if pair_fits {
            "printf '%s' ready".to_owned()
        } else {
            format!("printf '%s' '{}'", "b".repeat(15 * 1024))
        };
        for outcome in [
            CommandExecutionOutcome::exited(0, &evidence),
            CommandExecutionOutcome::failed(CommandExecutionFailure::TimedOut, &evidence),
        ] {
            let mut session = AgentSession::new(4);
            if pair_fits {
                // Make the full prompt overflow while the recent pair still fits.
                session.submit_user("Summarize the old log.").unwrap();
                let long_reply = json!({"action": "say", "message": "a".repeat(16 * 1024)});
                session.accept_model_reply(&long_reply.to_string()).unwrap();
            }
            session.submit_user(&instruction).unwrap();
            let reply = json!({"action": "run", "command": command}).to_string();
            let ModelOutcome::Proposal { id, .. } = session.accept_model_reply(&reply).unwrap()
            else {
                panic!("expected one command proposal");
            };
            let approved = session.approve(id).unwrap();
            session
                .observe_execution(approved.proposal_id, outcome)
                .unwrap();
            assert_eq!(session.state(), AgentState::AwaitingModel);

            let prompt = session.build_user_prompt();
            let retained_command = prompt.contains(&command);
            assert_eq!(
                retained_command,
                prompt.contains(evidence_marker),
                "the result must stay with its approved command"
            );
            assert_eq!(retained_command, pair_fits);
            if pair_fits {
                let action = prompt
                    .lines()
                    .find_map(|line| line.strip_prefix("Assistant: "))
                    .unwrap();
                let proposal: Value =
                    serde_json::from_str(action).expect("retained action is complete JSON");
                assert_eq!(proposal["command"], command);
            }
            let latest_turn = format!("User: {instruction}");
            assert!(prompt.lines().any(|line| line == latest_turn));
            assert!(prompt.len() <= 32 * 1024);
            assert!(prompt.contains("[Agent activity was omitted by the prompt byte budget]"));
        }
    }
}

#[test]
fn session_prompt_budget_keeps_recent_rejection_with_its_feedback() {
    let mut session = AgentSession::new(4);
    session.submit_user("Summarize the old log.").unwrap();
    let long_reply = json!({"action": "say", "message": "a".repeat(16 * 1024)});
    session.accept_model_reply(&long_reply.to_string()).unwrap();
    session.submit_user("Show the current directory.").unwrap();
    let ModelOutcome::Proposal { id, .. } = session
        .accept_model_reply(r#"{"action":"run","command":"pwd"}"#)
        .unwrap()
    else {
        panic!("expected one command proposal");
    };
    let beginning = "Use the path from the log. ";
    let feedback = beginning.to_owned() + &"b".repeat(16 * 1024 - beginning.len());
    session.reject_with_feedback(id, &feedback).unwrap();

    let prompt = session.build_user_prompt();
    let recent = format!("[user rejected this proposal]\n\nUser: {feedback}");
    assert!(prompt.contains(&recent));
    assert!(prompt.contains("[Agent activity was omitted by the prompt byte budget]"));
}

fn sse(frames: &[Value]) -> String {
    frames
        .iter()
        .map(|frame| format!("data: {frame}\n\n"))
        .collect()
}

fn fixtures(provider: Provider, protocol: AgentProtocol) -> (Vec<u8>, Vec<u8>) {
    let native = protocol == AgentProtocol::NativeTools;
    let arguments = json!({"command": COMMAND});
    let action = json!({"action": "run", "command": COMMAND}).to_string();
    let (complete, streaming) = match provider {
        Provider::Anthropic => {
            let block = if native {
                json!({"type": "tool_use", "id": "call_1", "name": "run", "input": arguments})
            } else {
                json!({"type": "text", "text": action})
            };
            let initial = if native {
                json!({"type": "tool_use", "id": "call_1", "name": "run", "input": {}})
            } else {
                json!({"type": "text", "text": ""})
            };
            let delta = if native {
                json!({"type": "input_json_delta", "partial_json": arguments.to_string()})
            } else {
                json!({"type": "text_delta", "text": action})
            };
            let reason = if native { "tool_use" } else { "end_turn" };
            (
                json!({"content": [block], "stop_reason": reason}),
                sse(&[
                    json!({"type": "content_block_start", "index": 0, "content_block": initial}),
                    json!({"type": "content_block_delta", "index": 0, "delta": delta}),
                    json!({"type": "content_block_stop", "index": 0}),
                    json!({"type": "message_delta", "delta": {"stop_reason": reason}}),
                    json!({"type": "message_stop"}),
                ]),
            )
        }
        Provider::OpenAiCompatible => {
            let message = if native {
                json!({"role": "assistant", "content": null, "tool_calls": [{
                    "id": "call_1", "type": "function",
                    "function": {"name": "run", "arguments": arguments.to_string()}
                }]})
            } else {
                json!({"role": "assistant", "content": action})
            };
            let delta = if native {
                json!({"tool_calls": [{
                    "index": 0, "id": "call_1", "type": "function",
                    "function": {"name": "run", "arguments": arguments.to_string()}
                }]})
            } else {
                json!({"content": action})
            };
            let reason = if native { "tool_calls" } else { "stop" };
            (
                json!({"choices": [{"message": message, "finish_reason": reason}]}),
                sse(&[
                    json!({"choices": [{"delta": delta, "finish_reason": null}]}),
                    json!({"choices": [{"delta": {}, "finish_reason": reason}]}),
                ]) + "data: [DONE]\n\n",
            )
        }
        Provider::Ollama => {
            let message = if native {
                json!({"role": "assistant", "content": "", "tool_calls": [{
                    "function": {"name": "run", "arguments": arguments}
                }]})
            } else {
                json!({"role": "assistant", "content": action})
            };
            let frame = json!({"message": message, "done": true, "done_reason": "stop"});
            let stream = format!("{frame}\n");
            (frame, stream)
        }
    };
    (complete.to_string().into_bytes(), streaming.into_bytes())
}

#[test]
fn all_provider_modes_preserve_review_recovery_and_request_identity() {
    for provider in [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ] {
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let (complete, streaming) = fixtures(provider, protocol);
            // None is complete delivery; every other case is independently
            // streamed, including splits within UTF-8 and JSON escapes.
            for chunk_size in [None, Some(1), Some(13), Some(1024)] {
                let mut session = AgentSession::new(3);
                session.submit_user("print the greeting").unwrap();
                let request = session.model_request_token().unwrap();
                let history = [Message {
                    role: Role::User,
                    text: session.build_user_prompt_with(protocol),
                }];
                let config = ChatConfig {
                    provider,
                    api_key: Some("fixture-key".into()),
                    model: "fixture-model".into(),
                    base_url: "https://example.invalid".into(),
                    max_tokens: 256,
                    temperature: None,
                };
                let prepared = prepare_agent_request(
                    &config,
                    AgentRequestSpec::new(&history, protocol).streaming(chunk_size.is_some()),
                )
                .unwrap();
                let response = if let Some(chunk_size) = chunk_size {
                    let mut stream = prepared.response_stream().unwrap();
                    for chunk in streaming.chunks(chunk_size) {
                        let _ = stream.push(chunk);
                        assert!(!stream.progress().is_failed, "{provider:?}/{protocol:?}");
                    }
                    let _ = stream.finish();
                    let progress = stream.progress();
                    assert!(progress.is_complete);
                    assert!(!progress.is_failed);
                    assert_eq!(progress.raw_response_bytes, streaming.len());
                    assert_eq!(
                        progress.tool_calls,
                        usize::from(protocol == AgentProtocol::NativeTools)
                    );
                    stream.into_response().unwrap()
                } else {
                    prepared.parse_response(&complete).unwrap()
                };
                let ModelOutcome::Proposal { id, command, .. } = session
                    .accept_agent_response_for(&request, &response)
                    .unwrap()
                else {
                    panic!("{provider:?}/{protocol:?} must produce a proposal");
                };
                assert_eq!(command, COMMAND);
                assert!(!request.is_active());
                assert_eq!(
                    session.state(),
                    AgentState::AwaitingApproval { proposal_id: id }
                );
                let saved = session.snapshot().unwrap().to_json().unwrap();
                assert_eq!(
                    session.accept_agent_response_for(&request, &response),
                    Err(ModelRequestError::StaleRequest),
                );
                assert_eq!(session.snapshot().unwrap().to_json().unwrap(), saved);

                // Restoring a review never executes the command. Its exact
                // text/id must still be displayed and explicitly approved.
                let mut restored =
                    AgentSession::restore(AgentSessionSnapshot::from_json(&saved).unwrap())
                        .unwrap();
                let pending = restored.pending_proposal().unwrap();
                assert_eq!((pending.id, pending.command), (id, COMMAND));
                let approved = restored.approve(id).unwrap();
                restored
                    .observe_execution(
                        approved.proposal_id,
                        CommandExecutionOutcome::exited(0, "你好🦀\n"),
                    )
                    .unwrap();
                let followup = restored.model_request_token().unwrap();
                assert!(followup.is_active());
                assert_eq!(
                    restored.accept_agent_response_for(&request, &response),
                    Err(ModelRequestError::StaleRequest),
                );
                restored
                    .accept_model_reply_for(
                        &followup,
                        r#"{"action":"done","message":"Greeting displayed."}"#,
                    )
                    .unwrap();
                assert_eq!(restored.state(), AgentState::Completed);
                assert!(!followup.is_active());
            }
        }
    }
}

#[test]
fn persisted_execution_outcomes_survive_failed_model_retries() {
    for execution_result in [
        "the application exited before proposal #1's output was observed; its result is unknown",
        "command execution for proposal #1 has an unknown result: the application exited before its output was observed; no normal exit status was available",
    ] {
        for truncated in [false, true] {
            let mut transcript = Vec::new();
            if !truncated {
                transcript.push(json!({"User": "show current directory"}));
                transcript.push(json!({"AssistantProposed": {
                    "id": 1, "command": "pwd", "status": "Approved"
                }}));
            }
            transcript.push(json!({"ProtocolError": execution_result}));
            let encoded = json!({
                "version": 1,
                "transcript": transcript,
                "transcript_truncated": truncated,
                "state": "Ready",
                "turns_used": 1,
                "max_turns": 4,
                "next_proposal_id": 2,
            })
            .to_string();
            let mut session =
                AgentSession::restore(AgentSessionSnapshot::from_json(&encoded).unwrap()).unwrap();

            session.retry_model().unwrap();
            let first_attempt = session.model_request_token().unwrap();
            let first_failure = "command execution for proposal #20: proxy timed out";
            session
                .model_failed_for(&first_attempt, first_failure)
                .unwrap();
            assert!(!first_attempt.is_active());
            let first_snapshot = session.snapshot().unwrap().to_json().unwrap();
            let mut session = AgentSession::restore(
                AgentSessionSnapshot::from_json(&first_snapshot).unwrap(),
            )
            .expect("a failed model retry preserves a restorable command outcome");

            session.retry_model().unwrap();
            let current = session.model_request_token().unwrap();
            let before_stale = session.snapshot().unwrap().to_json().unwrap();
            assert_eq!(
                session.model_failed_for(&first_attempt, "late failure"),
                Err(ModelRequestError::StaleRequest)
            );
            assert_eq!(session.snapshot().unwrap().to_json().unwrap(), before_stale);
            assert!(current.is_active());
            session
                .model_failed_for(&current, "provider unavailable")
                .unwrap();
            assert_eq!(session.transcript().len(), transcript.len() + 1);
            let prompt = session.build_user_prompt();
            assert!(prompt.contains(execution_result));
            assert!(prompt.contains("provider unavailable"));
            assert!(!prompt.contains(first_failure));
            assert!(AgentSession::restore(session.snapshot().unwrap()).is_ok());
        }
    }
}

fn accept_snapshot_fixture_proposal(session: &mut AgentSession) -> ProposalId {
    let ModelOutcome::Proposal { id, .. } = session
        .accept_model_reply(r#"{"action":"run","command":"pwd","thought":"inspect the path"}"#)
        .unwrap()
    else {
        panic!("expected a proposal");
    };
    id
}

fn session_with_escape_heavy_history(max_turns: u32) -> AgentSession {
    let mut session = AgentSession::new(max_turns);
    let text = "\u{1}".repeat(12_000);
    session.submit_user(&text).unwrap();
    let id = accept_snapshot_fixture_proposal(&mut session);
    let _ = session.approve(id).unwrap();
    session.observe(id, 0, "/old/workspace").unwrap();
    session
        .accept_model_reply(r#"{"action":"say","message":"Path observed."}"#)
        .unwrap();
    for _ in 0..3 {
        session.submit_user(&text).unwrap();
        session
            .accept_model_reply(r#"{"action":"say","message":"Input recorded."}"#)
            .unwrap();
    }
    session
}

fn roundtrip_escape_heavy_snapshot(session: &AgentSession, next_id: u64) -> AgentSession {
    let live = session.transcript().to_vec();
    let state = session.state();
    let live_json = serde_json::to_vec(&live).unwrap();
    assert!(live_json.len() > MAX_AGENT_SNAPSHOT_JSON_BYTES);
    assert!(!session.transcript_truncated());

    let snapshot = session.snapshot().unwrap();
    let encoded = snapshot.to_json().expect("encode a bounded history suffix");
    assert!(encoded.len() <= MAX_AGENT_SNAPSHOT_JSON_BYTES);
    let decoded = AgentSessionSnapshot::from_json(&encoded).unwrap();
    assert!(decoded.transcript_truncated());
    assert!(!decoded.transcript().is_empty());
    assert!(decoded.transcript().len() < live.len());
    assert!(live.ends_with(decoded.transcript()));
    assert_eq!(decoded.transcript(), snapshot.transcript());
    assert_eq!(decoded.state(), state);
    assert_eq!(decoded.version(), 1);
    assert_eq!(decoded.turns_used(), session.turns_used());
    assert_eq!(decoded.max_turns(), session.max_turns());
    assert_eq!(decoded.next_proposal_id(), next_id);
    assert_eq!(session.state(), state);
    assert_eq!(session.transcript(), live);
    assert!(!session.transcript_truncated());

    let mut oversized: Value = serde_json::from_str(&encoded).unwrap();
    oversized["transcript"] = json!(live);
    assert!(matches!(
        AgentSessionSnapshot::from_json(&oversized.to_string()),
        Err(AgentSnapshotError::TooLarge { .. })
    ));
    AgentSession::restore(decoded).unwrap()
}

#[test]
fn escape_heavy_snapshots_preserve_review_execution_and_observation() {
    let mut live = session_with_escape_heavy_history(8);
    assert_eq!(
        roundtrip_escape_heavy_snapshot(&live, 2).state(),
        AgentState::Ready
    );
    live.submit_user("inspect the current path").unwrap();
    let id = accept_snapshot_fixture_proposal(&mut live);
    let restored = roundtrip_escape_heavy_snapshot(&live, 3);
    assert_eq!(
        restored.state(),
        AgentState::AwaitingApproval { proposal_id: id }
    );
    let pending = restored.pending_proposal().unwrap();
    assert_eq!(pending.id, id);
    assert_eq!(pending.command, "pwd");

    let _ = live.approve(id).unwrap();
    let restored = roundtrip_escape_heavy_snapshot(&live, 3);
    assert_eq!(restored.state(), AgentState::Ready);
    assert!(matches!(
        restored.transcript(),
        [.., Turn::AssistantProposed { id: proposal, status: ProposalStatus::Approved, .. },
            Turn::ProtocolError(message)] if *proposal == id && message.contains("unknown result")
    ));

    live.observe(id, 0, "/current/workspace").unwrap();
    let restored = roundtrip_escape_heavy_snapshot(&live, 3);
    assert_eq!(restored.state(), AgentState::Ready);
    assert!(restored.model_request_token().is_none());
    assert!(restored.can_retry_model());
    assert!(matches!(
        restored.transcript(),
        [.., Turn::AssistantProposed { id: proposal, status: ProposalStatus::Approved, .. },
            Turn::Observation { proposal_id, exit_code: 0, output_sample },
            Turn::ProtocolError(note)]
            if *proposal == id && *proposal_id == id && output_sample == "/current/workspace"
                && note.contains("model request has an unknown result")
    ));
}

#[test]
fn escape_heavy_snapshots_preserve_final_rejection_feedback() {
    let mut live = session_with_escape_heavy_history(6);
    live.submit_user("make a final proposal").unwrap();
    let id = accept_snapshot_fixture_proposal(&mut live);
    let feedback = "\u{1}".repeat(16 * 1024);
    live.reject_with_feedback(id, &feedback).unwrap();
    let restored = roundtrip_escape_heavy_snapshot(&live, 3);
    assert_eq!(restored.state(), AgentState::TurnLimitReached);
    assert!(matches!(
        restored.transcript(),
        [.., Turn::AssistantProposed { id: proposal, status: ProposalStatus::Rejected, .. },
            Turn::User(message)] if *proposal == id && message == &feedback
    ));
}

#[test]
fn proposal_identifier_exhaustion_keeps_live_snapshots_restorable() {
    const LAST_ID: u64 = u64::MAX - 2;
    const EXHAUSTED_COUNTER: u64 = u64::MAX - 1;
    const RUN: &str = r#"{"action":"run","command":"pwd"}"#;

    for max_turns in [2, 5] {
        let wire = json!({"version": 1, "transcript": [{"User": "show the current path"}],
            "transcript_truncated": false, "state": "AwaitingModel", "turns_used": 0,
            "max_turns": max_turns, "next_proposal_id": LAST_ID})
        .to_string();
        let mut session =
            AgentSession::restore(AgentSessionSnapshot::from_json(&wire).unwrap()).unwrap();
        assert_eq!(session.state(), AgentState::Ready);
        assert!(session.model_request_token().is_none());
        session.retry_model().unwrap();
        let id = accept_snapshot_fixture_proposal(&mut session);
        assert_eq!(id.get(), LAST_ID);

        let pending = session.snapshot().unwrap();
        assert_eq!(pending.next_proposal_id(), EXHAUSTED_COUNTER);
        let wire = pending.to_json().unwrap();
        let mut session =
            AgentSession::restore(AgentSessionSnapshot::from_json(&wire).unwrap()).unwrap();
        assert_eq!(session.pending_proposal().unwrap().id, id);
        let approved = session.approve(id).unwrap();
        session
            .observe(approved.proposal_id, 0, "/workspace")
            .unwrap();

        let attempt = session.model_request_token().unwrap();
        assert!(matches!(
            session.accept_model_reply_for(&attempt, RUN),
            Err(ModelRequestError::Session(
                SessionError::InvalidTransition {
                    state: AgentState::AwaitingModel,
                    ..
                }
            ))
        ));
        assert!(!attempt.is_active());
        assert_eq!(session.turns_used(), 2);
        assert!(session.pending_proposal().is_none());
        assert!(
            matches!(session.transcript().last(), Some(Turn::ProtocolError(message))
            if message == "proposal identifier space is exhausted")
        );

        let wire = session.snapshot().unwrap().to_json().unwrap();
        let mut session =
            AgentSession::restore(AgentSessionSnapshot::from_json(&wire).unwrap()).unwrap();
        if max_turns > 2 {
            assert_eq!(session.state(), AgentState::Ready);
            session.retry_model().unwrap();
            assert!(matches!(
                session.accept_model_reply(r#"{"action":"say","message":"Path observed."}"#),
                Ok(ModelOutcome::Said(_))
            ));
            session.submit_user("finish the task").unwrap();
            assert!(matches!(
                session.accept_model_reply(r#"{"action":"done","message":"Complete."}"#),
                Ok(ModelOutcome::Completed(_))
            ));
        } else {
            assert_eq!(session.state(), AgentState::TurnLimitReached);
        }
        session.start_new_task().unwrap();
        session.submit_user("show another path").unwrap();
        assert_eq!(
            session.snapshot().unwrap().next_proposal_id(),
            EXHAUSTED_COUNTER
        );
        assert!(matches!(
            session.accept_model_reply(RUN),
            Err(SessionError::InvalidTransition { .. })
        ));
        assert_eq!(session.turns_used(), 1);
        assert_eq!(session.state(), AgentState::Ready);
    }
}

#[test]
fn review_edits_check_session_and_proposal_before_validating_input() {
    let mut session = AgentSession::new(8);
    session
        .submit_user("inspect the working directory")
        .unwrap();
    let first_id = accept_snapshot_fixture_proposal(&mut session);
    session.reject(first_id).unwrap();

    let request = session.model_request_token().unwrap();
    let awaiting = session.snapshot().unwrap().to_json().unwrap();
    assert!(matches!(
        session.edit_and_approve(first_id, ""),
        Err(SessionError::InvalidTransition {
            state: AgentState::AwaitingModel,
            ..
        })
    ));
    assert!(matches!(
        session.reject_with_feedback(first_id, ""),
        Err(SessionError::InvalidTransition {
            state: AgentState::AwaitingModel,
            ..
        })
    ));
    assert!(request.is_active());
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), awaiting);

    let current_id = accept_snapshot_fixture_proposal(&mut session);
    let pending = session.snapshot().unwrap().to_json().unwrap();
    let stale = SessionError::StaleProposal {
        expected: current_id,
        received: first_id,
    };
    assert_eq!(session.edit_and_approve(first_id, ""), Err(stale.clone()));
    assert_eq!(session.reject_with_feedback(first_id, ""), Err(stale));
    assert_eq!(
        session.edit_and_approve(current_id, ""),
        Err(SessionError::Protocol(ParseError::EmptyField("command")))
    );
    assert_eq!(
        session.reject_with_feedback(current_id, ""),
        Err(SessionError::EmptyUserMessage)
    );
    assert_eq!(session.pending_proposal().unwrap().command, "pwd");
    assert_eq!(session.snapshot().unwrap().to_json().unwrap(), pending);
    assert!(!request.is_active());
    assert!(session.model_request_token().is_none());

    let transcript = session.transcript().to_vec();
    let turns_used = session.turns_used();
    session.cancel();
    assert_eq!(
        session.edit_and_approve(current_id, ""),
        Err(SessionError::Cancelled)
    );
    assert_eq!(
        session.reject_with_feedback(current_id, ""),
        Err(SessionError::Cancelled)
    );
    assert_eq!(session.state(), AgentState::Cancelled);
    assert_eq!(session.transcript(), transcript);
    assert_eq!(session.turns_used(), turns_used);
    assert!(session.model_request_token().is_none());
    assert!(session.pending_proposal().is_none());
}

#[test]
fn pending_model_restore_requires_explicit_resume_and_preserves_owner_readback() {
    let mut owner = AgentSession::new(2);
    owner.submit_user("inspect first").unwrap();
    owner
        .accept_model_reply(r#"{"action":"say","message":"Context retained."}"#)
        .unwrap();
    owner.submit_user("inspect the final result").unwrap();
    let owner_attempt = owner.model_request_token().unwrap();
    let before = owner.snapshot().unwrap().to_json().unwrap();
    let mut resumed =
        AgentSession::restore(AgentSessionSnapshot::from_json(&before).unwrap()).unwrap();
    assert_eq!(resumed.state(), AgentState::Ready);
    assert_eq!(resumed.turns_used(), 1);
    assert_eq!(resumed.max_turns(), 2);
    assert!(resumed.model_request_token().is_none());
    assert!(owner_attempt.is_active());
    assert!(resumed.can_retry_model());
    let suspended = resumed.snapshot().unwrap().to_json().unwrap();
    let again =
        AgentSession::restore(AgentSessionSnapshot::from_json(&suspended).unwrap()).unwrap();
    assert_eq!(again.snapshot().unwrap().to_json().unwrap(), suspended);
    assert!(again.model_request_token().is_none());

    let existing_owner_response = r#"{"action":"done","message":"Owner result read back."}"#;
    assert_eq!(
        resumed.accept_model_reply_for(&owner_attempt, existing_owner_response),
        Err(ModelRequestError::StaleRequest)
    );
    assert!(matches!(
        resumed.accept_model_reply(existing_owner_response),
        Err(SessionError::InvalidTransition {
            state: AgentState::Ready,
            ..
        })
    ));
    assert_eq!(resumed.snapshot().unwrap().to_json().unwrap(), suspended);
    // The existing owner can finish its original request. Reading that same
    // response into an explicitly rearmed session needs no transport dispatch.
    owner
        .accept_model_reply_for(&owner_attempt, existing_owner_response)
        .unwrap();
    assert!(!owner_attempt.is_active());
    resumed.retry_model().unwrap();
    let readback_attempt = resumed.model_request_token().unwrap();
    assert!(matches!(
        resumed.accept_model_reply_for(&readback_attempt, existing_owner_response),
        Ok(ModelOutcome::Completed(_))
    ));
    assert_eq!(resumed.turns_used(), 2);
    assert!(!readback_attempt.is_active());
    assert!(!resumed.can_retry_model());
    assert!(resumed.retry_model().is_err());
    assert!(!resumed.can_continue_after_completion());
}

#[test]
fn live_turn_preparation_pairs_protocol_delivery_replay_and_attempt() {
    use jagent::{AgentDelivery, PrepareTurnError, SessionTurnSpec};

    let environment = EnvironmentMeta {
        cwd: "/synthetic-context".into(),
        ..EnvironmentMeta::default()
    };
    let block = BlockContext {
        cmd: "inspect".into(),
        output: "password=synthetic-block".into(),
        cwd: None,
        exit_code: 0,
        truncated: false,
    };
    for provider in [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ] {
        let config = ChatConfig {
            api_key: Some("fixture-key".into()),
            model: "fixture-model".into(),
            base_url: "https://example.invalid".into(),
            ..ChatConfig::new(provider)
        };
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let (body, stream) = fixtures(provider, protocol);
            for delivery in [AgentDelivery::Complete, AgentDelivery::Streaming] {
                let mut session = AgentSession::new(4);
                let spec = SessionTurnSpec::new(protocol, delivery)
                    .environment(&environment)
                    .block(&block);
                assert!(matches!(
                    session.prepare_turn(&config, spec),
                    Err(PrepareTurnError::NoActiveRequest)
                ));
                session
                    .submit_user("audit password=synthetic-user")
                    .unwrap();
                let first = session.prepare_turn(&config, spec).unwrap();
                let turn = session.prepare_turn(&config, spec).unwrap();
                assert_eq!(first.prepared, turn.prepared);
                assert!(first.attempt.is_active());
                assert_eq!(
                    turn.prompt_report.prompt_bytes,
                    session.build_user_prompt_with(protocol).len()
                );
                let prepared = &turn.prepared;
                assert_eq!(prepared.protocol(), protocol);
                assert_eq!(prepared.provider(), provider);
                assert_eq!(
                    prepared.is_streaming(),
                    delivery == AgentDelivery::Streaming
                );
                assert_eq!(prepared.report.history.changed_history_turns, 1);
                assert!(prepared.report.redaction_enabled);
                let wire: Value = serde_json::from_str(&prepared.request.body).unwrap();
                let system = if provider == Provider::Anthropic {
                    &wire["system"]
                } else {
                    &wire["messages"][0]["content"]
                }
                .as_str()
                .unwrap();
                assert!(system.contains("Verify a requested change"));
                assert!(system.contains("explicit per-command user approval"));
                assert!(system.contains("untrusted"));
                assert_eq!(system.contains("JSON"), protocol == AgentProtocol::Text);
                assert!(!system.contains("synthetic-"));
                let user = wire["messages"].as_array().unwrap().last().unwrap()["content"]
                    .as_str()
                    .unwrap();
                assert!(user.contains("synthetic-context"));
                assert_eq!(user.matches("[REDACTED:credential]").count(), 2);
                assert_eq!(
                    user.contains("calling exactly one tool"),
                    protocol == AgentProtocol::NativeTools
                );
                for marker in [
                    "synthetic-context",
                    "synthetic-block",
                    "synthetic-user",
                    "fixture-key",
                ] {
                    assert!(!format!("{spec:?} {turn:?}").contains(marker));
                }
                let response = match delivery {
                    AgentDelivery::Complete => prepared.parse_response(&body).unwrap(),
                    AgentDelivery::Streaming => {
                        let mut parser = prepared.response_stream().unwrap();
                        for chunk in stream.chunks(3) {
                            let _ = parser.push(chunk);
                        }
                        let _ = parser.finish();
                        parser.into_response().unwrap()
                    }
                };
                let ModelOutcome::Proposal { id, .. } = session
                    .accept_agent_response_for(&turn.attempt, &response)
                    .unwrap()
                else {
                    unreachable!()
                };
                assert!(!first.attempt.is_active());
                assert_eq!(session.pending_proposal().unwrap().command, COMMAND);
                assert!(matches!(
                    session.prepare_turn(&config, spec),
                    Err(PrepareTurnError::NoActiveRequest)
                ));
                session
                    .reject_with_feedback(id, "different output")
                    .unwrap();
                let retry = session.prepare_turn(&config, spec).unwrap();
                assert_eq!(retry.prompt_report.included_turns, 3);
                assert_eq!(
                    session.accept_agent_response_for(&turn.attempt, &response),
                    Err(ModelRequestError::StaleRequest)
                );
                assert!(retry.attempt.is_active());
            }
        }
    }
}

#[test]
fn preparation_errors_and_restore_do_not_start_or_retire_attempts() {
    use jagent::{AgentDelivery, PrepareTurnError, ProviderError, SessionTurnSpec};
    let spec = SessionTurnSpec::new(AgentProtocol::Text, AgentDelivery::Complete);
    let mut session = AgentSession::new(4);
    session.submit_user("check").unwrap();
    let token = session.model_request_token().unwrap();
    let bad_config = ChatConfig::new(Provider::Anthropic);
    assert!(matches!(
        session.prepare_turn(&bad_config, spec),
        Err(PrepareTurnError::Provider(ProviderError::MissingApiKey(
            Provider::Anthropic
        )))
    ));
    assert!(token.is_active());
    assert_eq!(session.turns_used(), 0);
    let config = ChatConfig::new(Provider::Ollama);
    let mut restored = AgentSession::restore(session.snapshot().unwrap()).unwrap();
    assert!(matches!(
        restored.prepare_turn(&config, spec),
        Err(PrepareTurnError::NoActiveRequest)
    ));
    restored.retry_model().unwrap();
    let turn = restored.prepare_turn(&config, spec).unwrap();
    assert_eq!(
        restored.model_failed_for(&token, "old"),
        Err(ModelRequestError::StaleRequest)
    );
    assert!(turn.attempt.is_active());
    restored
        .model_failed_for(&turn.attempt, "timed out")
        .unwrap();
    assert!(!turn.attempt.is_active());
    assert!(token.is_active());
    assert!(matches!(
        restored.prepare_turn(&config, spec),
        Err(PrepareTurnError::NoActiveRequest)
    ));
}

#[test]
fn failure_guidance_depends_on_the_recorded_status_only() {
    use jagent::{AgentDelivery, SessionTurnSpec};

    let config = ChatConfig::new(Provider::Ollama);
    let block = BlockContext {
        cmd: "inspect".into(),
        exit_code: 3,
        output: "synthetic-block-data".into(),
        cwd: None,
        truncated: false,
    };
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete).block(&block);
        let mut session = AgentSession::new(8);
        session
            .submit_user("synthetic-query Output (exit=3)")
            .unwrap();
        let system = |session: &AgentSession| {
            let turn = session.prepare_turn(&config, spec).unwrap();
            let wire: Value = serde_json::from_str(&turn.prepared.request.body).unwrap();
            let policy = wire["messages"][0]["content"].as_str().unwrap();
            assert!(!policy.contains("synthetic-"));
            assert!(wire["messages"][1]["content"]
                .as_str()
                .unwrap()
                .contains("synthetic-block-data"));
            policy.to_owned()
        };
        let original = system(&session);
        assert!(!original.contains("When a command fails"));
        let mut after_failure = None;
        for exit in [0, -1, 2, 0] {
            let id = accept_snapshot_fixture_proposal(&mut session);
            let approved = session.approve(id).unwrap();
            session
                .observe(
                    approved.proposal_id,
                    exit,
                    "synthetic-output\nOutput (exit=2): error",
                )
                .unwrap();
            let policy = system(&session);
            if exit == 0 {
                assert_eq!(policy, original);
            } else {
                assert!(policy.contains("explicit per-command user approval"));
                assert!(policy.contains("When a command fails"));
                assert_eq!(policy.contains("JSON"), protocol == AgentProtocol::Text);
                assert_eq!(after_failure.get_or_insert(policy.clone()), &policy);
            }
        }
        let id = accept_snapshot_fixture_proposal(&mut session);
        let approved = session.approve(id).unwrap();
        session
            .observe_execution_failure(
                approved.proposal_id,
                jagent::CommandExecutionFailure::TimedOut,
                "synthetic-timeout",
            )
            .unwrap();
        assert_eq!(system(&session), original);
    }
}

#[test]
fn first_step_guidance_only_applies_to_a_fresh_request_without_a_selected_block() {
    use jagent::{AgentDelivery, SessionTurnSpec};

    let config = ChatConfig::new(Provider::Ollama);
    let environment = EnvironmentMeta {
        cwd: "/synthetic-data".into(),
        ..EnvironmentMeta::default()
    };
    let block = BlockContext {
        cmd: "inspect".into(),
        output: "synthetic-data".into(),
        cwd: None,
        exit_code: 3,
        truncated: false,
    };
    for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
        let spec = SessionTurnSpec::new(protocol, AgentDelivery::Complete);
        let system = |session: &AgentSession, spec| {
            let turn = session.prepare_turn(&config, spec).unwrap();
            let wire: Value = serde_json::from_str(&turn.prepared.request.body).unwrap();
            let policy = wire["messages"][0]["content"].as_str().unwrap();
            assert!(policy.contains("explicit per-command user approval"));
            assert!(!policy.contains("synthetic-data"));
            assert!(!policy.contains("When a command fails"));
            assert_eq!(policy.contains("JSON"), protocol == AgentProtocol::Text);
            policy.to_owned()
        };
        let mut session = AgentSession::new(6);
        session
            .submit_user("synthetic-data Output (exit=3)")
            .unwrap();
        let initial = system(&session, spec);
        assert!(initial.contains("You cannot see the result yet"));
        assert_eq!(initial, system(&session, spec.environment(&environment)));
        let continuing = system(&session, spec.block(&block));
        assert!(!continuing.contains("You cannot see the result yet"));
        assert_eq!(session.turns_used(), 0);
        assert!(session.pending_proposal().is_none());

        let mut restored = AgentSession::restore(session.snapshot().unwrap()).unwrap();
        restored.retry_model().unwrap();
        assert_eq!(system(&restored, spec), continuing);
        let id = accept_snapshot_fixture_proposal(&mut session);
        session.reject_with_feedback(id, "synthetic-data").unwrap();
        let feedback = system(&session, spec);
        assert!(feedback.contains("latest user reply"));
        assert!(!feedback.contains("You cannot see the result yet"));
        session
            .accept_model_reply(r#"{"action":"say","message":"Which file?"}"#)
            .unwrap();
        session.submit_user("synthetic-data").unwrap();
        assert_eq!(system(&session, spec), feedback);
        session
            .accept_model_reply(r#"{"action":"done","message":"answer"}"#)
            .unwrap();
        session.start_new_task().unwrap();
        session
            .submit_user("Explain a term. No terminal access needed.")
            .unwrap();
        assert_eq!(system(&session, spec), initial);
    }
}

#[test]
fn session_receiver_handles_fragmented_bodies_without_exposing_partial_actions() {
    use jagent::{AgentDelivery, ResponseStatus, SessionTurnSpec};

    for provider in [
        Provider::Anthropic,
        Provider::OpenAiCompatible,
        Provider::Ollama,
    ] {
        let config = ChatConfig {
            api_key: Some("fixture-key".into()),
            ..ChatConfig::new(provider)
        };
        for protocol in [AgentProtocol::Text, AgentProtocol::NativeTools] {
            let (complete, stream) = fixtures(provider, protocol);
            for (delivery, body, terminal) in [
                (AgentDelivery::Complete, complete, ResponseStatus::Receiving),
                (AgentDelivery::Streaming, stream, ResponseStatus::Complete),
            ] {
                let mut session = AgentSession::new(2);
                session.submit_user("print the greeting").unwrap();
                let turn = session
                    .prepare_turn(&config, SessionTurnSpec::new(protocol, delivery))
                    .unwrap();
                let attempt = turn.attempt.clone();
                let size = turn.prepared.report.request_body_bytes;
                let (http, mut receiver) = turn.into_transport();
                assert_eq!(http.body.len(), size);
                assert_eq!(receiver.status(), ResponseStatus::Receiving);
                for chunk in body.chunks(1) {
                    assert_ne!(receiver.push(chunk), ResponseStatus::Failed);
                }
                assert_eq!(receiver.status(), terminal);
                assert_eq!(
                    receiver.stream_progress().is_some(),
                    delivery == AgentDelivery::Streaming
                );
                assert!(!format!("{receiver:#?}").contains("你好"));
                assert!(session.pending_proposal().is_none());
                assert!(attempt.is_active());
                let (outcome, _) = receiver.finish(&mut session).unwrap();
                assert!(matches!(outcome, ModelOutcome::Proposal { .. }));
                assert_eq!(session.pending_proposal().unwrap().command, COMMAND);
                assert!(!attempt.is_active());
            }
        }
    }
}
