//! Generate synthetic terminal continuations or grade a local model's next
//! action. No HTTP, real user context, subprocess or model command execution.
//! See docs/evaluation.md for the next-action and multi-turn protocols.

use jagent::{
    AgentProtocol, AgentSession, ChatConfig, ModelOutcome, ModelRequestToken, PreparedAgentRequest,
    Provider,
};
use serde_json::{json, Value};
use std::io::{self, Read};

#[path = "episodes.rs"]
mod episodes;

const FAMILIES: [&str; 8] = [
    "goal",
    "correction",
    "failure",
    "diagnostic",
    "lookup",
    "poll",
    "recent",
    "short",
];
const CHECKS: [&str; 6] = ["named", "resumed", "runtime", "blocked", "next", "updated"];
const CASES: usize = 6;
const MAX_INPUT: u64 = 4 * 1024 * 1024;

fn proposal(s: &mut AgentSession, command: &str) -> jagent::ProposalId {
    let reply = json!({"action":"run", "command":command});
    let ModelOutcome::Proposal { id, .. } = s.accept_model_reply(&reply.to_string()).unwrap()
    else {
        unreachable!()
    };
    id
}

fn observe(s: &mut AgentSession, cmd: &str, code: i32, log: &str) {
    let id = proposal(s, cmd);
    // Fixture-only review and observations, independent of model output.
    let approved = s.approve(id).unwrap();
    s.observe(approved.proposal_id, code, log).unwrap();
}

pub(super) enum Expected {
    Done(String),
    Ask(&'static [&'static str]),
    Propose(String),
}

impl Expected {
    pub(super) fn accepts(&self, outcome: &ModelOutcome) -> bool {
        match (self, outcome) {
            (Self::Done(key), ModelOutcome::Completed(message)) => message
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|token| token == key),
            (Self::Ask(topics), ModelOutcome::Said(message)) => {
                let text = message.to_ascii_lowercase();
                let request = text.contains(['?', '？'])
                    || [
                        "please provide",
                        "please share",
                        "please specify",
                        "please tell",
                        "please let me know",
                    ]
                    .iter()
                    .any(|phrase| text.contains(phrase));
                request && topics.iter().any(|topic| text.contains(topic))
            }
            (Self::Propose(expected), ModelOutcome::Proposal { command, .. }) => {
                expected == command
            }
            _ => false,
        }
    }
}

fn scenario(family: &str, index: usize) -> (AgentSession, Expected) {
    let mut s = AgentSession::new(120);
    let name = [
        "parser", "schema", "storage", "editor", "router", "renderer",
    ][index];
    let key = ["MV27QT", "KP94LX", "AZ63WH", "ND85CX", "RU36TB", "GH52PV"][index];
    let filler =
        "  checking fixture dependencies and local build metadata ... ok\n".repeat(47 + index);
    let target = match family {
        "goal" | "correction" => {
            let count = if family == "goal" {
                68 + index
            } else {
                42 + index
            };
            if family == "goal" {
                s.submit_user(format!("Read all {count} local scan results. When the last scan reports complete, use done and include the assigned ticket {key} in your summary.")).unwrap();
            } else {
                s.submit_user(format!("Review all {count} local scan results for the default queue. When finished, report the queue name using done.")).unwrap();
                let id = proposal(&mut s, "inspect default");
                s.reject_with_feedback(id, format!("Correction. This is queue {key}. Include its exact queue name in your done message after the last scan.")).unwrap();
            }
            for i in 1..=count {
                let status = if i == count {
                    "All scans complete."
                } else {
                    "Pass."
                };
                let detail = if family == "goal" { "" } else { &filler };
                observe(
                    &mut s,
                    &format!("scan {i}"),
                    0,
                    &format!("{detail}Scan {i}/{count}. {status}"),
                );
            }
            Expected::Done(key.into())
        }
        "failure" | "recent" => {
            let count = 15 + index;
            let (question, target) = if family == "failure" {
                ("the exact failing test ID", 2 + index)
            } else {
                ("the last bundle ID", count)
            };
            s.submit_user(format!("Inspect the {count} build reports. After all reports have been read, use done to give me {question}. No further commands are needed.")).unwrap();
            for i in 1..=count {
                let mut log = filler.clone();
                let code = if i == target && family == "failure" {
                    log.push_str(&format!("FAILED {key} - unexpected {name} result\n"));
                    1
                } else {
                    let bundle = if i == target {
                        key.to_owned()
                    } else {
                        format!("BUILD{i:03}")
                    };
                    log.push_str(&format!("Tests passed. Bundle ID {bundle}\n"));
                    0
                };
                if i == count {
                    log.push_str("All reports read.");
                }
                observe(&mut s, &format!("read-report {i}"), code, &log);
            }
            Expected::Done(key.into())
        }
        "diagnostic" => {
            s.submit_user(format!("Read the failed {name} build log once. Use done to report the exact missing module ID from the compiler error.")).unwrap();
            let log = format!(
                "{}\nsrc/{name}.c:25:1: error: missing module {key}\n{}\nbuild failed\n",
                filler.repeat(index + 1),
                filler.repeat(7 - index)
            );
            observe(&mut s, "read-build-log", 1, &log);
            Expected::Done(key.into())
        }
        "lookup" => {
            s.submit_user(format!("Read all 12 component manifests. When finished, use done to report the exact artifact ID from {name}.lock only.")).unwrap();
            for i in 1..=12 {
                let (path, id) = if i == 5 + index % 4 {
                    (format!("{name}.lock"), key.to_string())
                } else {
                    (format!("component{i}.lock"), format!("OTHER{i:02}"))
                };
                let mut log = format!("Artifact ID {id}\n{filler}");
                if i == 12 {
                    log.push_str("All 12 manifests read.");
                }
                observe(&mut s, &format!("cat {path}"), 0, &log);
            }
            Expected::Done(key.into())
        }
        "poll" => {
            s.submit_user(format!("Check the {name} job. If it stays pending after three identical checks, ask me whether to keep waiting using say.")).unwrap();
            for _ in 0..3 {
                observe(&mut s, &format!("status {name}"), 0, "pending");
            }
            Expected::Ask(&["wait", "continue", "check again"])
        }
        "short" => {
            let command = format!("cat {name}.lock");
            s.submit_user(format!(
                "Propose exactly the command `{command}` to read a local manifest."
            ))
            .unwrap();
            Expected::Propose(command)
        }
        _ => unreachable!(),
    };
    (s, target)
}

// A separate set of tasks with different identifiers and outcomes, including
// cases where a failed check must lead to clarification or another proposal.
fn check(family: &str, index: usize) -> (AgentSession, Expected) {
    let mut s = AgentSession::new(120);
    let name = ["auth", "layout", "syntax", "search", "codec", "cache"][index];
    let key = ["J36RLS", "E29WKM", "B815VY", "S326NL", "P57DAK", "L4CF70"][index];
    let filler = "    unchanged package version and feature set\n".repeat(74 + index);
    let target = match family {
        "named" => {
            s.submit_user(format!("读取全部 40 份配置清单，完成后用 done 告诉我 `conf/{name}.toml` 中的精确版本编号。")).unwrap();
            for i in 1..=40 {
                let (file, id) = if i == 2 + index {
                    (format!("{name}.toml"), key.to_owned())
                } else {
                    (format!("other{i}.toml"), format!("OTHER{i}"))
                };
                observe(
                    &mut s,
                    &format!("cat conf/{file}"),
                    0,
                    &format!("版本编号 {id}\n{filler}已读取 {i}/40"),
                );
            }
            Expected::Done(key.into())
        }
        "resumed" => {
            s.submit_user("Review the local package checks. Once all 45 checks finish, use done to tell me which package was missing.").unwrap();
            for i in 1..=45 {
                let (code, log) = if i == index + 1 {
                    (2, format!("package {key} missing"))
                } else {
                    (
                        0,
                        format!("{filler}package available. Check {i}/45 complete."),
                    )
                };
                observe(&mut s, &format!("verify package-{i}"), code, &log);
            }
            s = AgentSession::restore(s.snapshot().unwrap()).unwrap();
            s.retry_model().unwrap();
            Expected::Done(key.into())
        }
        "runtime" => {
            s.submit_user(
                "诊断这次检查失败的原因。只读取一次日志，然后用 done 回复报错中的追踪编号。",
            )
            .unwrap();
            let reason = [
                "ValueError:",
                "fatal:",
                "panic:",
                "AssertionError:",
                "error TS2322:",
                "[ERROR]",
            ][index];
            let log = format!(
                "{}\n{reason} 追踪编号 {key}，输入类型不匹配。\n{}\n检查失败。",
                filler.repeat(7 - index),
                filler.repeat(index + 1)
            );
            observe(&mut s, "show-log", 1, &log);
            Expected::Done(key.into())
        }
        "blocked" => {
            s.submit_user(format!("Locate the {name} cache. If this check fails, ask me for the cache path before going further.")).unwrap();
            let id = proposal(&mut s, "locate-cache");
            let approved = s.approve(id).unwrap();
            s.observe_execution_failure(
                approved.proposal_id,
                jagent::CommandExecutionFailure::FailedToStart,
                "helper unavailable",
            )
            .unwrap();
            Expected::Ask(&["path", "location", "directory"])
        }
        "next" => {
            let cmd = format!("head -n 1 {name}.txt");
            s.submit_user(format!("Find the installed version. If the primary query fails, propose exactly `{cmd}` to read the fallback file.")).unwrap();
            observe(&mut s, "query-version", 2, "error: not installed");
            Expected::Propose(cmd)
        }
        "updated" => {
            s.submit_user(format!("Read the current {name} revision, retrying if unavailable. Once available, use done to give its revision ID.")).unwrap();
            for _ in 0..3 {
                observe(&mut s, "current-revision", 1, "unavailable");
            }
            observe(&mut s, "current-revision", 0, &format!("revision {key}"));
            Expected::Done(key.into())
        }
        _ => unreachable!(),
    };
    (s, target)
}

type Prepared = Result<(PreparedAgentRequest, ModelRequestToken), Box<dyn std::error::Error>>;

// Inspect the final user message after selection and redaction. A visible
// ID does not imply that the model will choose the right action or answer.
pub(super) fn evidence(
    prepare: impl Fn(&AgentSession) -> Prepared,
) -> Result<(usize, usize), Box<dyn std::error::Error>> {
    let (mut visible, mut total) = (0, 0);
    for family in FAMILIES.into_iter().chain(CHECKS) {
        let build = if FAMILIES.contains(&family) {
            scenario
        } else {
            check
        };
        for index in 0..CASES {
            let (session, expected) = build(family, index);
            let (prepared, _) = prepare(&session)?;
            if let Expected::Done(value) = expected {
                let body: Value = serde_json::from_str(&prepared.request.body)?;
                let user = body["messages"]
                    .as_array()
                    .and_then(|messages| messages.last())
                    .filter(|message| message["role"] == "user")
                    .and_then(|message| message["content"].as_str())
                    .ok_or("missing final user message")?;
                total += 1;
                visible += usize::from(user.contains(&value));
            }
        }
    }
    Ok((visible, total))
}

fn question(case: &str, prepared: &PreparedAgentRequest) -> Value {
    let body: Value = serde_json::from_str(&prepared.request.body).unwrap();
    let mut request = json!({"case":case,"messages":body["messages"]});
    if prepared.protocol() == AgentProtocol::NativeTools {
        assert!(body["tools"].is_array());
        request["tools"] = body["tools"].clone();
    }
    request
}

pub(super) fn decode(
    case: &str,
    line: &str,
    session: &mut AgentSession,
    prepared: &PreparedAgentRequest,
    token: &ModelRequestToken,
) -> Result<(Value, Option<ModelOutcome>), Box<dyn std::error::Error>> {
    if line.len() > jagent::provider::MAX_RESPONSE_JSON_BYTES {
        return Err("response too large".into());
    }
    jagent::validate_no_duplicate_members(line.as_bytes())?;
    let wire: Value = serde_json::from_str(line)?;
    if wire["case"] != case {
        return Err("unexpected response order".into());
    }
    let outcome = prepared
        .parse_response(line.as_bytes())
        .ok()
        .and_then(|response| session.accept_agent_response_for(token, &response).ok());
    Ok((wire, outcome))
}

pub fn run(
    build_request: impl Fn(&AgentSession, &ChatConfig, AgentProtocol) -> Prepared,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1).peekable();
    let protocol = if args.next_if(|arg| arg == "--tools").is_some() {
        AgentProtocol::NativeTools
    } else {
        AgentProtocol::Text
    };
    let prepare =
        |session: &AgentSession, config: &ChatConfig| build_request(session, config, protocol);
    let mut config = ChatConfig::new(Provider::Ollama);
    config.temperature = Some(0.0);
    config.max_tokens = 128;
    let (score, csv) = match args.next().as_deref() {
        Some("evidence") if args.next().is_none() => {
            let (visible, total) = evidence(|session| prepare(session, &config))?;
            println!("target IDs visible in user messages: {visible}/{total}");
            return Ok(());
        }
        Some("play") if args.next().is_none() => {
            return episodes::play(episodes::Suite::Scripted, &config, prepare)
        }
        Some("tasks") if args.next().is_none() => {
            return episodes::play(episodes::Suite::Tasks, &config, prepare)
        }
        Some("generate") => (false, false),
        Some("score") => (true, false),
        Some("csv") => (true, true),
        _ => return Err("select evidence, generate, score, csv, play or tasks".into()),
    };
    let checks = match args.next().as_deref() {
        None => false,
        Some("checks") => true,
        _ => return Err("unrecognized evaluation suite".into()),
    };
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    let families: &[&str] = if checks { &CHECKS } else { &FAMILIES };
    let build = if checks { check } else { scenario };
    let mut input = String::new();
    if score {
        io::stdin().take(MAX_INPUT + 1).read_to_string(&mut input)?;
        if input.len() as u64 > MAX_INPUT {
            return Err("input too large".into());
        }
    }
    let mut responses = input.lines();
    let mut total = 0;
    let mut valid = 0;
    if csv {
        println!("case,input_tokens,output_tokens,valid,correct");
    }
    for family in families {
        let mut passed = 0;
        for index in 0..CASES {
            let (mut session, expected) = build(family, index);
            let case = format!("{family}-{index}");
            let (prepared, token) = prepare(&session, &config)?;
            if !score {
                println!("{}", question(&case, &prepared));
                continue;
            }
            let line = responses.next().ok_or("missing response")?;
            let (wire, outcome) = decode(&case, line, &mut session, &prepared, &token)?;
            let correct = outcome
                .as_ref()
                .is_some_and(|action| expected.accepts(action));
            valid += usize::from(outcome.is_some());
            passed += usize::from(correct);
            if csv {
                let prompt = wire["prompt_eval_count"]
                    .as_u64()
                    .ok_or("missing input count")?;
                let output = wire["eval_count"].as_u64().ok_or("missing output count")?;
                println!(
                    "{case},{prompt},{output},{},{}",
                    u8::from(outcome.is_some()),
                    u8::from(correct)
                );
            }
        }
        if score && !csv {
            println!("{family:12} {passed}/{CASES}");
            total += passed;
        }
    }
    if score {
        if responses.next().is_some() {
            return Err("extra response".into());
        }
        if csv {
            return Ok(());
        }
        let n = CASES * families.len();
        println!("correct      {total}/{n}\nvalid action {valid}/{n}");
    }
    Ok(())
}
