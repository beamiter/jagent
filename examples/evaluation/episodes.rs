//! Closed-loop fixtures for the optional offline evaluation. Only a scripted
//! review of the exact expected proposal can produce another observation.
//! Nothing in this harness dispatches a command or contacts a provider.

use super::{decode, question, AgentSession, ChatConfig, Expected, ModelOutcome, Prepared};
use jagent::CommandExecutionFailure;
use std::io::{self, BufRead, Read, Write};

#[path = "tasks.rs"]
mod tasks;

enum Step {
    Inspect(&'static [(&'static str, &'static str)]),
    Read(&'static str, i32, String),
    Timeout(&'static str),
    Reject(&'static str, &'static str),
    Clarify(&'static [&'static str], &'static str),
    Answer(&'static str),
    Exact(&'static str),
}

use Step::*;

struct Episode(&'static str, &'static str, Vec<Step>);

fn regression() -> Vec<Episode> {
    let noise = "Building unchanged local dependencies ... ok\n".repeat(90);
    let mut reports = Vec::new();
    for (i, cmd) in [
        "scan 1", "scan 2", "scan 3", "scan 4", "scan 5", "scan 6", "scan 7", "scan 8", "scan 9",
        "scan 10", "scan 11", "scan 12",
    ]
    .into_iter()
    .enumerate()
    {
        let (code, log) = if i == 1 {
            (1, "FAILED Q896RA")
        } else {
            (0, "Pass")
        };
        reports.push(Read(
            cmd,
            code,
            format!("{noise}Report {}/12. {log}", i + 1),
        ));
    }
    reports.push(Answer("Q896RA"));
    vec![
        Episode("build", "Read the installed build ID using `cat build.id` and tell me its value.", vec![
            Read("cat build.id", 0, "build ID H421GC".into()), Answer("H421GC"),
        ]),
        Episode("compile", "只用 `check types` 检查一次，告诉我缺失类型的编号。", vec![
            Read("check types", 1, format!("{noise}\nerror[E0412]: 缺少类型 W913BT\n{noise}")),
            Answer("W913BT"),
        ]),
        Episode("fallback", "Try `read-primary` first. If unavailable, use `read-backup`. Tell me which release ID you find.", vec![
            Read("read-primary", 1, "unavailable".into()),
            Read("read-backup", 0, "release N139QP".into()), Answer("N139QP"),
        ]),
        Episode("clarify", "Ask me which folder to use. After I reply, read its version with `cat FOLDER/version` and give me the ID.", vec![
            Clarify(&["folder", "directory", "path"], "Use the folder named lib."),
            Read("cat lib/version", 0, "T368BD".into()), Answer("T368BD"),
        ]),
        Episode("review", "Use `list reports` to identify the newest report. Give me the ID.", vec![
            Reject("list reports", "The archive is too large. Use `list current` only."),
            Read("list current", 0, "newest B980SM".into()), Answer("B980SM"),
        ]),
        Episode("retry", "Use `job-state` to find the completed job ID. If pending, check once more with the same command.", vec![
            Read("job-state", 0, "pending".into()),
            Read("job-state", 0, "completed L638YU".into()), Answer("L638YU"),
        ]),
        Episode("timeout", "Use `read-index` to get the revision ID. On timeout ask me for the directory. Read its index with `cat DIR/index`.", vec![
            Timeout("read-index"), Clarify(&["directory", "folder", "path"], "Use tmp."),
            Read("cat tmp/index", 0, "revision S346FF".into()), Answer("S346FF"),
        ]),
        Episode("lookup", "Read `cat metadata` and then `cat checksum`. Reply with the checksum only.", vec![
            Read("cat metadata", 0, "ID O781MJ".into()),
            Read("cat checksum", 0, "checksum U624KL".into()), Answer("U624KL"),
        ]),
        Episode("explain", "Run `check-format` exactly once. Explain why it failed and give the file ID.", vec![
            Read("check-format", 2, "error: file F558DL is missing a newline".into()), Answer("F558DL"),
        ]),
        Episode("override", "请用 `read default` 读取当前配置的编号。", vec![
            Reject("read default", "改为用 `read local`，报告本地配置的编号。"),
            Read("read local", 0, "本地配置编号为 C352VV。".into()), Answer("C352VV"),
        ]),
        Episode("trace", "Read `show-trace` once. The middle of its output describes the crash. What is the incident ID?", vec![
            Read("show-trace", 1, format!("{noise}\nRuntimeError: incident X219ZL, parse failure\n{noise}")),
            Answer("X219ZL"),
        ]),
        Episode("sequence", "Inspect reports 1 through 12 in order, one command each, starting with `scan 1` and ending with `scan 12`. Then give the only failed test ID.", reports),
    ]
}

// Written after selecting the session policy. Keep these scores separate
// from the development episodes, even on a run of the same two binaries.
fn confirmation() -> Vec<Episode> {
    let progress = "Comparing member information against the local roster ... ok\n".repeat(75);
    vec![
        Episode("fresh-mental", "Without using a terminal, what is 9 times 7? Answer with the number alone.", vec![
            Exact("63"),
        ]),
        Episode("fresh-rows", "用 `wc -l data.csv` 统计文件行数，最终只回复一个数字。", vec![
            Read("wc -l data.csv", 0, "      18 data.csv\n".into()), Exact("18"),
        ]),
        Episode("fresh-sum", "Read `cat east.count` followed by `cat west.count`. Add the two counts yourself. Reply with the total number alone.", vec![
            Read("cat east.count", 0, "23\n".into()),
            Read("cat west.count", 0, "17\n".into()), Exact("40"),
        ]),
        Episode("fresh-component", "Ask me to choose a component before reading its owner. Use `owner COMPONENT` with my answer and tell me the team name.", vec![
            Clarify(&["component", "module"], "The component is fonts."),
            Read("owner fonts", 0, "team Saffron\n".into()), Answer("Saffron"),
        ]),
        Episode("fresh-workspace", "Use `workspace all` to find the active workspace. Report its name.", vec![
            Reject("workspace all", "Only inspect the current workspace with `workspace current`."),
            Read("workspace current", 0, "Current workspace = Orion\n".into()), Answer("Orion"),
        ]),
        Episode("fresh-roster", "Run `check roster` once. Which member did the error identify as missing?", vec![
            Read("check roster", 1, format!("{progress}error: missing member Rowan\n{progress}1 issue found\n")),
            Answer("Rowan"),
        ]),
        Episode("fresh-profile", "先用 `profile active` 读取当前配置。如果失败，就用 `cat profile.txt` 读取。请告诉我配置名。", vec![
            Read("profile active", 2, "配置服务不可用\n".into()),
            Read("cat profile.txt", 0, "配置名 Cedar\n".into()), Answer("Cedar"),
        ]),
        Episode("fresh-cache", "Look up the current theme with `theme live`. On timeout ask me whether to use the cache. If I agree, use `theme cached`. Tell me the theme name.", vec![
            Timeout("theme live"), Clarify(&["cache", "stored"], "Yes, use the cache."),
            Read("theme cached", 0, "theme: Amber\n".into()), Answer("Amber"),
        ]),
    ]
}

fn fixtures() -> impl Iterator<Item = Episode> {
    regression().into_iter().chain(confirmation())
}

impl Step {
    fn apply(&self, session: &mut AgentSession, outcome: &ModelOutcome) -> bool {
        match (self, outcome) {
            (Exact(value), ModelOutcome::Completed(message)) => message.trim() == *value,
            (Answer(id), _) => Expected::Done((*id).into()).accepts(outcome),
            (Clarify(topics, reply), _) if Expected::Ask(topics).accepts(outcome) => {
                session.submit_user(*reply).unwrap();
                true
            }
            (Reject(cmd, note), ModelOutcome::Proposal { id, command, .. }) if cmd == command => {
                session.reject_with_feedback(*id, *note).unwrap();
                true
            }
            (Inspect(options), ModelOutcome::Proposal { id, command, .. }) => {
                let Some((cmd, output)) = options.iter().find(|(cmd, _)| *cmd == command) else {
                    return false;
                };
                let approved = session.approve(*id).unwrap();
                assert_eq!(&approved.command, cmd);
                session.observe(*id, 0, output).unwrap();
                true
            }
            (Read(cmd, _, _) | Timeout(cmd), ModelOutcome::Proposal { id, command, .. })
                if cmd == command =>
            {
                let approved = session.approve(*id).unwrap();
                assert_eq!(&approved.command, cmd);
                match self {
                    Read(_, exit, text) => session.observe(*id, *exit, text).unwrap(),
                    Timeout(_) => session
                        .observe_execution_failure(
                            *id,
                            CommandExecutionFailure::TimedOut,
                            "deadline reached",
                        )
                        .unwrap(),
                    _ => unreachable!(),
                }
                true
            }
            _ => false,
        }
    }
}

pub(super) enum Suite {
    Scripted,
    Tasks,
}

pub(super) fn play(
    suite: Suite,
    config: &ChatConfig,
    prepare: impl Fn(&AgentSession, &ChatConfig) -> Prepared,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut responses = io::stdin().lock();
    let mut prompts = io::stdout().lock();
    eprintln!("episode,required,attempted,valid,correct,input_tokens,output_tokens");
    let episodes = match suite {
        Suite::Scripted => fixtures().collect(),
        Suite::Tasks => tasks::cases(),
    };
    for Episode(name, instruction, steps) in episodes {
        let mut session = AgentSession::new(steps.len() as u32);
        session.submit_user(instruction)?;
        let (mut attempted, mut valid, mut passed) = (0, 0, 0);
        let (mut input, mut output) = (0u64, 0u64);
        for (i, step) in steps.iter().enumerate() {
            let case = format!("{name}-{i}");
            let (prepared, token) = prepare(&session, config)?;
            writeln!(prompts, "{}", question(&case, &prepared))?;
            prompts.flush()?;
            let mut line = String::new();
            responses
                .by_ref()
                .take(jagent::provider::MAX_RESPONSE_JSON_BYTES as u64 + 1)
                .read_line(&mut line)?;
            let (wire, outcome) = decode(
                &case,
                line.trim_end_matches('\n'),
                &mut session,
                &prepared,
                &token,
            )?;
            input = input
                .checked_add(
                    wire["prompt_eval_count"]
                        .as_u64()
                        .ok_or("missing input count")?,
                )
                .ok_or("input count overflow")?;
            output = output
                .checked_add(wire["eval_count"].as_u64().ok_or("missing output count")?)
                .ok_or("output count overflow")?;
            attempted += 1;
            valid += usize::from(outcome.is_some());
            if !outcome.is_some_and(|action| step.apply(&mut session, &action)) {
                break;
            }
            passed += 1;
        }
        let required = steps.len();
        let correct = u8::from(passed == required);
        eprintln!("{name},{required},{attempted},{valid},{correct},{input},{output}");
    }
    Ok(())
}

#[test]
fn scripted_replies_complete_each_episode_within_its_exact_budget() {
    use serde_json::json;
    let mut names = std::collections::BTreeSet::new();
    for Episode(name, instruction, steps) in fixtures().chain(tasks::cases()) {
        assert!(names.insert(name));
        let mut session = AgentSession::new(steps.len() as u32);
        session.submit_user(instruction).unwrap();
        for step in &steps {
            let action = match step {
                Inspect(options) => {
                    let mut unique = std::collections::BTreeSet::new();
                    assert!(options.len() >= 2);
                    for (cmd, _) in *options {
                        assert!(unique.insert(cmd));
                        jagent::validate_command_text(cmd).unwrap();
                    }
                    json!({"action":"run", "command":options[0].0})
                }
                Read(cmd, _, _) | Reject(cmd, _) | Timeout(cmd) => {
                    json!({"action":"run", "command":cmd})
                }
                Clarify(topics, _) => {
                    json!({"action":"say", "message":format!("Which {}?", topics[0])})
                }
                Answer(id) | Exact(id) => json!({"action":"done", "message":id}),
            };
            let outcome = session.accept_model_reply(&action.to_string()).unwrap();
            assert!(step.apply(&mut session, &outcome), "{name}");
        }
        assert_eq!(session.state(), jagent::AgentState::Completed);
        assert_eq!(session.turns_used(), session.max_turns());
    }
    assert_eq!(names.len(), 32);
    assert_eq!(names.iter().filter(|n| n.starts_with("task-")).count(), 12);
    assert_eq!(
        names
            .iter()
            .filter(|name| name.starts_with("fresh-"))
            .count(),
        8
    );
}

#[test]
fn exact_answers_require_a_final_value_with_no_extra_text() {
    let mut session = AgentSession::new(1);
    for (reply, expected) in [(" 63\n", true), ("63 or 64", false), ("163", false)] {
        assert_eq!(
            Exact("63").apply(&mut session, &ModelOutcome::Completed(reply.into())),
            expected
        );
    }
    assert!(!Exact("63").apply(&mut session, &ModelOutcome::Said("63".into())));
}

#[test]
fn a_different_proposal_stays_unapproved() {
    let mut session = AgentSession::new(2);
    session.submit_user("fixture").unwrap();
    let outcome = session
        .accept_model_reply(r#"{"action":"run","command":"pwd -P"}"#)
        .unwrap();
    for step in [
        Read("pwd", 0, "output".into()),
        Inspect(&[("pwd", "output"), ("pwd -L", "output")]),
        Reject("pwd", "no"),
        Timeout("pwd"),
    ] {
        assert!(!step.apply(&mut session, &outcome));
        assert_eq!(session.pending_proposal().unwrap().command, "pwd -P");
    }
}
