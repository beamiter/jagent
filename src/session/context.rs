//! Choose whole transcript units for retention. Both live and persisted history
//! must still be valid inputs to the version-1 session lifecycle validator.

use super::{
    append_prompt_entry, append_prompt_turns, is_bound_transcript_pair, prompt_unit_start,
    ActionLayout, AgentProtocol, AgentSession, PrepareTurnError, ProposalStatus, Repetition, Turn,
    MAX_SESSION_REPLAY_BYTES, MAX_STORED_TRANSCRIPT_ENTRIES, NATIVE_PROMPT_CLOSING,
    PROMPT_HISTORY_OMITTED, PROMPT_SEPARATOR, STORED_HISTORY_OMITTED, TEXT_PROMPT_CLOSING,
};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::ops::Range;

/// Start indices of complete units in the current request. A correction starts
/// at the rejected proposal. A standalone user instruction ends the search so
/// that an old task's failure cannot displace the new task's evidence.
#[derive(Default)]
struct Anchors {
    exchange: Option<Range<usize>>,
    instruction: Option<usize>,
    correction: Option<usize>,
    result: Option<usize>,
    failure: Option<usize>,
}

impl Anchors {
    fn find(turns: &[Turn]) -> Self {
        let mut anchors = Self::default();
        let mut end = turns.len();
        while end > 0 {
            let start = prompt_unit_start(&turns[..end]);
            match &turns[start..end] {
                [Turn::User(_)] => {
                    anchors.instruction = Some(start);
                    anchors.exchange = preceding_exchange(&turns[..start]);
                    break;
                }
                [_, Turn::User(_)] => {
                    anchors.correction.get_or_insert(start);
                }
                [Turn::AssistantProposed {
                    status: ProposalStatus::Approved,
                    ..
                }, outcome] => {
                    anchors.result.get_or_insert(start);
                    // The unit boundary establishes provenance even for an
                    // execution diagnostic with no normal exit status.
                    if !matches!(outcome, Turn::Observation { exit_code: 0, .. }) {
                        anchors.failure.get_or_insert(start);
                    }
                }
                _ => {}
            }
            end = start;
        }
        anchors
    }

    // Reserve the newest user text first. A large rejected proposal must
    // never displace its feedback or a later approved result. A retry or
    // restore diagnostic can also follow the latest result. Count each
    // entry once, both when sizing a caller's budget and during selection.
    fn required_units(&self, turns: &[Turn]) -> impl Iterator<Item = Range<usize>> {
        let user = self.correction.map(|i| i + 1).or(self.instruction);
        let last = turns
            .len()
            .checked_sub(1)
            .filter(|&i| Some(i) != user)
            .map(|_| prompt_unit_start(turns));
        [
            user.map(|i| i..i + 1),
            last.map(|i| unit_at(turns, i)),
            self.result.filter(|&i| Some(i) != last).map(|i| i..i + 2),
        ]
        .into_iter()
        .flatten()
    }
}

// A user's short reply can be meaningless without the preceding request and
// the assistant's question. Keep one direct exchange up to the cost of a
// single observation. Version 1 stores say and done alike. Use the structure
// alone, without classifying the assistant's words or pinning earlier results.
fn preceding_exchange(prefix: &[Turn]) -> Option<Range<usize>> {
    let start = prefix.len()
        - match prefix {
            [.., Turn::User(_), Turn::AssistantSay(_)] => 2,
            [.., Turn::User(_), Turn::AssistantThought(_), Turn::AssistantSay(_)] => 3,
            _ => return None,
        };
    if prompt_unit_start(&prefix[..=start]) != start {
        return None; // A rejected proposal and its feedback stay together.
    }
    let bytes = prefix[start..].iter().map(Turn::prompt_len).sum::<usize>();
    (bytes <= super::MAX_OBSERVATION_BYTES).then_some(start..prefix.len())
}

fn terms(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-' | '.' | '/'))
        .map(|term| term.trim_end_matches('.'))
        .filter(|term| (4..=256).contains(&term.len()) && term.chars().any(char::is_alphanumeric))
}

// User prose can touch a filename directly, as in “比较a.toml和b.toml”.
// Keep whole Unicode names first. Only add plausible filenames from mixed
// words, and never split a command (a partial command path is not a match).
fn user_terms(text: &str) -> impl Iterator<Item = &str> {
    let mixed = if text.is_ascii() { "" } else { text };
    let filenames = terms(mixed)
        .filter(|word| !word.is_ascii())
        .flat_map(|word| word.split(|c| matches!(c, '\u{4e00}'..='\u{9fff}')))
        .filter(|part| {
            part.len() >= 4
                && part.is_ascii()
                && part.starts_with(|c: char| c.is_ascii_alphanumeric())
                && part.ends_with(|c: char| c.is_ascii_alphanumeric())
                && part.contains('.')
        });
    terms(text).chain(filenames).take(64)
}

#[derive(Default)]
struct Mention {
    priority: usize,
    count: usize,
    latest: usize,
}

fn user_mentions<'a>(turns: &'a [Turn], anchors: &Anchors) -> BTreeMap<&'a str, Mention> {
    let mut mentions = BTreeMap::new();
    if anchors.result.is_none() {
        return mentions;
    }
    for (priority, index) in [
        anchors.exchange.as_ref().map(|range| range.start),
        anchors.instruction,
        anchors.correction.map(|i| i + 1),
    ]
    .into_iter()
    .enumerate()
    {
        let Some(index) = index else { continue };
        if let Turn::User(text) = &turns[index] {
            for term in user_terms(text) {
                mentions.insert(
                    term,
                    Mention {
                        priority,
                        ..Mention::default()
                    },
                );
            }
        }
    }
    mentions
}

// For comparisons, preserve both sides when the same user input names two
// paths or identifiers. A generic word can still select one result. Never
// use terminal output to choose its own priority.
fn referenced_results(
    turns: &[Turn],
    anchors: &Anchors,
    mut mentions: BTreeMap<&str, Mention>,
) -> [Option<usize>; 2] {
    if mentions.is_empty() {
        return [None; 2];
    }
    for (i, turn) in turns
        .iter()
        .enumerate()
        .skip(anchors.instruction.unwrap_or(0))
    {
        let Turn::AssistantProposed {
            command,
            status: ProposalStatus::Approved,
            ..
        } = turn
        else {
            continue;
        };
        for token in terms(command) {
            if let Some(hit) = mentions.get_mut(token) {
                if hit.count == 0 || hit.latest != i {
                    hit.count += 1;
                    hit.latest = i;
                }
            }
        }
    }
    let ranked = mentions
        .iter()
        .filter(|(_, hit)| hit.count > 0)
        .map(|(term, hit)| {
            let specific =
                term.contains(['.', '/', '-', '_']) || term.contains(|c: char| c.is_ascii_digit());
            (
                specific,
                hit.priority,
                Reverse(hit.count),
                term.len(),
                hit.latest,
            )
        });
    let Some((specific, priority, _, _, first)) = ranked.clone().max() else {
        return [None; 2];
    };
    // A correction that names a replacement must not pin the superseded
    // original. Two matching terms in one command still count as one result.
    let second = if specific {
        ranked
            .filter(|&(named, source, _, _, i)| named && source == priority && i != first)
            .max()
            .map(|(_, _, _, _, i)| i)
    } else {
        None
    };
    // Rank the latest read before checking status, so a later failure or
    // pending execution cannot revive an earlier successful read.
    [Some(first), second].map(|index| {
        index.filter(|&i| {
            matches!(
                turns.get(i + 1),
                Some(Turn::Observation { exit_code: 0, .. })
            )
        })
    })
}

fn unit_at(turns: &[Turn], start: usize) -> Range<usize> {
    let paired = turns
        .get(start + 1)
        .is_some_and(|next| is_bound_transcript_pair(&turns[start], next));
    start..start + 1 + usize::from(paired)
}

fn may_be_referenced(unit: &[Turn], mentions: &BTreeMap<&str, Mention>) -> bool {
    matches!(
        unit,
        [Turn::AssistantProposed { command, .. }, Turn::Observation { exit_code: 0, .. }]
            if terms(command).any(|word| mentions.contains_key(word))
    )
}

/// Drop old units before touching the latest failure, instruction or correction.
/// Never evict the final unit. A preceding exchange loses its user input first,
/// then its assistant reply, so two user inputs never become adjacent. All
/// priority units after the current instruction start with a model action.
/// Optional thoughts are evicted before their actions.
pub(super) fn eviction_order(turns: &[Turn]) -> impl Iterator<Item = Range<usize>> + '_ {
    let anchors = Anchors::find(turns);
    let exchange = [
        anchors.exchange.as_ref().map(|range| range.start),
        anchors.exchange.as_ref().map(|range| range.end - 1),
    ];
    let reserved = [
        anchors.failure.filter(|&i| Some(i) != anchors.result),
        anchors.result,
        anchors.instruction,
        anchors.correction,
    ];
    let last = prompt_unit_start(turns);
    let mut drop_exchange = exchange.into_iter().flatten();
    let mut drop_reserved = reserved.into_iter().flatten().filter(move |&i| i < last);
    let mut mentions = user_mentions(turns, &anchors);
    let mut referenced = [None; 2];
    let mut next = 0;
    std::iter::from_fn(move || {
        while next < last {
            let unit = unit_at(turns, next);
            next = unit.end;
            let index = Some(unit.start);
            if reserved.contains(&index) || exchange.contains(&index) {
                continue;
            }
            // Most compactions evict just one unit. Only rank the whole
            // history if a candidate for eviction could be a named result.
            if !mentions.is_empty()
                && unit.start >= anchors.instruction.unwrap_or(0)
                && may_be_referenced(&turns[unit.clone()], &mentions)
            {
                referenced = referenced_results(turns, &anchors, std::mem::take(&mut mentions))
                    .map(|index| index.filter(|i| *i < last && Some(*i) != anchors.result));
            }
            if !referenced.contains(&index) {
                return Some(unit);
            }
        }
        let start = drop_exchange
            .next()
            .or_else(|| referenced.iter_mut().rev().find_map(Option::take))
            .or_else(|| drop_reserved.next())?;
        Some(unit_at(turns, start))
    })
}

/// The bounded user-role session replay, before environment composition and
/// outbound request redaction. Its debug view contains counts only.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionPrompt {
    /// Contains potentially sensitive user, model and terminal text.
    pub text: String,
    /// Describes losses between the retained transcript and this prompt.
    pub report: SessionPromptReport,
}

impl fmt::Debug for SessionPrompt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPrompt")
            .field("report", &self.report)
            .finish_non_exhaustive()
    }
}

/// Content-free diagnostics for [`AgentSession::build_user_prompt_with_report`].
/// Counts refer to entries in [`AgentSession::transcript`], not model requests.
/// They exclude any earlier sampling during observation and later preparation
/// of the provider request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionPromptReport {
    /// Whether earlier storage compaction had already removed history.
    pub transcript_truncated: bool,
    /// Repetition detected before reducing the replay window.
    pub repetition: Option<Repetition>,
    /// Included entries, counting an observation with masked output as one.
    pub included_turns: usize,
    /// Entries dropped completely at the prompt boundary.
    pub omitted_turns: usize,
    /// Included observations whose sampled output was replaced with a marker.
    pub masked_observations: usize,
    /// Total bytes of those samples before replacement, excluding framing.
    pub masked_output_bytes: usize,
    /// Effective replay cap, in UTF-8 bytes. Excludes later terminal context.
    pub byte_limit: usize,
    /// UTF-8 bytes of the complete replay including markers and instructions.
    pub prompt_bytes: usize,
}

// Large, old tool outputs dominate long replays. Preserve a small working
// window in full plus the latest failure, even when it is much older.
const RECENT_OBSERVATIONS: usize = 3;
const MASK_ABOVE_BYTES: usize = 256;
const OUTPUT_OMITTED: &str = "[earlier output omitted]";
const REASSESS: &str = "[The same sequence of commands and recorded outcomes has repeated. \
    Check whether another attempt would provide new evidence. If stuck, try a different \
    diagnostic or use say to ask the user for guidance.]";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Visibility {
    Omitted,
    Full,
    Masked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutputMode {
    Full,
    PreferFull,
    MaskVerbose,
}

struct Window<'a> {
    turns: &'a [Turn],
    actions: ActionLayout,
    remaining: usize,
    entries: [Visibility; MAX_STORED_TRANSCRIPT_ENTRIES],
}

fn entry_bytes(turns: &[Turn], actions: ActionLayout) -> usize {
    turns
        .iter()
        .map(|turn| turn.rendered_len(actions))
        .sum::<usize>()
        + turns.len() * PROMPT_SEPARATOR.len()
}

impl Window<'_> {
    // All reservations are whole units except the existing fallback for a
    // correction whose rejected proposal alone can exceed the prompt cap.
    fn keep(&mut self, unit: Range<usize>, mode: OutputMode) -> bool {
        let turns = &self.turns[unit.clone()];
        let mut bytes = entry_bytes(turns, self.actions);
        let masked = match turns.last() {
            Some(Turn::Observation { output_sample, .. })
                if output_sample.len() > MASK_ABOVE_BYTES
                    && (mode == OutputMode::MaskVerbose
                        || (mode == OutputMode::PreferFull && bytes > self.remaining)) =>
            {
                bytes = bytes - output_sample.len() + OUTPUT_OMITTED.len();
                true
            }
            _ => false,
        };
        if bytes > self.remaining {
            return false;
        }
        self.remaining -= bytes;
        self.entries[unit.clone()].fill(Visibility::Full);
        if masked {
            self.entries[unit.end - 1] = Visibility::Masked;
        }
        true
    }

    fn select(&mut self, anchors: Anchors) {
        let turns = self.turns;
        // The default path is best effort. Never substitute a stale result
        // when the newest one is too large to replay even at the hard cap.
        let latest_fits = anchors
            .required_units(turns)
            .all(|unit| self.keep(unit, OutputMode::Full));
        if let Some(i) = anchors.correction {
            if let Some(instruction) = anchors.instruction {
                self.keep(instruction..instruction + 1, OutputMode::Full);
            }
            self.keep(i..i + 1, OutputMode::Full);
        }
        if !latest_fits {
            return;
        }
        let [first, second] = referenced_results(turns, &anchors, user_mentions(turns, &anchors));
        for i in [anchors.failure, first, second].into_iter().flatten() {
            if self.entries[i] == Visibility::Omitted {
                self.keep(i..i + 2, OutputMode::Full);
            }
        }
        if let Some(exchange) = anchors.exchange {
            if self.entries[exchange.end] == Visibility::Full {
                self.keep(exchange, OutputMode::Full);
            }
        }

        let mut end = turns.len();
        let mut observations = 0;
        while end > 0 {
            let start = prompt_unit_start(&turns[..end]);
            if matches!(turns[end - 1], Turn::Observation { .. }) {
                observations += 1;
            }
            // A tight limit may not fit three full samples. Keep their
            // command and status before giving up on all earlier activity.
            let mode = if observations > RECENT_OBSERVATIONS {
                OutputMode::MaskVerbose
            } else {
                OutputMode::PreferFull
            };
            if self.entries[end - 1] == Visibility::Omitted {
                self.keep(start..end, mode);
            }
            // A thought is optional once its action is present. If the
            // action itself is missing (including a correction whose card
            // did not fit), stop before visiting its attached thought.
            if self.entries[start] == Visibility::Omitted
                && !matches!(turns[start], Turn::AssistantThought(_))
            {
                break;
            }
            end = start;
        }
    }

    fn append(&self, text: &mut String, report: &mut SessionPromptReport) {
        for (turn, visibility) in self.turns.iter().zip(self.entries) {
            match (turn, visibility) {
                (_, Visibility::Omitted) => {
                    report.omitted_turns += 1;
                    continue;
                }
                (
                    Turn::Observation {
                        exit_code,
                        output_sample,
                        ..
                    },
                    Visibility::Masked,
                ) => {
                    report.masked_observations += 1;
                    report.masked_output_bytes += output_sample.len();
                    write!(
                        text,
                        "{}{exit_code}{}{OUTPUT_OMITTED}",
                        Turn::OUTPUT_PREFIX,
                        Turn::OUTPUT_SEPARATOR
                    )
                    .expect("writing to memory");
                }
                _ => turn.append_prompt(text, self.actions),
            }
            report.included_turns += 1;
            text.push_str(PROMPT_SEPARATOR);
        }
    }
}

impl AgentSession {
    /// Build a session prompt and report exactly which kinds of context were
    /// reduced. When a cycle repeats, include a fixed reminder to reassess.
    /// When space runs out, prefer user input, recent results and the latest
    /// failed execution. For comparisons, up to two results can also get
    /// priority when the same user input names both paths or identifiers.
    /// Older observations can retain their command and exit status with a
    /// marker in place of verbose output. The transcript remains unchanged.
    pub fn build_user_prompt_with_report(&self, protocol: AgentProtocol) -> SessionPrompt {
        self.build_replay(protocol, None, ActionLayout::Json)
            .expect("only a caller-specified replay budget can be rejected")
    }

    pub(super) fn build_replay(
        &self,
        protocol: AgentProtocol,
        budget: Option<usize>,
        actions: ActionLayout,
    ) -> Result<SessionPrompt, PrepareTurnError> {
        let byte_limit = budget
            .unwrap_or(MAX_SESSION_REPLAY_BYTES)
            .min(MAX_SESSION_REPLAY_BYTES);
        let stored_omission = self.transcript_truncated.then_some(STORED_HISTORY_OMITTED);
        let closing = match protocol {
            AgentProtocol::Text => TEXT_PROMPT_CLOSING,
            AgentProtocol::NativeTools => NATIVE_PROMPT_CLOSING,
        };
        let repetition = self.repetition();
        let reminder = repetition.map(|_| REASSESS);
        let suffix_bytes =
            closing.len() + reminder.map_or(0, |line| line.len() + PROMPT_SEPARATOR.len());
        let framing_bytes =
            suffix_bytes + stored_omission.map_or(0, |line| line.len() + PROMPT_SEPARATOR.len());
        let total_bytes = if actions == ActionLayout::Labels {
            entry_bytes(&self.transcript, actions)
        } else {
            self.transcript_bytes.prompt + self.transcript.len() * PROMPT_SEPARATOR.len()
        } + framing_bytes;
        let mut text = String::with_capacity(total_bytes.min(byte_limit));
        let mut report = SessionPromptReport {
            transcript_truncated: self.transcript_truncated,
            repetition,
            byte_limit,
            ..SessionPromptReport::default()
        };
        // A complete, short replay needs no omission marker. It can be
        // smaller than a partial replay with the necessary framing.
        let selection = if total_bytes > byte_limit {
            let anchors = Anchors::find(&self.transcript);
            if budget.is_some() {
                let required = anchors
                    .required_units(&self.transcript)
                    .map(|unit| entry_bytes(&self.transcript[unit], actions))
                    .sum::<usize>();
                let minimum = total_bytes.min(
                    framing_bytes
                        + PROMPT_HISTORY_OMITTED.len()
                        + PROMPT_SEPARATOR.len()
                        + required,
                );
                if byte_limit < minimum {
                    return Err(PrepareTurnError::ReplayBudgetTooSmall {
                        byte_limit,
                        minimum,
                    });
                }
            }
            Some(anchors)
        } else {
            None
        };
        if let Some(line) = stored_omission {
            append_prompt_entry(&mut text, line);
        }
        if let Some(anchors) = selection {
            append_prompt_entry(&mut text, PROMPT_HISTORY_OMITTED);
            let mut window = Window {
                turns: &self.transcript,
                actions,
                remaining: byte_limit - text.len() - suffix_bytes,
                entries: [Visibility::Omitted; MAX_STORED_TRANSCRIPT_ENTRIES],
            };
            window.select(anchors);
            window.append(&mut text, &mut report);
            debug_assert_eq!(text.len() + suffix_bytes + window.remaining, byte_limit);
        } else {
            append_prompt_turns(&mut text, &self.transcript, actions);
            report.included_turns = self.transcript.len();
        }
        if let Some(line) = reminder {
            append_prompt_entry(&mut text, line);
        }
        text.push_str(closing);
        report.prompt_bytes = text.len();
        Ok(SessionPrompt { text, report })
    }
}
