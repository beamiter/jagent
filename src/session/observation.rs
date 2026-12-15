//! Bounded command-output collection. Store raw byte windows so an arbitrary
//! transport split, including one inside a code point, cannot affect decoding.

use super::{
    sample_observation, AgentSession, CancellationToken, CommandExecutionFailure, ProposalId,
    SessionError, MAX_OBSERVATION_BYTES,
};
use crate::text::{ceil_char_boundary, floor_char_boundary, ELISION_MARKER};
use regex::Regex;
use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, OnceLock};

const RETAINED: usize = MAX_OBSERVATION_BYTES - ELISION_MARKER.len();
const HEAD: usize = RETAINED / 2;
const TAIL: usize = RETAINED - HEAD;
// Decode a little beyond the cut so a code point spanning the start of the
// raw suffix is outside every possible retained UTF-8 suffix.
const TAIL_WINDOW: usize = TAIL + 4;
const MAX_DIAGNOSTIC_BYTES: usize = 1024;
// Cap work even for a single huge buffer or a stream of tiny lines. The tail
// window continues to track the very end after the diagnostic scan stops.
const SCAN_BYTES: usize = 4 * 1024 * 1024;
const SCAN_LINES: usize = 32 * 1024;

/// Content-free accounting for a streamed command observation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObservationReport {
    /// Raw input bytes, saturating at `u64::MAX`.
    pub input_bytes: u64,
    /// UTF-8 bytes retained as evidence, including elision markers. Excludes
    /// framing and a blank detail omitted for a failure without exit status.
    pub sample_bytes: usize,
    /// Whether output was omitted to meet the sample limit.
    pub elided: bool,
    /// Whether a diagnostic line that would have been lost or split was
    /// retained in full on failure.
    pub diagnostic_preserved: bool,
}

/// An incremental, session-bound collector for one approved command's output.
/// It performs no I/O. Feed only output bytes for the reviewed proposal. The
/// collector retains bounded windows and one candidate diagnostic line even
/// when given an arbitrarily large chunk. Debug formatting excludes text.
///
/// Finishing a collector records one result. Dropping it changes no state.
/// Like the session itself it is process-local and cannot be serialized.
#[must_use = "finish the observation with a real exit code or execution failure"]
pub struct ObservationStream {
    owner: CancellationToken,
    id: ProposalId,
    input_bytes: u64,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    diagnostic: Diagnostic,
}

impl fmt::Debug for ObservationStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ObservationStream")
            .field("input_bytes", &self.input_bytes)
            .field("buffered_bytes", &self.buffered_bytes())
            .finish_non_exhaustive()
    }
}

impl AgentSession {
    /// Begin sampling output after explicit approval. The collector is bound
    /// to this session instance and proposal. A restored session, another
    /// session with the same numeric ID, or a later proposal cannot consume it.
    pub fn observation_stream(&self, id: ProposalId) -> Result<ObservationStream, SessionError> {
        self.check_not_cancelled()?;
        self.expect_awaiting_observation(id, "start a command observation")?;
        Ok(ObservationStream {
            owner: self.cancellation_token(),
            id,
            input_bytes: 0,
            head: Vec::with_capacity(MAX_OBSERVATION_BYTES),
            tail: VecDeque::new(),
            diagnostic: Diagnostic::default(),
        })
    }
}

impl ObservationStream {
    /// Supply another chunk. The bytes need not end on UTF-8 or line boundaries.
    pub fn push(&mut self, bytes: &[u8]) {
        self.input_bytes = self.input_bytes.saturating_add(bytes.len() as u64);
        let prefix = bytes.len().min(MAX_OBSERVATION_BYTES - self.head.len());
        self.head.extend_from_slice(&bytes[..prefix]);
        let rest = &bytes[prefix..];
        if rest.is_empty() {
            return;
        }
        // No scan is needed until a sample actually overflows. Starting
        // with the complete head also makes the first line independent
        // of transport splits, even if it straddles the head cut.
        if self.tail.is_empty() {
            self.diagnostic.push(0, &self.head);
        }
        self.diagnostic
            .push(self.input_bytes - rest.len() as u64, rest);
        if rest.len() >= TAIL_WINDOW {
            self.tail.clear();
            self.tail.extend(&rest[rest.len() - TAIL_WINDOW..]);
        } else {
            if self.tail.is_empty() {
                self.tail = VecDeque::with_capacity(TAIL_WINDOW);
                self.tail
                    .extend(&self.head[MAX_OBSERVATION_BYTES - TAIL_WINDOW..]);
            }
            self.tail.drain(..rest.len());
            self.tail.extend(rest);
        }
    }

    /// Raw bytes supplied so far, saturating at `u64::MAX`.
    pub fn input_bytes(&self) -> u64 {
        self.input_bytes
    }

    /// Bytes of input currently buffered, excluding allocation overhead.
    /// Always under 8 KiB regardless of the total input or line length.
    pub fn buffered_bytes(&self) -> usize {
        self.head.len() + self.tail.len() + self.diagnostic.line.len()
    }

    /// Record a normal process exit (`Ok(code)`) or a failure without a
    /// normal status (`Err(failure)`). Invalid UTF-8 is replaced lossily.
    /// Successful commands use head/tail sampling. On failure, one complete
    /// diagnostic line can be kept even if it crosses a sample boundary.
    /// The search stops at the first 4 MiB or 32,768 lines after the head.
    /// Carriage-return progress updates count as lines. CRLF counts once.
    pub fn finish(
        mut self,
        session: &mut AgentSession,
        result: Result<i32, CommandExecutionFailure>,
    ) -> Result<ObservationReport, SessionError> {
        session.check_not_cancelled()?;
        if !Arc::ptr_eq(&self.owner.0, &session.cancelled.0) {
            return Err(session.invalid_transition("record output from another session"));
        }
        session.expect_awaiting_observation(self.id, "finish a command observation")?;
        let head = String::from_utf8_lossy(&self.head);
        let diagnostic = if result == Ok(0) {
            None
        } else {
            self.diagnostic.middle(self.input_bytes)
        };
        let sample = if self.tail.is_empty() {
            sample_observation(&head)
        } else {
            let tail = String::from_utf8_lossy(self.tail.make_contiguous());
            join_sample(&head, &tail, diagnostic)
        };
        let report = ObservationReport {
            input_bytes: self.input_bytes,
            sample_bytes: if result.is_err() && sample.trim().is_empty() {
                0
            } else {
                sample.len()
            },
            elided: !self.tail.is_empty() || head.len() > MAX_OBSERVATION_BYTES,
            diagnostic_preserved: diagnostic.is_some(),
        };
        match result {
            Ok(code) => session.observe(self.id, code, &sample)?,
            Err(failure) => session.observe_execution_failure(self.id, failure, &sample)?,
        }
        Ok(report)
    }
}

/// Search lines touching the omitted middle. Keep the first complete, short
/// compiler/test/runtime diagnostic. No untrusted text is treated as a status.
#[derive(Default)]
struct Diagnostic {
    line: Vec<u8>,
    skip_line: bool,
    after_cr: bool,
    lines: usize,
    found_end: Option<u64>,
}

#[derive(Clone, Copy)]
struct PreservedLine<'a> {
    text: &'a str,
    before: usize,
    after: usize,
}

impl Diagnostic {
    fn push(&mut self, offset: u64, bytes: &[u8]) {
        if self.found_end.is_some() || offset >= SCAN_BYTES as u64 || self.lines == SCAN_LINES {
            return;
        }
        let mut offset = offset;
        let mut bytes = &bytes[..bytes.len().min(SCAN_BYTES - offset as usize)];
        let line_break = |&b: &u8| matches!(b, b'\r' | b'\n');
        if offset == 0 {
            // Both callers supply at least one complete sample initially.
            // Rewind to the first potentially split line, but no further
            // than a single diagnostic could reach.
            let prefix = bytes[HEAD - MAX_DIAGNOSTIC_BYTES - 1..HEAD]
                .iter()
                .rev()
                .position(line_break);
            self.skip_line = prefix.is_none();
            let start = HEAD - prefix.unwrap_or(0);
            self.after_cr = bytes[start - 1] == b'\r';
            bytes = &bytes[start..];
            offset = start as u64;
        }
        for part in bytes.split_inclusive(line_break) {
            offset = offset.saturating_add(part.len() as u64);
            // Count a progress redraw immediately, then skip a paired LF
            // even when it arrives in another chunk.
            let paired_lf = self.after_cr && part == b"\n";
            self.after_cr = part.ends_with(b"\r");
            if paired_lf {
                continue;
            }
            let complete = self.after_cr || part.ends_with(b"\n");
            let line = &part[..part.len() - usize::from(complete)];
            self.skip_line |= line.len() > MAX_DIAGNOSTIC_BYTES - self.line.len();
            if !self.skip_line {
                self.line.extend_from_slice(line);
            }
            if complete {
                if !self.skip_line
                    && offset - 1 > HEAD as u64
                    && std::str::from_utf8(&self.line).is_ok_and(is_diagnostic)
                {
                    self.found_end = Some(offset);
                    return;
                }
                self.line.clear();
                self.skip_line = false;
                self.lines += 1;
                if self.lines == SCAN_LINES {
                    return;
                }
            }
        }
    }

    fn middle(&self, total: u64) -> Option<PreservedLine<'_>> {
        let end = self.found_end?;
        let start = end - 1 - self.line.len() as u64;
        if total <= MAX_OBSERVATION_BYTES as u64 || start >= total - TAIL as u64 {
            return None;
        }
        Some(PreservedLine {
            text: std::str::from_utf8(&self.line).ok()?,
            before: start.min(HEAD as u64) as usize,
            after: (total - end).min(TAIL as u64) as usize,
        })
    }
}

fn is_diagnostic(line: &str) -> bool {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    // Common tool output can have a source-location prefix and color codes.
    // Ignore these for recognition only. Keep the original line as evidence.
    PATTERN
        .get_or_init(|| {
            Regex::new(concat!(
                r"(?i)(?:^|: )(?:[ \t]|\x1b\[[0-9;]*[mK])*(?:",
                r"error(?:\[[a-z0-9_-]+\]| [a-z]+[0-9]+)?(?:\x1b\[[0-9;]*m)*:|",
                r"fatal(?: error)?:|\[error\]|panic:|fail(?:ed)?(?:[: \t]|$)|",
                r"--- FAIL: |\S+\.go:[0-9]+:[0-9]+: |",
                // Skip the generic traceback header and keep the exception.
                r"(?:E[ \t]+)?(?:[a-z_][a-z0-9_]*\.)*",
                r"(?:[a-z_][a-z0-9_]*(?:error|exception):|exception:|assertionerror$)|",
                r"cmake error(?: at | in |:)|make(?:\[[0-9]+\])?: \*\*\* |npm (?:ERR!|error) |",
                r"(?:致命错误|错误|异常|(?:编译|构建|测试)?失败)[:：]|",
                r"thread .* panicked at )",
            ))
            .expect("fixed diagnostic expression")
        })
        .is_match(line)
}

pub(super) fn sample_failure(text: &str) -> String {
    if text.len() <= MAX_OBSERVATION_BYTES {
        return text.to_owned();
    }
    let mut diagnostic = Diagnostic::default();
    diagnostic.push(0, text.as_bytes());
    join_sample(text, text, diagnostic.middle(text.len() as u64))
}

fn join_sample(head: &str, tail: &str, diagnostic: Option<PreservedLine<'_>>) -> String {
    let (left, right) = diagnostic.map_or((HEAD, TAIL), |line| {
        // If the diagnostic crosses either cut, spend the rest of that
        // side's budget on the other side instead of repeating line bytes.
        let retained = RETAINED - line.text.len() - ELISION_MARKER.len();
        let left = (retained / 2).min(line.before);
        let right = (retained - left).min(line.after);
        ((retained - right).min(line.before), right)
    });
    let mut sample = String::with_capacity(MAX_OBSERVATION_BYTES);
    sample.push_str(&head[..floor_char_boundary(head, left)]);
    sample.push_str(ELISION_MARKER);
    if let Some(line) = diagnostic {
        sample.push_str(line.text);
        sample.push_str(ELISION_MARKER);
    }
    sample.push_str(&tail[ceil_char_boundary(tail, tail.len() - right)..]);
    sample
}
