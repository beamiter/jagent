# Research proposal boundary

`jagent::research` adds a sans-IO research interface for `jsh research`.
It does not spawn processes, provide HTTP transport, load Flint, implement code
changes, grant approvals or submit DLC jobs. Existing terminal-agent APIs and
review-first command semantics are unchanged.

## Contract

`ResearchContext::from_json` accepts at most 256 KiB of encoded JSON using
`jsh.research.bridge/v1`. It rejects duplicate members, unknown fields, malformed
identities, inconsistent trial accounting and an impossible ready/budget state.
The memory window contains at most 16 trials, with 2048-byte hypotheses,
plus a separate best-candidate identity and an explicit omitted-trial count.
The jsh host retains an older incumbent's scored record alongside the latest 15
trials when needed. At the encoded byte limit it marks older hypothesis text as
omitted before dropping trial records. It keeps the incumbent's measured scores.
Kept, baseline, and archived trials carry scores for both stages. Screened-out
trials carry only screening scores. Queued and running trials carry no stage
scores, and a snapshot can expose at most one running trial. Confirmation always
requires screening evidence.
The objective metric follows the evaluator's naming rule. Its name contains
1–128 Unicode characters, preserves whitespace, and excludes NUL.
Editable and protected path prefixes follow jsh's limit of 1,024 Unicode
characters per path. Nonempty literal Git names made of whitespace are valid
manifest prefixes. A selected source file name must contain non-whitespace text.
`needs_proposal` is rejected when a visible trial is queued or running.
When the window contains the complete history, `needs_proposal` requires
the original baseline followed by any retries before the first success. Each
retry uses the frozen commit and names one earlier failed, invalid, or
interrupted baseline attempt. Candidates follow the successful baseline.
When the declared best is visible, it must be the latest visible promotion.
When the declared best is omitted, a visible promotion along its descendant
lineage makes that best stale. A visible `kept` trial also supersedes an
omitted original `baseline`.
`evaluate_queued` and `needs_recovery` require a matching queued or running
trial, respectively. If that trial is outside the window, at least one omitted
slot must remain after accounting for completed parent and best identities.
Visible running work takes precedence over queued evaluation and budget
exhaustion. An admitted queued trial can still be evaluated at the trial-count
cap if its time reservation fits. Baseline retry requires room for a new trial,
enough time, and no incumbent or visible pending work.
Fixed field limits use the exact decimal text. Trial scores range from
−1e100 through 1e100, charged time and the objective threshold are nonnegative,
and maximum time and trial reservations start at 0.1 seconds. Reservation sums
use round-trip floating-point arithmetic to match jsh's budget decisions.
The prepared user message keeps the numeric text supplied for the objective
threshold, budget values, and trial scores.
Stage means stay within the observed seed-score range even when rounding
would otherwise move a mean outside that range.
When no trials are omitted, a declared best candidate must occur in the complete
history. The original `baseline` trial, a visible trial with successful
`baseline` status after a retry, and a `best` pointer to the original `baseline`
must use the frozen `baseline_commit`. The `best` binding applies even when the
original trial is outside the window.

The original baseline has no parents. A visible parent trial must be completed
and appear before its child in `recent_trials`. A completed failed, invalid,
or interrupted trial can still be the parent of a retry. Each distinct parent
outside the window counts toward `omitted_trials`, along with any omitted best.
Repeated references to one trial count once.

`prepare_request` returns provider-neutral messages and a JSON response schema.
The system instructions are constant. All observations and hypotheses remain
untrusted user-role data. The result is NOT an HTTP request; the integration
chooses a model/provider and implements transport. Prompt separation reduces
instruction confusion but is not a proof of immunity to prompt injection.

`ResearchProposal::from_json` requires both the input and its jsh canonical
encoding to fit 32 KiB. A single final newline may follow a full-size JSON
payload, as in a jsh `proposal.json` evidence file. The proposal requires schema
version 2 and binds the candidate to the campaign ID, manifest digest, state
revision and the expected current-best commit. The frozen baseline sets the
object ID width for all context commits and the candidate. The response schema
requires 40 lowercase hexadecimal characters for SHA-1 repositories or 64 for
SHA-256 repositories. jsh verifies that the commit exists and checks its paths.
The expected incumbent binds the comparison context. Candidates may build on
another recorded branch.
Parents must name completed trials visible in the context (or the retained best).
Unknown command, score, budget or executor fields are rejected. Hypotheses are
byte-bounded even though JSON Schema maxLength counts Unicode characters.
Proposals and trial observations reject hypotheses consisting entirely of
whitespace as recognized by jsh, including U+001C through U+001F.

A model cannot invent a usable Git commit by describing one. The host's approved
code-authoring step must first implement a candidate in a development worktree.
The completed candidate is then submitted as a bound proposal.

## Host sequence

1. Obtain a fresh `jsh research --root CAMPAIGN bridge` snapshot.
2. Only for `needs_proposal`, build messages/schema with `prepare_request`.
3. Have an approved agent implement and commit a bounded candidate.
4. Parse its proposal against the original snapshot.
5. Submit the exact proposal to `jsh research --root CAMPAIGN submit FILE`.
6. Execute only through the controller's explicit `run --execute` authorization.
7. Read a new snapshot; never reuse a stale one for a different candidate.

Snapshot validation is not execution authorization. Between steps 4 and 5 the
campaign may stop, advance or exhaust its budget. jsh must therefore validate
again under its live writer lock. Exact request replays are idempotent; the same
ID with different content is an error. A stale response must not be silently
rebound to new state. Preserve its candidate and ask the host to reassess it.

This phase establishes the model/control-plane boundary, not a functioning
Flint/DLC service. Remote job leases, authenticated callbacks, GPU-hour budgets,
container isolation and independent result validation remain executor work.

## Remote execution boundary (2026-10-30)

`research::remote::{RemoteBinding, RemoteObservation}` validates the shared
`jsh.research.remote/v1` response shape, fresh exchange nonce, request digest,
provider job identity, status, lease and result binding. Expectations must come
from the host's durable ledger, never from model output. Parse with
`from_authenticated_json` only after the host verifies gateway authentication.
A valid lease ends after it starts. The response must repeat the host's exchange
nonce exactly, and the nonce must contain nonblank text and no NUL byte. After
the lease expires, non-success statuses can still be used for reconciliation.
Successful results admit 1–128 metrics. Each name must be nonempty, contain no
NUL, and have at most 128 Unicode characters. Metric values must be numbers
in the evaluator's range from −1e100 through 1e100. Integer tokens are compared
with those endpoints exactly. Fractional and exponent tokens use the
decoded floating-point value.
The validator recomputes `metrics_sha256` for the canonical
`{"metrics": ..., "valid": true}` artifact. It uses the jsh encoding with
sorted keys, ASCII-escaped strings, compact separators, and Python number
formatting. `metrics_artifact_json()` returns the exact digest-verified JSON
for successful results. Use it for archiving or digest checks, since the
generic `value()` view can round wide integers depending on the enabled
`serde_json` features. The host verifies gateway authentication, campaign
guardrails, and live ledger transitions before admitting results.

The matching jsh remote staging client persists submit/cancel intent and full
GPU-time reservations before IO, recovers by lookup rather than blind resubmission,
and archives authenticated results without promoting the local incumbent.
See [jsh remote contract](https://github.com/beamiter/jsh/blob/master/docs/autoresearch-remote.md).
Actual Alibaba DLC SDK/gateway deployment and GPU integration remain separate;
mock tests must never be described as a completed cluster run.
