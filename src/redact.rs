//! redact — high-confidence secret scrubbing for AI-bound text.
//!
//! Scoped narrowly: integrations run this over explicitly AI-bound context,
//! history, and prompts before they serialize a provider request.
//! Goal is to stop "I pasted my .env" / "I ran `aws sts get-session-token`"
//! accidents — not to be a general DLP. Patterns are conservative: we only
//! match shapes whose false-positive rate is essentially zero (major provider
//! API-token prefixes, AWS credentials, GitHub/GitLab PATs, Slack tokens,
//! JWTs, private-key blocks, credentialed URLs, curl user/password options,
//! and explicit authorization headers). Generic
//! "looks like a hex string" detection would gut routine command output
//! (git SHAs, hashes) so we deliberately avoid it.
//!
//! Replacement format: `[REDACTED:<kind>]` — short enough to keep the
//! surrounding token context legible for the model, distinctive enough to
//! survive copy/paste through the AI panel back to the user.

use regex::{Regex, RegexSet};
use std::borrow::Cow;
use std::ops::Range;
use std::sync::OnceLock;

const PRIVATE_KEY_REPLACEMENT: &str = "[REDACTED:private-key]";
const CURL_CREDENTIAL_REPLACEMENT: &str = "[REDACTED:curl-user]";

// Share one list between bare, quoted and compound shell settings. Provider
// names such as OPENAI_API_KEY and AWS_SESSION_TOKEN follow the suffix rules.
// Explicit compact names cover JSON fields from OAuth and AWS STS responses.
macro_rules! credential_setting_name {
    () => {
        concat!(
            r"\b(?:",
            r"(?:[A-Z][A-Z0-9_]*_)?(?:PASSWORD|PASSWD|CLIENT_SECRET|SECRET_KEY|API_KEY|ACCESS_TOKEN|REFRESH_TOKEN|PRIVATE_TOKEN)|",
            r"[A-Z][A-Z0-9_]*_(?:SECRET|TOKEN)|",
            r"AWS_SECRET_ACCESS_KEY|SecretAccessKey|SessionToken|AccessToken|RefreshToken|ClientSecret|ApiKey",
            r")\b",
        )
    };
}

const SHELL_CREDENTIAL_START: &str = concat!(r"(?i)", credential_setting_name!(), "=");
// A terminal sample can end inside any quoted part of a compound word.
// Greedy bodies stop at an unescaped quote or the physical line boundary.
const SHELL_CREDENTIAL_VALUE: &str = concat!(
    r#"\A(?P<head>(?:\\[^\r\n]|\[REDACTED:[a-z0-9-]+\]|[^\s"'\\,;|&<>(){}\[\]]|""|'')*)"#,
    r#"(?:"(?:\\[^\r\n]|[^"\\\r\n])+(?:"|\\?)|'[^'\r\n]+'?)"#,
    r#"(?P<tail>(?:\\[^\r\n]|\[REDACTED:[a-z0-9-]+\]|[^\s"'\\,;|&<>(){}\[\]]|"(?:\\[^\r\n]|[^"\\\r\n])*(?:"|\\?)|'[^'\r\n]*'?)*)"#
);

// Earlier provider rules can redact a segment of a longer framed value.
// Match remaining alphanumeric content on either side of a marker, while
// preserving the provider's marker when it already covers the whole value.
macro_rules! framed_credential {
    ($prefix:literal, $character:literal, $min_len:literal $(,)?) => {
        concat!(
            $prefix,
            "(?:(?:",
            $character,
            "*[A-Za-z0-9]",
            $character,
            r"*\[REDACTED:[a-z0-9-]+\]|(?:\[REDACTED:[a-z0-9-]+\])+",
            $character,
            "*[A-Za-z0-9])(?:",
            $character,
            r"|\[REDACTED:[a-z0-9-]+\])*|",
            $character,
            "{",
            $min_len,
            ",})",
        )
    };
}

struct SecretPattern {
    replacement: &'static str,
    regex: Regex,
}

struct SecretPatterns {
    sources: &'static [(&'static str, &'static str)],
    ascii_precheck: OnceLock<Option<RegexSet>>,
    ordered: OnceLock<Vec<SecretPattern>>,
}

impl SecretPatterns {
    fn ascii_may_match(&self, input: &str) -> bool {
        self.ascii_precheck
            .get_or_init(|| {
                RegexSet::new(
                    self.sources
                        .iter()
                        .map(|&(_, pattern)| pattern)
                        .chain([SHELL_CREDENTIAL_START]),
                )
                .ok()
            })
            .as_ref()
            .is_none_or(|set| set.is_match(input))
    }

    fn ordered(&self) -> &[SecretPattern] {
        self.ordered.get_or_init(|| {
            self.sources
                .iter()
                .map(|(replacement, pattern)| SecretPattern {
                    replacement,
                    regex: Regex::new(pattern).expect("redact pattern compiles"),
                })
                .collect()
        })
    }
}

/// Each pattern carries a regex replacement. Most replace the entire match;
/// the URL and bearer forms retain the non-secret framing through named
/// captures so logs remain useful after scrubbing. Order is significant: the
/// specific token formats run before the generic bearer-header rule, and PEM
/// blocks come first so their complete multi-line body is removed.
fn patterns() -> &'static SecretPatterns {
    static CELL: OnceLock<SecretPatterns> = OnceLock::new();
    CELL.get_or_init(|| {
        let pats: &[(&str, &str)] = &[
            // PEM private key block (any flavor): RSA, EC, OPENSSH, plain
            // PRIVATE KEY. The EOF alternative is intentional: terminal and
            // provider budgets frequently truncate output in the middle of a
            // key, which must not turn redaction off for the leaked prefix.
            (
                PRIVATE_KEY_REPLACEMENT,
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
            ),
            (
                PRIVATE_KEY_REPLACEMENT,
                r"(?s)-----BEGIN PGP PRIVATE KEY BLOCK-----.*?(?:-----END PGP PRIVATE KEY BLOCK-----|\z)",
            ),
            // AWS access key ids (long-lived + STS). Format is fixed.
            (
                "[REDACTED:aws-access-key]",
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            ),
            // AWS secret keys are intentionally recognized only when paired
            // with their explicit setting name; the bare 40-character shape
            // is too generic for command/build output. Leave longer settings
            // for the full-value rule below, so no suffix escapes redaction.
            (
                "AWS_SECRET_ACCESS_KEY=[REDACTED:aws-secret-key]${end}",
                r#"(?i)["']?\bAWS_SECRET_ACCESS_KEY\b["']?[ \t]*[=:][ \t]*(?:"[A-Za-z0-9/+=]{40}"|'[A-Za-z0-9/+=]{40}'|[A-Za-z0-9/+=]{40})(?P<end>[\s,;|&<>(){}\[\]]|\z)"#,
            ),
            // GitHub fine-grained PAT (long form).
            ("[REDACTED:github-pat]", r"\bgithub_pat_[A-Za-z0-9_]{82}\b"),
            // GitHub classic tokens: ghp_, gho_, ghu_, ghs_, ghr_.
            ("[REDACTED:github-token]", r"\bgh[opusr]_[A-Za-z0-9]{36,}\b"),
            // Slack bot / user / enterprise / app / refresh tokens.
            (
                "[REDACTED:slack-token]",
                r"\b(?:xox[abprse]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,})\b",
            ),
            // JWT (header.payload.signature). Loose but the three-segment
            // base64url structure with `eyJ` header prefix is distinctive.
            (
                "[REDACTED:jwt]",
                r"\beyJ[A-Za-z0-9_=-]{8,}\.eyJ[A-Za-z0-9_=-]{8,}\.[A-Za-z0-9_=.+/-]{8,}\b",
            ),
            // Anthropic API keys — protect the user's own key if it shows
            // up in `env | grep` output etc. Format: sk-ant-<base64ish>.
            (
                "[REDACTED:anthropic-key]",
                r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b",
            ),
            // OpenAI keys (sk-, sk-proj-). The 20+ tail catches both.
            (
                "[REDACTED:openai-key]",
                r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}\b",
            ),
            // Other widely used provider formats with stable, distinctive
            // prefixes. These stay format-specific so ordinary hashes and
            // identifiers remain untouched.
            (
                "[REDACTED:gitlab-token]",
                r"\bglpat-[A-Za-z0-9_\-]{20,}\b",
            ),
            (
                "[REDACTED:huggingface-token]",
                r"\bhf_[A-Za-z0-9]{30,}\b",
            ),
            ("[REDACTED:npm-token]", r"\bnpm_[A-Za-z0-9]{36,}\b"),
            (
                "[REDACTED:google-api-key]",
                r"\bAIza[A-Za-z0-9_\-]{35}\b",
            ),
            (
                "[REDACTED:stripe-key]",
                r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
            ),
            (
                "[REDACTED:sendgrid-key]",
                r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\b",
            ),
            (
                "[REDACTED:pypi-token]",
                r"\bpypi-AgEIcHlwaS5vcmcC[A-Za-z0-9_\-]{20,}\b",
            ),
            // Signed and OAuth URLs are bearer credentials even without URL
            // userinfo. Retain the parameter name and all non-secret query
            // context while removing only well-known credential values. This
            // precedes the generic setting rule so URL framing wins.
            (
                "${prefix}[REDACTED:url-query-secret]",
                framed_credential!(
                    r"(?i)(?P<prefix>[?&#](?:access_token|refresh_token|auth_token|api[-_]?key|token|signature|sig|x-amz-signature|x-amz-security-token|x-goog-signature)=)",
                    r"[A-Za-z0-9._~+/%=\-]",
                    "8",
                ),
            ),
            // An explicit setting can use a quoted JSON, YAML, or shell value.
            // Consume escaped quotes. A sample cut off before the closing
            // quote still contains sensitive text up to the line boundary.
            // The greedy body only stops on a closing quote, line end or a
            // dangling backslash. Consume the latter too.
            (
                "${name}=[REDACTED:credential]",
                concat!(
                    r#"(?i)["']?(?P<name>"#,
                    credential_setting_name!(),
                    r#")["']?[ \t]*[=:][ \t]*"#,
                    r#"(?:"(?:\\[^\r\n]|[^"\\\r\n])+(?:"|\\?)"#,
                    r#"|'(?:\\[^\r\n]|[^'\\\r\n])+(?:'|\\?))"#,
                ),
            ),
            // Explicit well-known secret settings catch new provider token
            // formats without treating every long opaque string as a secret.
            // A leading quote can enclose the entire shell argument rather
            // than the setting name. Preserve it so a later pass cannot treat
            // the closing quote and a following command as a compound value.
            (
                "${open}${name}${close}=[REDACTED:credential]",
                concat!(
                    r#"(?i)(?P<open>["']?)(?P<name>"#,
                    credential_setting_name!(),
                    r#")(?P<close>["']?)[ \t]*[=:][ \t]*(?:\\[^\r\n]|[^\s"'\\,;|&<>(){}\[\]]){8,}"#,
                ),
            ),
            // A password embedded in URI userinfo. Preserve the scheme and
            // username as useful context, but remove everything between the
            // first credential separator and the host delimiter. The paired
            // `://` and `@` keep this from matching ordinary `name:value`
            // output or a bare host:port.
            (
                "${prefix}:[REDACTED:url-password]@",
                r"(?i)(?P<prefix>\b[a-z][a-z0-9+.\-]*://[^\s:/@]*):[^\s/@]+@",
            ),
            // RFC 6750 bearer credentials that are opaque rather than JWTs.
            // The explicit authentication scheme keeps long hashes and ids in
            // ordinary command output untouched.
            (
                "${scheme} [REDACTED:bearer-token]",
                framed_credential!(
                    r"(?i)(?P<scheme>\bbearer)[ \t]+",
                    r"[A-Za-z0-9._~+/=-]",
                    "16",
                ),
            ),
            // Basic auth is explicit authentication framing around a
            // base64-encoded username/password pair. Preserve the scheme but
            // never forward the credential payload.
            (
                "${scheme} [REDACTED:basic-credentials]",
                r"(?i)(?P<scheme>\bbasic)[ \t]+[A-Za-z0-9+/]{12,}={0,2}",
            ),
            // Explicit headers (including JSON header dumps) permit shorter
            // credentials than prose. A Basic user:password can encode to
            // just four characters. Include JSON-escaped slashes and keep
            // specific markers already emitted.
            (
                "${prefix}[REDACTED:authorization-credential]",
                framed_credential!(
                    r#"(?i)(?P<prefix>\b(?:authorization["']?[ \t]*:[ \t]*["']?(?:token|api[-_]?key|basic|bearer)[ \t]+|(?:private-token|x-auth-token|x-amz-security-token)["']?[ \t]*:[ \t]*["']?))"#,
                    r"(?:[A-Za-z0-9._~+/:@%=\-]|\\/)",
                    "4",
                ),
            ),
            (
                "${prefix}[REDACTED:api-key]",
                framed_credential!(
                    r#"(?i)(?P<prefix>\b(?:x-api-key|api-key)["']?[ \t]*:[ \t]*["']?)"#,
                    r"(?:[A-Za-z0-9._~+/:@%=\-]|\\/)",
                    "8",
                ),
            ),
        ];
        SecretPatterns {
            sources: pats,
            ascii_precheck: OnceLock::new(),
            ordered: OnceLock::new(),
        }
    })
}

/// Replace high-confidence secrets with `[REDACTED:<kind>]` and borrow
/// unchanged input.
///
/// Complete bounded sections appended by the prompt builders are scrubbed
/// as decoded fields. Changed sections are encoded again and the composed
/// prompt is kept within its wire budget. Other text uses the plain patterns.
pub fn redact_secrets_cow(input: &str) -> Cow<'_, str> {
    crate::prompt::redact_composed_user_prompt(input, crate::session::ActionLayout::Json)
        .map_or_else(
            || redact_plain_secrets_cow(input),
            |(redacted, _, _)| redacted,
        )
}

pub(crate) fn redact_plain_secrets_cow(input: &str) -> Cow<'_, str> {
    let patterns = patterns();
    // One negative scan can skip all replacements for clean ASCII. Unicode
    // boundaries can make a combined scan slower, so keep the ordered path
    // for non-ASCII input and for every candidate the precheck finds.
    let mut current = Cow::Borrowed(input);
    if !input.is_ascii() || patterns.ascii_may_match(input) {
        current = redact_compound_shell_credentials(input);
        for pattern in patterns.ordered() {
            if pattern.regex.is_match(&current) {
                current = Cow::Owned(
                    pattern
                        .regex
                        .replace_all(&current, pattern.replacement)
                        .into_owned(),
                );
            }
        }
    }
    if current.contains("curl") {
        if let Some(scrubbed) = redact_curl_credentials(&current) {
            return Cow::Owned(scrubbed);
        }
    }
    current
}

// An empty slice requests the next word. Only skip known flag-only
// options in a cluster. For example, -sSu takes a user, but -duser:...
// supplies data and -Huser:... supplies a header.
fn curl_user_argument(word: &str) -> Option<&str> {
    if word.starts_with("--") {
        return match word {
            "--user" | "--proxy-user" => Some(""),
            _ => word
                .strip_prefix("--user=")
                .or_else(|| word.strip_prefix("--proxy-user="))
                .filter(|value| !value.is_empty()),
        };
    }
    word.strip_prefix('-')?
        .trim_start_matches([
            's', 'S', 'f', 'L', 'k', 'v', 'i', 'I', 'q', 'g', 'N', '4', '6',
        ])
        .strip_prefix(['u', 'U'])
}

// Scan literal curl arguments without collecting words or interpreting
// shell expansions. A user:password pair can put a token on either side of
// the colon. Keep the option but mask the whole word, including quoted parts.
fn redact_curl_credentials(input: &str) -> Option<String> {
    // Skip word scanning for ordinary --url and --user-agent options.
    if !input
        .split_ascii_whitespace()
        .any(|word| curl_user_argument(word.trim_end_matches('\\')).is_some())
    {
        return None;
    }
    // Before a command, quotes can be punctuation in prose (e.g. "here's").
    // Apply shell quoting only to the arguments. Shell word separators are
    // ASCII, so a nonbreaking space in a password remains part of the word.
    static PLAIN: OnceLock<Regex> = OnceLock::new();
    static WORD: OnceLock<Regex> = OnceLock::new();
    let plain = PLAIN
        .get_or_init(|| Regex::new(r"[^ \t\r\n;&|()<>]+").expect("command word pattern compiles"));
    let words = WORD.get_or_init(|| {
        Regex::new(concat!(
            r"\\\r?\n|[;&|()\r\n]|",
            r#"(?:\\\r?\n|\\[^\r\n]|[^ \t\r\n\\'";&|()<>]|'[^'\r\n]*'?|"(?:\\\r?\n|\\[^\r\n]|[^"\\\r\n])*"?)+"#,
        ))
        .expect("curl argument pattern compiles")
    });
    let mut output = None;
    let mut copied = 0;
    let mut in_curl = false;
    let mut expect_pair = false;
    let mut cursor = 0;
    while let Some(found) = (if in_curl { words } else { plain }).find_at(input, cursor) {
        cursor = found.end();
        let word = found
            .as_str()
            .trim_end_matches("\\\n")
            .trim_end_matches("\\\r\n")
            .trim_end_matches('`');
        if word.is_empty() {
            continue;
        }
        if matches!(word, ";" | "&" | "|" | "(" | ")" | "\r" | "\n" | "--") {
            in_curl = false;
            expect_pair = false;
            continue;
        }
        if !in_curl {
            let word = word.trim_start_matches('`');
            in_curl = !word.contains("://")
                && matches!(word.rsplit(['/', '\\']).next(), Some("curl" | "curl.exe"));
            continue;
        }
        let value = if std::mem::take(&mut expect_pair) {
            word
        } else {
            match curl_user_argument(word) {
                Some("") => {
                    expect_pair = true;
                    continue;
                }
                Some(value) => value,
                None => continue,
            }
        };
        if !value.contains(':')
            || matches!(value, ":" | "':'" | "\":\"" | CURL_CREDENTIAL_REPLACEMENT)
        {
            continue;
        }
        let sanitized = output.get_or_insert_with(|| String::with_capacity(input.len()));
        let end = found.start() + word.len();
        sanitized.push_str(&input[copied..end - value.len()]);
        sanitized.push_str(CURL_CREDENTIAL_REPLACEMENT);
        copied = end;
    }
    output.map(|mut sanitized| {
        sanitized.push_str(&input[copied..]);
        sanitized
    })
}

fn redact_compound_shell_credentials(input: &str) -> Cow<'_, str> {
    static START: OnceLock<Regex> = OnceLock::new();
    static VALUE: OnceLock<Regex> = OnceLock::new();
    let starts = START.get_or_init(|| {
        Regex::new(SHELL_CREDENTIAL_START).expect("shell credential name pattern compiles")
    });
    let value = VALUE.get_or_init(|| {
        Regex::new(SHELL_CREDENTIAL_VALUE).expect("shell credential value pattern compiles")
    });
    let mut output = None;
    let mut copied = 0;
    let mut scanned = 0;
    let mut quote = None;
    let mut escaped = false;
    for setting in starts.find_iter(input) {
        if setting.start() < copied {
            continue;
        }
        // Only extend a bare assignment. An enclosing quote may belong to
        // JSON, YAML, or another shell word and must keep its original role.
        for byte in input.as_bytes()[scanned..setting.start()].iter().copied() {
            if matches!(byte, b'\n' | b'\r') {
                quote = None;
                escaped = false;
            } else if !std::mem::take(&mut escaped) {
                match quote {
                    Some(open) if byte == open => quote = None,
                    Some(b'\'') => {}
                    _ if byte == b'\\' => escaped = true,
                    None if matches!(byte, b'\'' | b'"') => quote = Some(byte),
                    _ => {}
                }
            }
        }
        scanned = setting.start();
        let word_start = input[..scanned]
            .chars()
            .next_back()
            .is_none_or(|previous| previous.is_whitespace() || ";|&()<>".contains(previous));
        if !word_start || quote.is_some() || escaped {
            continue;
        }
        let Some(parts) = value.captures(&input[setting.end()..]) else {
            continue;
        };
        if parts["head"].is_empty() && parts["tail"].is_empty() {
            continue;
        }
        let sanitized = output.get_or_insert_with(|| String::with_capacity(input.len()));
        sanitized.push_str(&input[copied..setting.end()]);
        sanitized.push_str("[REDACTED:credential]");
        copied = setting.end() + parts[0].len();
    }
    output.map_or(Cow::Borrowed(input), |mut sanitized| {
        sanitized.push_str(&input[copied..]);
        Cow::Owned(sanitized)
    })
}

/// Scrub private keys crossing physical lines before redacting structured
/// records separately. Masking their byte ranges hides encoded key markers
/// inside records, while a key that started in plain text can still consume
/// a whole record that appears inside that key's body.
pub(crate) fn redact_private_keys_outside(
    input: &str,
    mut records: impl Iterator<Item = Range<usize>>,
) -> Cow<'_, str> {
    if !input.contains("-----BEGIN ") {
        return Cow::Borrowed(input);
    }
    let Some(first) = records.next() else {
        return Cow::Borrowed(input);
    };
    let mut masked = input.as_bytes().to_vec();
    for range in std::iter::once(first).chain(records) {
        masked[range].fill(b' ');
    }

    let mut removed: Vec<Range<usize>> = Vec::new();
    for pattern in patterns()
        .ordered()
        .iter()
        .take_while(|pattern| pattern.replacement == PRIVATE_KEY_REPLACEMENT)
    {
        let projected = std::str::from_utf8(&masked).expect("record masks preserve UTF-8");
        let start = removed.len();
        removed.extend(
            pattern
                .regex
                .find_iter(projected)
                .map(|found| found.range()),
        );
        // Keep original offsets while preserving rule order. A later key
        // regex cannot see any delimiters removed by an earlier rule.
        for range in &removed[start..] {
            masked[range.clone()].fill(b' ');
        }
    }
    if removed.is_empty() {
        return Cow::Borrowed(input);
    }

    removed.sort_unstable_by_key(|range| range.start);
    let mut output = String::with_capacity(input.len());
    let mut consumed = 0;
    for range in removed {
        if range.start >= consumed {
            output.push_str(&input[consumed..range.start]);
            output.push_str(PRIVATE_KEY_REPLACEMENT);
        }
        consumed = consumed.max(range.end);
    }
    output.push_str(&input[consumed..]);
    Cow::Owned(output)
}

/// Owned compatibility wrapper around [`redact_secrets_cow`].
///
/// This always returns a [`String`], so clean input is copied. New pipelines
/// that can preserve a borrow should prefer [`redact_secrets_cow`].
pub fn redact_secrets(input: &str) -> String {
    redact_secrets_cow(input).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passthrough_when_nothing_to_redact() {
        let s = "the quick brown fox 1234567890 deadbeefcafef00d";
        assert!(matches!(redact_secrets_cow(s), Cow::Borrowed(value) if value == s));
        assert_eq!(redact_secrets(s), s);
    }

    #[test]
    fn precheck_preserves_ordered_redaction_and_unicode_boundaries() {
        let clean_ascii = r#"compiler output from "src/module.rs" with a \ delimited path"#;
        assert!(!patterns().ascii_may_match(clean_ascii));
        assert!(matches!(redact_secrets_cow(clean_ascii), Cow::Borrowed(_)));

        let payload = concat!(
            "Authorization: Bearer ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ ",
            r#"{"DB_PASSWORD":"example \"quoted\" value"}"#
        );
        let scrubbed = concat!(
            "Authorization: Bearer [REDACTED:github-token] ",
            "{DB_PASSWORD=[REDACTED:credential]}"
        );
        assert!(patterns().ascii_may_match(payload));
        assert_eq!(redact_secrets_cow(payload), scrubbed);
        assert_eq!(
            redact_secrets_cow(&format!("路径 {payload}")),
            format!("路径 {scrubbed}")
        );
        let embedded_in_word = "前ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ後";
        assert!(matches!(
            redact_secrets_cow(embedded_in_word),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn redacts_aws_access_key() {
        let s = "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:aws-access-key]"), "got {out}");
        assert!(!out.contains("AKIA"));
    }

    #[test]
    fn redacts_aws_sts_access_key() {
        let s = "ASIAY34FZKBOKMUTVV7A is current STS";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:aws-access-key]"), "got {out}");
    }

    #[test]
    fn redacts_labeled_aws_secret_without_matching_unlabeled_base64() {
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let out = redact_secrets(&format!("AWS_SECRET_ACCESS_KEY='{secret}'"));
        assert_eq!(out, "AWS_SECRET_ACCESS_KEY=[REDACTED:aws-secret-key]");
        assert_eq!(redact_secrets(secret), secret);
        // An exact-length prefix inside a longer quoted value must not
        // prevent the general assignment rule from consuming the suffix.
        assert_eq!(
            redact_secrets(&format!(
                r#"AWS_SECRET_ACCESS_KEY="{secret} private tail"; echo ok"#
            )),
            "AWS_SECRET_ACCESS_KEY=[REDACTED:credential]; echo ok"
        );
        assert_eq!(
            redact_secrets(&format!(
                "AWS_SECRET_ACCESS_KEY={secret}-continued; echo ok"
            )),
            "AWS_SECRET_ACCESS_KEY=[REDACTED:credential]; echo ok"
        );
    }

    #[test]
    fn redacts_sts_response_fields_and_presigned_session_tokens() {
        let sts = concat!(
            r#"{"Credentials":{"AccessKeyId":"ASIAY34FZKBOKMUTVV7A","#,
            r#""SecretAccessKey":"synthetic+key/for+this+example","#,
            r#""SessionToken":"synthetic/session+token==","Expiration":"tomorrow"}}"#
        );
        let out = redact_secrets_cow(sts);
        assert!(out.contains("[REDACTED:aws-access-key]"));
        assert!(out.contains("SecretAccessKey=[REDACTED:credential]"));
        assert!(out.contains("SessionToken=[REDACTED:credential]"));
        assert!(out.contains(r#""Expiration":"tomorrow""#));
        assert!(!out.contains("synthetic"));
        assert!(matches!(redact_secrets_cow(&out), Cow::Borrowed(_)));

        let url = "https://example.test/?X-Amz-Security-Token=synthetic%2Fsession%3D&size=42";
        assert_eq!(
            redact_secrets_cow(url),
            "https://example.test/?X-Amz-Security-Token=[REDACTED:url-query-secret]&size=42"
        );
    }

    #[test]
    fn setting_labels_cover_configuration_names_without_matching_similar_fields() {
        for name in [
            "apiKey",
            "clientSecret",
            "accessToken",
            "refreshToken",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            for value in [
                r#""synthetic fixture""#,
                "synthetic/fixture",
                "opaque' suffix'",
            ] {
                let input = format!("{name}={value}; echo ok");
                let expected = format!("{name}=[REDACTED:credential]; echo ok");
                assert_eq!(redact_secrets_cow(&input), expected);
                assert!(matches!(redact_secrets_cow(&expected), Cow::Borrowed(_)));
            }
        }
        for safe in [
            r#"{"accessTokenExpires":"tomorrow","sessionTokenCount":123456789}"#,
            "MYAPIKEYHASH=1234567890 token=identifier",
            "AccessKeyId=unclassified",
        ] {
            assert!(matches!(redact_secrets_cow(safe), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn truncated_quoted_credentials_stop_at_the_physical_line_boundary() {
        for suffix in ["", "\nkeep", "\r\nkeep", "\rkeep"] {
            for value in [
                r#""synthetic \"fixture\""#,
                "'synthetic fixture",
                "\"示例\\",
                "piece'cut off",
                "'first'\"cut off",
            ] {
                let input = format!("DB_PASSWORD={value}{suffix}");
                assert_eq!(
                    redact_secrets_cow(&input),
                    format!("DB_PASSWORD=[REDACTED:credential]{suffix}")
                );
            }
        }
    }

    #[test]
    fn redacts_github_classic_token() {
        // Classic GitHub PATs are exactly 36 chars after the prefix.
        let s = "git remote set-url origin https://x:ghp_1234567890abcdefghijABCDEFGHIJ123456@github.com/";
        let out = redact_secrets(s);
        // Once the token is scrubbed, the surrounding credentialed-URL rule
        // deliberately collapses the whole password slot as well. This is the
        // same layered result shell callers produced before that shared rule
        // moved into jagent.
        assert!(out.contains("[REDACTED:url-password]"), "got {out}");
        assert!(!out.contains("ghp_"));
    }

    #[test]
    fn redacts_github_fine_grained_pat() {
        let body = "X".repeat(82);
        let s = format!("token: github_pat_{body}");
        let out = redact_secrets(&s);
        assert!(out.contains("[REDACTED:github-pat]"), "got {out}");
    }

    #[test]
    fn redacts_slack_token() {
        let s = "SLACK_TOKEN=xoxb-12345-67890-abcdefghijklmnop";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:slack-token]"), "got {out}");
    }

    #[test]
    fn redacts_jwt() {
        // Realistic-shape JWT (header.payload.signature, base64url).
        let s = "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:jwt]"), "got {out}");
        assert!(!out.contains("eyJzdWIi"));
    }

    #[test]
    fn redacts_pem_private_key_block_inclusive() {
        let s = "before\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\nLOTSOFGARBAGE==\n-----END OPENSSH PRIVATE KEY-----\nafter";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:private-key]"));
        assert!(!out.contains("b3BlbnNzaC1rZXktdjE"));
        assert!(out.contains("before"));
        assert!(out.contains("after"));
    }

    #[test]
    fn redacts_truncated_private_key_blocks_through_eof() {
        let pem =
            "before\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nstill-secret";
        let out = redact_secrets(pem);
        assert_eq!(out, "before\n[REDACTED:private-key]");
        assert!(!out.contains("MIIEvQ"));

        let pgp = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nxcLYBGV...truncated";
        assert_eq!(redact_secrets(pgp), "[REDACTED:private-key]");
    }

    #[test]
    fn redacts_anthropic_key() {
        let s = "ANTHROPIC_API_KEY=sk-ant-api03-AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHH";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:anthropic-key]"), "got {out}");
    }

    #[test]
    fn redacts_url_password_but_keeps_the_non_secret_origin_context() {
        let s = "psql postgres://alice:p%40ss:word@db.internal:5432/app";
        let out = redact_secrets(s);
        assert_eq!(
            out,
            "psql postgres://alice:[REDACTED:url-password]@db.internal:5432/app"
        );
        assert!(!out.contains("p%40ss"));

        assert_eq!(
            redact_secrets_cow("redis://:synthetic@localhost:6379/0"),
            "redis://:[REDACTED:url-password]@localhost:6379/0"
        );

        // A URL without a password and ordinary host:port output are not
        // credentials and remain useful to the model.
        let safe = "https://example.test/path localhost:5432";
        assert_eq!(redact_secrets(safe), safe);
    }

    #[test]
    fn redacts_opaque_bearer_credentials_without_hiding_the_scheme() {
        let s = "Authorization: bEaReR mF_9.B5f-4.1JqM0X+Yz==";
        let out = redact_secrets(s);
        assert_eq!(out, "Authorization: bEaReR [REDACTED:bearer-token]");
        assert!(!out.contains("mF_9"));

        // Requiring a realistically long credential avoids eating prose and
        // CLI arguments that merely happen to follow the word "bearer".
        let safe = "document bearer abc123";
        assert_eq!(redact_secrets(safe), safe);
    }

    #[test]
    fn redacts_framed_credentials_after_a_provider_rule_matches_one_segment() {
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        for value in [
            format!("{token}.synthetic-tail"),
            format!("synthetic-prefix.{token}"),
            format!("synthetic-prefix.{token}.synthetic-tail"),
        ] {
            let input = format!(
                "Authorization: Bearer {value}\nhttps://example.test/?token={value}&keep=1"
            );
            let expected = concat!(
                "Authorization: Bearer [REDACTED:bearer-token]\n",
                "https://example.test/?token=[REDACTED:url-query-secret]&keep=1"
            );
            assert_eq!(redact_secrets_cow(&input), expected);
            assert!(matches!(redact_secrets_cow(expected), Cow::Borrowed(_)));
        }

        let complete =
            format!("Authorization: Bearer {token}\nhttps://example.test/?token={token}&keep=1");
        assert_eq!(
            redact_secrets_cow(&complete),
            concat!(
                "Authorization: Bearer [REDACTED:github-token]\n",
                "https://example.test/?token=[REDACTED:github-token]&keep=1"
            )
        );
        assert_eq!(
            redact_secrets_cow(&format!("Authorization: Bearer {token}.")),
            "Authorization: Bearer [REDACTED:github-token]."
        );
    }

    #[test]
    fn redacts_composite_credentials_in_explicit_key_headers() {
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        let authorization = "[REDACTED:authorization-credential]";
        for (header, replacement) in [
            ("Authorization: Token ", authorization),
            ("Authorization: Api-Key ", authorization),
            ("x-api-key: ", "[REDACTED:api-key]"),
        ] {
            assert_eq!(
                redact_secrets_cow(&format!("{header}{token}.synthetic-tail")),
                format!("{header}{replacement}")
            );
            assert_eq!(
                redact_secrets_cow(&format!("{header}{token}")),
                format!("{header}[REDACTED:github-token]")
            );
        }
    }

    #[test]
    fn redacts_basic_authorization_credentials() {
        let encoded = "dXNlcjp0aGlzLWlzLWEtcGFzc3dvcmQ=";
        let out = redact_secrets(&format!("Authorization: Basic {encoded}"));
        assert_eq!(out, "Authorization: Basic [REDACTED:basic-credentials]");
        assert!(!out.contains(encoded));
    }

    #[test]
    fn short_and_quoted_credentials_require_explicit_headers() {
        let input =
            r#"{"Authorization":"Basic YTpi","X-API-Key": "fixture1","Accept":"text/plain"}"#;
        let expected = r#"{"Authorization":"Basic [REDACTED:authorization-credential]","X-API-Key": "[REDACTED:api-key]","Accept":"text/plain"}"#;
        assert_eq!(redact_secrets_cow(input), expected);
        assert!(matches!(redact_secrets_cow(expected), Cow::Borrowed(_)));
        assert_eq!(
            redact_secrets_cow("X-Auth-Token: fictitious:tail\nX-Api-Key: fictitious%2Ftail"),
            "X-Auth-Token: [REDACTED:authorization-credential]\nX-Api-Key: [REDACTED:api-key]"
        );
        assert_eq!(
            redact_secrets_cow(r#"{"Authorization":"Basic dXNlcj9w\/w=="}"#),
            r#"{"Authorization":"Basic [REDACTED:authorization-credential]"}"#
        );
        for header in [
            "Proxy-Authorization: Basic ",
            "Authorization: Bearer ",
            "'authorization': 'Token ",
            "Private-Token: ",
            "X-Auth-Token:\t",
            "X-Amz-Security-Token: ",
        ] {
            let input = format!("{header}test/123+==\r\nAccept: text/plain");
            assert_eq!(
                redact_secrets_cow(&input),
                format!("{header}[REDACTED:authorization-credential]\r\nAccept: text/plain")
            );
        }
        for safe in [
            "basic YTpi and bearer test/123+==",
            "Authorization: Digest",
            "Authorization-Info: token abcdefgh",
            "X-Auth-Token-Expiry: tomorrow",
        ] {
            assert!(matches!(redact_secrets_cow(safe), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn curl_authentication_pairs_keep_other_arguments_and_commands() {
        assert!(!patterns().ascii_may_match("curl -sS https://example.test/"));
        for (input, expected) in [
            (
                "curl -fsSLu user:fixture -kvUproxy:fixture https://example.test",
                "curl -fsSLu [REDACTED:curl-user] -kvU[REDACTED:curl-user] https://example.test",
            ),
            (
                "curl -sSu alice:fixture",
                "curl -sSu [REDACTED:curl-user]",
            ),
            (
                r#"curl -sS -u "first:fixture with spaces" --proxy-user=proxy:'a;b' https://example.test"#,
                "curl -sS -u [REDACTED:curl-user] --proxy-user=[REDACTED:curl-user] https://example.test",
            ),
            (
                r#"/usr/bin/curl -uuser:escaped\ space -U proxy:one:two; sort -u host:port"#,
                "/usr/bin/curl -u[REDACTED:curl-user] -U [REDACTED:curl-user]; sort -u host:port",
            ),
            (
                "curl.exe \\\n--user 'fixture:' | other -u keep:this",
                "curl.exe \\\n--user [REDACTED:curl-user] | other -u keep:this",
            ),
            (
                "curl --user name:fixt\\\nure>log",
                "curl --user [REDACTED:curl-user]>log",
            ),
            (
                "curl -u\\\n alice:fixture https://example.test",
                "curl -u\\\n [REDACTED:curl-user] https://example.test",
            ),
            (
                "here's a sample: curl --user alice:fixture",
                "here's a sample: curl --user [REDACTED:curl-user]",
            ),
            (
                "Try `curl -u alice:fixture` now",
                "Try `curl -u [REDACTED:curl-user]` now",
            ),
            (
                "curl --user\\\r\n alice:fixture\u{a0}tail https://example.test",
                "curl --user\\\r\n [REDACTED:curl-user] https://example.test",
            ),
            (
                "curl --user=:fixture && curl -U'名字:示例'\r\nkeep",
                "curl --user=[REDACTED:curl-user] && curl -U[REDACTED:curl-user]\r\nkeep",
            ),
            (
                "curl --proxy-user 'user:cut off\nnext line",
                "curl --proxy-user [REDACTED:curl-user]\nnext line",
            ),
        ] {
            assert_eq!(redact_secrets_cow(input), expected);
            assert!(matches!(redact_secrets_cow(expected), Cow::Borrowed(_)));
        }
        for safe in [
            "curl -sS -Huser:label -duser:sample https://example.test",
            "curl --user= https://example.test",
            "sort -u host:port",
            "mycurl --user name:value",
            "other https://example.test/curl -u name:value",
            "curl --user prompt --url https://example.test",
            "curl --url https://example.test --user-agent agent:version",
            "curl --negotiate -u : https://example.test",
            "curl -- -u user:argument",
            "curl --data 'sort -u host:port' https://example.test",
            "curl https://example.test\nsort -u host:port",
        ] {
            assert!(
                matches!(redact_secrets_cow(safe), Cow::Borrowed(_)),
                "{safe}"
            );
        }
    }

    #[test]
    fn redacts_provider_specific_tokens_without_eating_common_ids() {
        let cases = [
            (
                format!("GITLAB_TOKEN=glpat-{}", "a".repeat(24)),
                "[REDACTED:gitlab-token]",
            ),
            (
                format!("HF_TOKEN=hf_{}", "A".repeat(34)),
                "[REDACTED:huggingface-token]",
            ),
            (
                format!("NPM_TOKEN=npm_{}", "b".repeat(36)),
                "[REDACTED:npm-token]",
            ),
            (
                format!("GOOGLE_API_KEY=AIza{}", "C".repeat(35)),
                "[REDACTED:google-api-key]",
            ),
            (
                format!("STRIPE_SECRET_KEY=sk_live_{}", "d".repeat(24)),
                "[REDACTED:stripe-key]",
            ),
            (
                format!("SENDGRID_API_KEY=SG.{}.{}", "E".repeat(22), "f".repeat(43)),
                "[REDACTED:sendgrid-key]",
            ),
            (
                format!("SLACK_APP_TOKEN=xapp-1-{}", "A".repeat(30)),
                "[REDACTED:slack-token]",
            ),
        ];
        for (input, marker) in cases {
            let out = redact_secrets(&input);
            assert!(out.contains(marker), "{input:?} became {out:?}");
        }

        let safe = "package hf_transformers npm_install google id AIzashort";
        assert_eq!(redact_secrets(safe), safe);
    }

    #[test]
    fn redacts_quoted_settings_and_explicit_api_key_headers() {
        let aws = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let out = redact_secrets(&format!(r#"{{"AWS_SECRET_ACCESS_KEY": "{aws}"}}"#));
        assert!(out.contains("[REDACTED:aws-secret-key]"), "got {out}");
        assert!(!out.contains(aws));

        let opaque = "opaque.new-provider-secret_1234567890";
        let out = redact_secrets(&format!(r#"{{"OPENAI_API_KEY": "{opaque}"}}"#));
        assert!(
            out.contains("OPENAI_API_KEY=[REDACTED:credential]"),
            "got {out}"
        );
        assert!(!out.contains(opaque));

        for input in [
            "Authorization: Token abcdefghijklmnopqrstuvwxyz012345",
            "X-API-Key: abcdefghijklmnopqrstuvwxyz012345",
        ] {
            let out = redact_secrets(input);
            assert!(out.contains("[REDACTED:"), "got {out}");
            assert!(!out.contains("abcdefghijklmnop"));
        }
    }

    #[test]
    fn redacts_secret_labeled_settings_and_signed_url_parameters() {
        for input in [
            "DB_PASSWORD=correct-horse-battery-staple",
            r#"{"SERVICE_CLIENT_SECRET":"opaque_secret_value_123"}"#,
            "refresh_token: abcdefghijklmnopqrstuvwxyz",
        ] {
            let out = redact_secrets(input);
            assert!(out.contains("[REDACTED:credential]"), "got {out}");
        }

        assert_eq!(
            redact_secrets(r#"DB_PASSWORD="correct horse @ battery!""#),
            "DB_PASSWORD=[REDACTED:credential]"
        );
        assert_eq!(
            redact_secrets("SERVICE_CLIENT_SECRET='opaque value: !@#$%^&*()'"),
            "SERVICE_CLIENT_SECRET=[REDACTED:credential]"
        );
        let escaped = r#"{"SERVICE_CLIENT_SECRET":"opaque p@ssword \"continued\" tail","safe":1}"#;
        let out = redact_secrets(escaped);
        assert_eq!(
            out,
            r#"{SERVICE_CLIENT_SECRET=[REDACTED:credential],"safe":1}"#
        );
        assert!(!out.contains("opaque"));
        assert!(!out.contains("continued"));

        let url = "https://storage.example/object?version=3&X-Amz-Signature=abcdef0123456789abcdef0123456789&download=1";
        assert_eq!(
            redact_secrets(url),
            "https://storage.example/object?version=3&X-Amz-Signature=[REDACTED:url-query-secret]&download=1"
        );
        assert_eq!(
            redact_secrets("https://app.example/?api-key=fixture%2Fvalue&state=ok"),
            "https://app.example/?api-key=[REDACTED:url-query-secret]&state=ok"
        );
        let fragment = "https://app.example/#access_token=opaque-token-value-123456&state=ok";
        assert!(redact_secrets(fragment).contains("#access_token=[REDACTED:url-query-secret]"));
    }

    #[test]
    fn redacts_unquoted_punctuated_and_escaped_secret_settings() {
        for (input, expected) in [
            (
                "DB_PASSWORD=p@ss:w0rd!#2026",
                "DB_PASSWORD=[REDACTED:credential]",
            ),
            (
                "DEPLOY_TOKEN=a+b=c/@d?e%f",
                "DEPLOY_TOKEN=[REDACTED:credential]",
            ),
            (
                r"SERVICE_SECRET=opaque\ value\;stillsecret ; printf keep",
                "SERVICE_SECRET=[REDACTED:credential] ; printf keep",
            ),
            (
                "DB_PASSWORD=abcdefgh; printf keep",
                "DB_PASSWORD=[REDACTED:credential]; printf keep",
            ),
        ] {
            assert_eq!(redact_secrets(input), expected);
        }

        // Generic prose and a short placeholder remain visible. The broader
        // value alphabet only activates behind an explicit credential label.
        for safe in [
            "punctuation p@ss:w0rd!#2026 in an example",
            "DATABASE_URL=postgres://db.internal/app",
            "DB_PASSWORD=example",
        ] {
            assert_eq!(redact_secrets(safe), safe);
        }
    }

    #[test]
    fn redacts_complete_compound_credential_assignments() {
        for assignment in [
            r#"DB_PASSWORD='fixture'"'"'private-suffix'"#,
            r"DB_PASSWORD='fixture'\''private-suffix'",
            r#"DB_PASSWORD=fixture"private suffix"-continuation"#,
            r#"DB_PASSWORD="fixture secret"suffix"#,
            r#"DB_PASSWORD='fixture'" private suffix""#,
            r#"DB_PASSWORD=sk-proj-syntheticfixtureABCDEFGHIJKLMNOPQRSTUVWXYZ"private suffix""#,
        ] {
            let input = format!("export {assignment}; printf 'keep this argument'");
            assert_eq!(
                redact_secrets_cow(&input),
                "export DB_PASSWORD=[REDACTED:credential]; printf 'keep this argument'"
            );
        }

        let quoted_json = r#"{"command":"export DB_PASSWORD='fixture'","safe":"keep"}"#;
        let redacted = redact_secrets_cow(quoted_json);
        let redacted: serde_json::Value = serde_json::from_str(&redacted).unwrap();
        assert_eq!(
            redacted["command"],
            "export DB_PASSWORD=[REDACTED:credential]"
        );
        assert_eq!(redacted["safe"], "keep");
        assert_eq!(
            redact_secrets_cow(
                r#"printf "%s" "set DB_PASSWORD='first'"; DB_PASSWORD='fixture'"suffix"; printf "keep""#
            ),
            r#"printf "%s" "set DB_PASSWORD=[REDACTED:credential]"; DB_PASSWORD=[REDACTED:credential]; printf "keep""#
        );

        use crate::{agent_user_prompt, prepare_agent_request, AgentProtocol, AgentRequestSpec};
        use crate::{BlockContext, ChatConfig, EnvironmentMeta, Message, Provider, Role};

        let terminal = BlockContext {
            cmd: "print the synthetic fixture".into(),
            output: r#"DB_PASSWORD='fixture'"'"'private-suffix'"#.into(),
            cwd: None,
            exit_code: 0,
            truncated: false,
        };
        let history = [Message {
            role: Role::User,
            text: agent_user_prompt(
                "Inspect this fixture.",
                &EnvironmentMeta::default(),
                Some(&terminal),
            ),
        }];
        let prepared = prepare_agent_request(
            &ChatConfig::new(Provider::Ollama),
            AgentRequestSpec::new(&history, AgentProtocol::Text),
        )
        .unwrap();
        assert!(prepared
            .request
            .body
            .contains("DB_PASSWORD=[REDACTED:credential]"));
        assert!(!prepared.request.body.contains("private-suffix"));
    }

    #[test]
    fn quoted_assignment_argument_preserves_context_across_redaction_passes() {
        for name in ["API_TOKEN", "OPENAI_API_KEY"] {
            for quote in ["'", "\""] {
                let suffix = "; printf 'run\\n' >> /tmp/fixture/validation-count";
                let input = format!(
                    "printf {quote}{name}=synthetic-validation-policy-secret-123456{quote}{suffix}"
                );
                let expected = format!("printf {quote}{name}=[REDACTED:credential]{quote}{suffix}");
                let once = redact_secrets(&input);
                assert_eq!(once, expected);
                assert_eq!(redact_secrets(&once), expected);
                assert!(matches!(redact_secrets_cow(&once), Cow::Borrowed(_)));
            }
        }
    }

    #[test]
    fn bare_credential_values_preserve_paired_name_quotes() {
        for name in ["API_TOKEN", "OPENAI_API_KEY"] {
            for quote in ["'", "\""] {
                let input = format!("{quote}{name}{quote}: synthetic-bare-credential-value");
                let expected = format!("{quote}{name}{quote}=[REDACTED:credential]");
                let once = redact_secrets(&input);
                assert_eq!(once, expected);
                assert_eq!(redact_secrets(&once), expected);
                assert!(matches!(redact_secrets_cow(&once), Cow::Borrowed(_)));
            }
        }
    }

    #[test]
    fn redaction_is_idempotent() {
        let input =
            "Authorization: Bearer opaque-token-value-123456 https://x.test/?sig=abcdef0123456789";
        let once = redact_secrets(input);
        let twice = redact_secrets(&once);
        assert_eq!(twice, once);
        assert!(matches!(redact_secrets_cow(&once), Cow::Borrowed(_)));
    }

    #[test]
    fn does_not_redact_short_git_sha_or_plain_uuid() {
        // Common content we MUST leave alone.
        let s = "commit deadbeefcafef00d1234567890abcdef01234567 (HEAD -> main)\nuuid: 550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(redact_secrets(s), s);
    }

    #[test]
    fn multiple_secrets_in_same_input_all_redacted() {
        let s = "AKIAIOSFODNN7EXAMPLE then ghp_1234567890abcdefghijABCDEFGHIJ123456 done";
        let out = redact_secrets(s);
        assert!(out.contains("[REDACTED:aws-access-key]"));
        assert!(out.contains("[REDACTED:github-token]"));
        assert!(!out.contains("AKIA"));
        assert!(!out.contains("ghp_"));
    }
}
