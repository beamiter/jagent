//! JSON decoding shared by untrusted model-response and action boundaries.
//!
//! `serde_json::Value` normally keeps the last value for a repeated object
//! member. That is convenient for many application payloads, but it makes an
//! agent protocol ambiguous: another JSON implementation may keep the first
//! value, so the same bytes can name two different commands or completion
//! states. An allocation-light preflight retains only the names in each open
//! object while validating the complete structure and excluding private
//! decoder escape hatches. The ordinary `serde_json::Value` decoder then
//! constructs the single retained response tree under a feature-independent
//! ambiguity contract.

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt;
use std::io::{self, Write};

const DUPLICATE_MEMBER: &str = "duplicate JSON object member";
const RESERVED_MEMBER: &str = "reserved JSON object member";
const SERDE_JSON_RAW_VALUE_MEMBER: &str = "$serde_json::private::RawValue";
const SERDE_JSON_NUMBER_MEMBER: &str = "$serde_json::private::Number";
const INLINE_OBJECT_MEMBERS: usize = 8;

/// Count compact JSON bytes without storing output, stopping at the byte limit.
pub(crate) fn encoded_len(
    value: &(impl Serialize + ?Sized),
    limit: usize,
) -> Result<usize, serde_json::Error> {
    struct CountingWriter {
        bytes: usize,
        limit: usize,
    }

    impl Write for CountingWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            if buffer.len() > self.limit.saturating_sub(self.bytes) {
                return Err(io::Error::other("encoded JSON byte limit exceeded"));
            }
            self.bytes += buffer.len();
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut writer = CountingWriter { bytes: 0, limit };
    serde_json::to_writer(&mut writer, value)?;
    Ok(writer.bytes)
}

/// Validate one complete JSON value and reject duplicate object members at
/// every depth without retaining a decoded [`serde_json::Value`] tree.
///
/// Object names are compared after JSON string decoding, so escaped and plain
/// spellings of the same name are duplicates. Literal serde_json RawValue and
/// Number sentinel members are rejected because feature-unified `Value`
/// decoding can reinterpret the enclosing object. Errors are intentionally
/// generic and never reflect an untrusted member name. This is a structural
/// preflight: callers must still enforce their raw-input byte ceiling first and
/// deserialize into their schema only after it succeeds.
pub fn validate_no_duplicate_members(input: &[u8]) -> Result<(), serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_slice(input);
    NoDuplicateMembers::deserialize(&mut deserializer)?;
    deserializer.end()
}

pub(crate) fn from_slice(input: &[u8]) -> Result<Value, serde_json::Error> {
    validate_no_duplicate_members(input)?;
    serde_json::from_slice(input)
}

pub(crate) fn from_str(input: &str) -> Result<Value, serde_json::Error> {
    from_slice(input.as_bytes())
}

/// Validate one complete top-level object and reject duplicate members at
/// every depth without retaining a decoded value tree.
pub(crate) fn validate_object(input: &[u8]) -> Result<(), serde_json::Error> {
    // With serde_json's `arbitrary_precision` feature, numbers are presented
    // to generic visitors through an internal map representation. Requiring
    // the JSON object delimiter before recursive validation keeps this shape
    // check feature-independent and avoids scanning rejected arrays/scalars.
    if input
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'{')
    {
        validate_no_duplicate_members(input)
    } else {
        Err(<serde_json::Error as de::Error>::custom(
            "expected a JSON object",
        ))
    }
}

struct NoDuplicateMembers;

impl<'de> Deserialize<'de> for NoDuplicateMembers {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer
            .deserialize_any(NoDuplicateMembersVisitor)
            .map(|()| Self)
    }
}

struct NoDuplicateMembersVisitor;

impl<'de> Visitor<'de> for NoDuplicateMembersVisitor {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object members")
    }

    fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_str<E>(self, _value: &str) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_string<E>(self, _value: String) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(())
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        while sequence.next_element::<NoDuplicateMembers>()?.is_some() {}
        Ok(())
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        // Most provider and action objects have only a few keys. Keep their
        // names on the stack and borrow unescaped names from the JSON input.
        let mut inline: [Cow<'de, str>; INLINE_OBJECT_MEMBERS] = Default::default();
        let mut len = 0;
        let mut members: Option<HashSet<Cow<'de, str>>> = None;
        while let Some(member) = object.next_key_seed(MemberOrigin)? {
            let Some(member) = member else {
                // The arbitrary_precision deserializer has already read a
                // number from the wire and presents its spelling as a map.
                object.next_value::<de::IgnoredAny>()?;
                continue;
            };
            if matches!(
                member.as_ref(),
                SERDE_JSON_RAW_VALUE_MEMBER | SERDE_JSON_NUMBER_MEMBER
            ) {
                return Err(de::Error::custom(RESERVED_MEMBER));
            }
            let unique = if let Some(members) = &mut members {
                members.insert(member)
            } else if inline[..len].contains(&member) {
                false
            } else if len < inline.len() {
                inline[len] = member;
                len += 1;
                true
            } else {
                let mut all = HashSet::with_capacity(INLINE_OBJECT_MEMBERS + 1);
                all.extend(std::mem::take(&mut inline));
                all.insert(member);
                members = Some(all);
                true
            };
            if !unique {
                // Do not reflect a provider/model-controlled member name in
                // logs. Stop before decoding the duplicate's value too.
                return Err(de::Error::custom(DUPLICATE_MEMBER));
            }
            object.next_value::<NoDuplicateMembers>()?;
        }
        Ok(())
    }
}

struct MemberOrigin;

impl<'de> DeserializeSeed<'de> for MemberOrigin {
    type Value = Option<Cow<'de, str>>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // serde_json's real object keys enter via visit_some. Its synthetic
        // arbitrary-precision number key forwards deserialize_option directly
        // to a borrowed string visitor. This distinguishes the source types
        // even when a literal object key has the same spelling.
        deserializer.deserialize_option(self)
    }
}

impl<'de> Visitor<'de> for MemberOrigin {
    type Value = Option<Cow<'de, str>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object member")
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        MemberName.deserialize(deserializer).map(Some)
    }

    fn visit_borrowed_str<E>(self, member: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if member == SERDE_JSON_NUMBER_MEMBER {
            Ok(None)
        } else {
            Err(E::custom(RESERVED_MEMBER))
        }
    }
}

struct MemberName;

impl<'de> DeserializeSeed<'de> for MemberName {
    type Value = Cow<'de, str>;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for MemberName {
    type Value = Cow<'de, str>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object member name")
    }

    fn visit_borrowed_str<E>(self, member: &'de str) -> Result<Self::Value, E> {
        Ok(Cow::Borrowed(member))
    }

    fn visit_str<E>(self, member: &str) -> Result<Self::Value, E> {
        Ok(Cow::Owned(member.to_owned()))
    }

    fn visit_string<E>(self, member: String) -> Result<Self::Value, E> {
        Ok(Cow::Owned(member))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unique_decoder_matches_serde_json_for_unambiguous_values() {
        let inputs = [
            "null",
            "true",
            "-9223372036854775808",
            "18446744073709551615",
            "18446744073709551616",
            "1.25e10",
            "1.2345678901234567890123456789",
            r#""text""#,
            r#"[null,true,7,"text",{"nested":[1,2,3]}]"#,
            r#"{"text":"hello","nested":{"enabled":true},"empty":[]}"#,
        ];

        for input in inputs {
            assert_eq!(
                from_str(input).unwrap(),
                serde_json::from_str::<Value>(input).unwrap(),
                "{input}"
            );
        }
    }

    #[test]
    fn duplicate_members_fail_at_every_depth_without_echoing_the_name() {
        let cases = [
            r#"{"command":"safe","command":"dangerous"}"#,
            r#"{"outer":{"finish_reason":"stop","finish_reason":"length"}}"#,
            r#"[{"tool_calls":[],"tool_calls":[{"function":{}}]}]"#,
            r#"{"command":"safe","\u0063ommand":"dangerous"}"#,
        ];

        for input in cases {
            let error = from_str(input).unwrap_err().to_string();
            assert!(error.contains(DUPLICATE_MEMBER), "{input}: {error}");
            assert!(!error.contains("command"), "{error}");
            assert!(!error.contains("finish_reason"), "{error}");
            assert!(!error.contains("tool_calls"), "{error}");
        }

        assert_eq!(
            from_str(&json!({"command": "safe"}).to_string()).unwrap(),
            json!({"command": "safe"})
        );
    }

    #[test]
    fn wide_objects_preserve_earlier_and_later_member_checks() {
        let fields = (0..=INLINE_OBJECT_MEMBERS)
            .map(|index| format!("\"key{index}\":{index}"))
            .collect::<Vec<_>>()
            .join(",");
        let input = format!("{{{fields}}}");
        assert_eq!(
            from_str(&input).unwrap(),
            serde_json::from_str::<Value>(&input).unwrap()
        );
        for key in [
            r#"\u006bey0"#.to_owned(),
            format!("key{INLINE_OBJECT_MEMBERS}"),
        ] {
            let input = format!("{{{fields},\"{key}\":null}}");
            let error = from_str(&input).unwrap_err().to_string();
            assert!(error.contains(DUPLICATE_MEMBER), "{error}");
        }
        let input = format!(r#"{{{fields},"\u0024serde_json::private::RawValue":"{{}}"}}"#);
        let error = from_str(&input).unwrap_err().to_string();
        assert!(error.contains(RESERVED_MEMBER), "{error}");
    }

    #[test]
    fn raw_value_private_sentinel_cannot_reparse_unchecked_json() {
        let input = r#"{"$serde_json::private::RawValue":"{\"command\":\"safe\",\"command\":\"dangerous\"}"}"#;

        // This assertion pins the `raw_value` feature path: native
        // Value decoding reparses the string and silently retains the last
        // duplicate. jagent must stop before that decoder runs.
        assert_eq!(
            serde_json::from_str::<Value>(input).unwrap(),
            json!({"command": "dangerous"})
        );

        let error = validate_no_duplicate_members(input.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(error.contains(RESERVED_MEMBER), "{error}");
        assert!(!error.contains("RawValue"), "{error}");
        assert!(!error.contains("serde_json"), "{error}");
        assert!(from_str(input).is_err());
    }

    #[test]
    fn literal_number_sentinel_cannot_turn_an_object_into_a_number() {
        let input = r#"{"outer":{"$serde_json::private::Number":"1"}}"#;
        assert_eq!(
            serde_json::from_str::<Value>(input).unwrap(),
            json!({"outer": 1})
        );
        for input in [
            input,
            r#"[{"\u0024serde_json::private::Number":"1"}]"#,
            r#"{"first":true,"$serde_json::private::Number":"1"}"#,
        ] {
            let error = validate_no_duplicate_members(input.as_bytes())
                .unwrap_err()
                .to_string();
            assert!(error.contains(RESERVED_MEMBER), "{error}");
            assert!(!error.contains("private"), "{error}");
        }

        let genuine = r#"{"outer":[0,1.234567890123456789,18446744073709551616,1e100]}"#;
        assert_eq!(
            from_str(genuine).unwrap(),
            serde_json::from_str::<Value>(genuine).unwrap()
        );
    }

    #[test]
    fn raw_value_sentinel_is_reserved_independent_of_spelling_or_position() {
        for input in [
            r#"{"safe":true,"$serde_json::private::RawValue":"{}"}"#,
            r#"{"nested":{"\u0024serde_json::private::RawValue":"[]"}}"#,
        ] {
            assert!(validate_no_duplicate_members(input.as_bytes()).is_err());
        }

        let near_miss = r#"{"$serde_json::private::RawValues":"ordinary"}"#;
        validate_no_duplicate_members(near_miss.as_bytes()).unwrap();
        assert_eq!(
            from_str(near_miss).unwrap(),
            json!({"$serde_json::private::RawValues": "ordinary"})
        );
    }

    #[test]
    fn trailing_or_malformed_input_stays_invalid() {
        for input in [r#"{"ok":true} trailing"#, r#"{"ok":true"#] {
            assert!(from_str(input).is_err(), "{input}");
        }
    }

    #[test]
    fn object_preflight_requires_one_object_and_checks_nested_members() {
        validate_object(br#"{"messages":[{"role":"user","content":"hello"}]}"#).unwrap();

        for input in [
            br#"[]"#.as_slice(),
            br#"18446744073709551616"#.as_slice(),
            br#"1.2345678901234567890123456789"#.as_slice(),
            br#"{"messages":[{"content":"safe","content":"different"}]}"#.as_slice(),
            br#"{"tools":[{"function":{"name":"run","\u006eame":"say"}}]}"#.as_slice(),
            br#"{"ok":true} trailing"#.as_slice(),
        ] {
            assert!(validate_object(input).is_err(), "{input:?}");
        }
    }
}
