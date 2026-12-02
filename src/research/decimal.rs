//! Exact decimal comparisons for validated research number tokens.

use serde_json::value::RawValue;
use std::cmp::Ordering;

#[derive(Clone, Copy)]
pub(super) enum Minimum {
    Signed,
    NonNegative,
    Tenth,
}

pub(super) fn within_fixed_bounds(raw: &RawValue, decoded: f64, minimum: Minimum) -> bool {
    const MAX_MAGNITUDE: f64 = 1e100;
    let lower = match minimum {
        Minimum::Signed => -MAX_MAGNITUDE,
        Minimum::NonNegative => 0.0,
        Minimum::Tenth => 0.1,
    };
    if !decoded.is_finite() || decoded < lower || decoded > MAX_MAGNITUDE {
        return false;
    }

    // Correctly rounded decoding can only hide an out-of-range decimal at a bound.
    let at_maximum_magnitude = decoded.abs() == MAX_MAGNITUDE;
    if !at_maximum_magnitude && decoded != lower {
        return true;
    }
    let Some(exact) = DecimalScore::from_raw(raw) else {
        return false;
    };
    if at_maximum_magnitude {
        return exact.magnitude_to_power_of_ten(100) != Ordering::Greater;
    }

    match minimum {
        Minimum::Signed => true,
        Minimum::NonNegative => !exact.negative,
        Minimum::Tenth => !exact.negative && exact.magnitude_to_power_of_ten(-1) != Ordering::Less,
    }
}

struct DecimalScore<'a> {
    negative: bool,
    significant_digits: &'a str,
    exponent: &'a str,
    adjustment: i64,
}

impl<'a> DecimalScore<'a> {
    fn from_raw(raw: &'a RawValue) -> Option<Self> {
        let raw = raw.get();
        let (negative, magnitude) = raw
            .strip_prefix('-')
            .map_or((false, raw), |magnitude| (true, magnitude));
        // RawValue already validates JSON syntax. Do not treat a string or
        // feature-dependent object representation as a numeric lexeme.
        if !magnitude.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return None;
        }
        let (mantissa, exponent) = magnitude.split_once(['e', 'E']).unwrap_or((magnitude, "0"));
        let nonzero = |c: char| matches!(c, '1'..='9');
        let Some(start) = mantissa.find(nonzero) else {
            return Some(Self {
                negative: false,
                significant_digits: "",
                exponent: "0",
                adjustment: 0,
            });
        };
        let end = mantissa
            .rfind(nonzero)
            .expect("mantissa has a nonzero digit")
            + 1;
        let fractional_digits = mantissa
            .split_once('.')
            .map_or(0, |(_, fraction)| fraction.len());
        let trailing_zeros = mantissa[end..].bytes().filter(|&byte| byte == b'0').count();
        Some(Self {
            negative,
            significant_digits: &mantissa[start..end],
            exponent,
            adjustment: trailing_zeros as i64 - fractional_digits as i64,
        })
    }

    fn digits(&self) -> impl Iterator<Item = u8> + '_ {
        self.significant_digits.bytes().filter(|&byte| byte != b'.')
    }

    fn magnitude_to_power_of_ten(&self, power: i64) -> Ordering {
        if self.significant_digits.is_empty() {
            return Ordering::Less;
        }
        // The bounded mantissa cannot offset an exponent outside the i64 range.
        let exponent = match self.exponent.parse::<i64>() {
            Ok(exponent) => exponent,
            Err(_) if self.exponent.starts_with('-') => return Ordering::Less,
            Err(_) => return Ordering::Greater,
        };
        let order =
            i128::from(exponent) + i128::from(self.adjustment) + self.digits().count() as i128 - 1;
        match order.cmp(&i128::from(power)) {
            Ordering::Equal if self.significant_digits != "1" => Ordering::Greater,
            comparison => comparison,
        }
    }
}

pub(super) fn exact_score_eq(a: &RawValue, b: &RawValue) -> bool {
    let (Some(a), Some(b)) = (DecimalScore::from_raw(a), DecimalScore::from_raw(b)) else {
        return false;
    };
    a.negative == b.negative
        && a.digits().eq(b.digits())
        && adjusted_exponents_equal(a.exponent, a.adjustment, b.exponent, b.adjustment)
}

fn adjusted_exponents_equal(a: &str, a_shift: i64, b: &str, b_shift: i64) -> bool {
    if let (Ok(a), Ok(b)) = (a.parse::<i64>(), b.parse::<i64>()) {
        return i128::from(a) + i128::from(a_shift) == i128::from(b) + i128::from(b_shift);
    }
    // At least one magnitude is beyond i64. Opposite signs cannot be made
    // equal by shifting by lengths within the request byte cap.
    let negative = a.starts_with('-');
    if negative != b.starts_with('-') {
        return false;
    }
    let digits = |exponent: &str| {
        exponent
            .trim_start_matches(['+', '-'])
            .trim_start_matches('0')
            .len()
    };
    let width = digits(a).max(digits(b));
    let mut carry = if negative {
        b_shift - a_shift
    } else {
        a_shift - b_shift
    };
    let a = a
        .bytes()
        .rev()
        .take(digits(a))
        .chain(std::iter::repeat(b'0'));
    let b = b
        .bytes()
        .rev()
        .take(digits(b))
        .chain(std::iter::repeat(b'0'));
    for (a, b) in a.zip(b).take(width) {
        let sum = i64::from(a - b'0') + carry;
        if sum.rem_euclid(10) != i64::from(b - b'0') {
            return false;
        }
        carry = sum.div_euclid(10);
    }
    carry == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(token: &str) -> &RawValue {
        serde_json::from_str(token).unwrap()
    }

    #[test]
    fn fixed_bounds_distinguish_decimals_rounding_to_the_same_float() {
        for (minimum, token, accepted) in [
            (Minimum::Tenth, "1.00E-1", true),
            (Minimum::Tenth, "0.100000000000000000001", true),
            (Minimum::Tenth, "0.099999999999999999999", false),
            (Minimum::Tenth, "0", false),
            (Minimum::Signed, "-9.999999999999999999e99", true),
            (Minimum::Signed, "-10.0e99", true),
            (Minimum::Signed, "-1.00000000000000001E100", false),
            (Minimum::NonNegative, "9.999999999999999999e99", true),
            (Minimum::NonNegative, "10.0e99", true),
            (Minimum::NonNegative, "1.00000000000000001E100", false),
            (Minimum::Signed, "1e101", false),
            (Minimum::Signed, "1e999", false),
        ] {
            let decoded = token.parse::<f64>().unwrap();
            assert_eq!(
                within_fixed_bounds(raw(token), decoded, minimum),
                accepted,
                "{token}"
            );
        }
    }

    #[test]
    fn fixed_bounds_distinguish_signed_zero_from_negative_underflow() {
        for token in ["0", "-0.0", "-0E+99999999999999999999999999", "1e-999"] {
            assert!(within_fixed_bounds(
                raw(token),
                token.parse::<f64>().unwrap(),
                Minimum::NonNegative,
            ));
        }
        for token in ["-1e-999", "-1e-99999999999999999999999999"] {
            let decoded = token.parse::<f64>().unwrap();
            assert_eq!(decoded, 0.0);
            assert!(!within_fixed_bounds(
                raw(token),
                decoded,
                Minimum::NonNegative
            ));
            assert!(within_fixed_bounds(raw(token), decoded, Minimum::Signed));
        }
    }

    #[test]
    fn exact_decimal_comparisons_accept_exponents_outside_i64() {
        assert!(exact_score_eq(
            raw("1e-99999999999999999999"),
            raw("10e-100000000000000000000"),
        ));
        assert!(!exact_score_eq(raw("1e-99999999999999999999"), raw("0")));
        for (token, expected) in [
            ("1e+99999999999999999999", Ordering::Greater),
            ("1e-99999999999999999999", Ordering::Less),
        ] {
            let score = DecimalScore::from_raw(raw(token)).unwrap();
            assert_eq!(score.magnitude_to_power_of_ten(100), expected);
        }
    }
}
