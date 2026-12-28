//! Canonical JSON: the one byte string a JSON value is signed as.
//!
//! A signature covers bytes, not meaning, so signer and verifier must turn the same value into
//! the same bytes. Here that is: object keys sorted by their UTF-16 code units (what JavaScript's
//! `sort()` does, so `@pam/core` writes the very same bytes), no whitespace, strings escaped as
//! `JSON.stringify` and `serde_json` both escape them, and integers only. Sorting is done here,
//! by hand, so it does not depend on whether some other crate in the build switched on
//! `serde_json/preserve_order`.

use serde_json::Value;

/// `value` as canonical JSON, or `None` when it holds a number that is not an integer from
/// -(2^53 - 1) to 2^53 - 1. A float has more than one spelling, and JavaScript rounds the integers
/// beyond those, so neither has a place in signed bytes. Zero with a minus sign is `0`, as
/// `JSON.stringify` writes it.
#[must_use]
pub fn canonical_json(value: &Value) -> Option<String> {
    let mut out = String::new();
    write(value, &mut out)?;
    Some(out)
}

/// The largest integer that JavaScript reads without rounding it: 2^53 - 1.
const MAX_INTEGER: u64 = (1 << 53) - 1;

fn write(value: &Value, out: &mut String) -> Option<()> {
    match value {
        Value::Number(n) => {
            // The answer must not change when some other crate in the build switches on
            // `serde_json/arbitrary_precision`: the one of `is_f64` does, and so does whether
            // `-0` arrives here with its sign.
            if n.as_f64().is_some_and(|f| f == 0.0 && f.is_sign_negative()) {
                out.push('0');
                return Some(());
            }
            let integer = n.as_i64().filter(|i| i.unsigned_abs() <= MAX_INTEGER)?;
            let text = integer.to_string();
            if text != n.to_string() {
                return None;
            }
            out.push_str(&text);
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(key).ok()?);
                out.push(':');
                write(map.get(key)?, out)?;
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out)?;
            }
            out.push(']');
        }
        scalar => out.push_str(&serde_json::to_string(scalar).ok()?),
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keys_are_sorted_at_every_depth_and_nothing_is_padded() {
        let v = json!({"b": 1, "a": {"z": [true, null, "x"], "y": -2}});
        assert_eq!(
            canonical_json(&v).unwrap(),
            r#"{"a":{"y":-2,"z":[true,null,"x"]},"b":1}"#
        );
    }

    /// UTF-16 order, as JavaScript sorts: an astral character (a surrogate pair, 0xD8xx) comes
    /// BEFORE U+FFFD, although its code point is larger.
    #[test]
    fn keys_sort_like_javascript() {
        let v = json!({"\u{fffd}": 1, "\u{1f600}": 2});
        assert_eq!(canonical_json(&v).unwrap(), "{\"\u{1f600}\":2,\"\u{fffd}\":1}");
    }

    #[test]
    fn strings_are_escaped_like_json_stringify() {
        let v = json!({"k": "a\"b\\c\n\u{1}ñ"});
        assert_eq!(canonical_json(&v).unwrap(), "{\"k\":\"a\\\"b\\\\c\\n\\u0001ñ\"}");
    }

    #[test]
    fn a_float_has_no_canonical_form() {
        assert_eq!(canonical_json(&json!({"x": 1.5})), None);
        assert_eq!(canonical_json(&json!([1, 2.0])), None);
    }

    /// The same answer whichever features of `serde_json` the build has: CI also runs this test
    /// with `arbitrary_precision`, which keeps the text of a number instead of its value.
    #[test]
    fn only_integers_that_javascript_reads_exactly_have_a_canonical_form() {
        let of = |text: &str| canonical_json(&serde_json::from_str(text).unwrap());
        for good in ["0", "-1", "9007199254740991", "-9007199254740991"] {
            assert_eq!(of(good).as_deref(), Some(good));
        }
        for bad in [
            "9007199254740992",
            "-9007199254740992",
            "18446744073709551615",
            "18446744073709551616",
            "0.0",
            "1e2",
            "1.0",
        ] {
            assert_eq!(of(bad), None, "{bad}");
        }
        for zero in ["-0", "-0.0"] {
            assert_eq!(of(zero).as_deref(), Some("0"), "{zero}");
        }
        // Too large for a float: without `arbitrary_precision`, serde_json does not even read it.
        if let Ok(huge) = serde_json::from_str("1e999") {
            assert_eq!(canonical_json(&huge), None);
        }
    }
}
