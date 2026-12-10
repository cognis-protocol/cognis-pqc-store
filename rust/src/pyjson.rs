// SPDX-License-Identifier: Apache-2.0
//! JSON output byte-identical to Python's `json.dumps` with `sort_keys=True`
//! and the default `ensure_ascii=True`.
//!
//! * [`canonical`] = `separators=(",", ":")` -- the key file wrap AAD (keys.py `_canonical`).
//! * [`spaced`]    = default separators `", "` / `": "` -- the wrapped private block.
//! * [`pretty`]    = `indent=2` -- key files and CLI reports.

use serde_json::{Map, Number, Value};
use std::fmt::Write as _;

/// Python string escaping with `ensure_ascii=True`: everything outside
/// printable ASCII 0x20..0x7e becomes `\uXXXX` (lowercase hex, UTF-16
/// surrogate pairs above the BMP).
pub fn escape_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut buf = [0u16; 2];
                for unit in ch.encode_utf16(&mut buf) {
                    let _ = write!(out, "\\u{:04x}", unit);
                }
            }
        }
    }
    out.push('"');
}

fn number(n: &Number, strict: bool) -> Option<String> {
    if let Some(i) = n.as_i64() {
        Some(i.to_string())
    } else if let Some(u) = n.as_u64() {
        Some(u.to_string())
    } else if strict {
        // Python's float repr differs from Rust's; refuse rather than guess.
        None
    } else {
        Some(n.to_string())
    }
}

fn sorted(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut items: Vec<(&String, &Value)> = map.iter().collect();
    // Rust `str` ordering is byte order of UTF-8 == Unicode code point order,
    // which is what Python's `sorted()` on `str` keys uses.
    items.sort_by(|a, b| a.0.cmp(b.0));
    items
}

fn flat(v: &Value, item_sep: &str, key_sep: &str, out: &mut String) -> Option<()> {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number(n, true)?),
        Value::String(s) => escape_str(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                flat(item, item_sep, key_sep, out)?;
            }
            out.push(']');
        }
        Value::Object(m) => {
            out.push('{');
            for (i, (k, item)) in sorted(m).into_iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                escape_str(k, out);
                out.push_str(key_sep);
                flat(item, item_sep, key_sep, out)?;
            }
            out.push('}');
        }
    }
    Some(())
}

/// `json.dumps(v, sort_keys=True, separators=(",", ":"))`. `None` if the
/// value holds a non-integer number (never written by this package).
pub fn canonical(v: &Value) -> Option<String> {
    let mut out = String::new();
    flat(v, ",", ":", &mut out)?;
    Some(out)
}

/// `json.dumps(v, sort_keys=True)` (default separators).
pub fn spaced(v: &Value) -> Option<String> {
    let mut out = String::new();
    flat(v, ", ", ": ", &mut out)?;
    Some(out)
}

fn pretty_into(v: &Value, level: usize, out: &mut String) {
    let pad = |out: &mut String, n: usize| {
        for _ in 0..n {
            out.push_str("  ");
        }
    };
    match v {
        Value::Array(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i, item) in a.iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                pad(out, level + 1);
                pretty_into(item, level + 1, out);
            }
            out.push('\n');
            pad(out, level);
            out.push(']');
        }
        Value::Object(m) if !m.is_empty() => {
            out.push_str("{\n");
            for (i, (k, item)) in sorted(m).into_iter().enumerate() {
                if i > 0 {
                    out.push_str(",\n");
                }
                pad(out, level + 1);
                escape_str(k, out);
                out.push_str(": ");
                pretty_into(item, level + 1, out);
            }
            out.push('\n');
            pad(out, level);
            out.push('}');
        }
        Value::Number(n) => out.push_str(&number(n, false).unwrap_or_default()),
        other => {
            let _ = flat(other, ", ", ": ", out);
        }
    }
}

/// `json.dumps(v, indent=2, sort_keys=True)`.
pub fn pretty(v: &Value) -> String {
    let mut out = String::new();
    pretty_into(v, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn prop_canonical_matches_python_json_dumps() {
        // Expected strings produced by CPython 3.12:
        // json.dumps(v, sort_keys=True, separators=(",", ":"))
        let v = json!({"b": 1, "a": {"z": [1, "x"], "y": null}, "é": "ü😀\n\"\\\u{7f}", "c": true});
        assert_eq!(
            canonical(&v).as_deref(),
            Some(r#"{"a":{"y":null,"z":[1,"x"]},"b":1,"c":true,"|u00e9":"|u00fc|ud83d|ude00|n|"|||u007f"}"#.replace('|', &char::from(92u8).to_string()).as_str())
        );
        assert_eq!(spaced(&json!({"x25519_sk": "A", "mlkem_dk": "B"})).as_deref(), Some(r#"{"mlkem_dk": "B", "x25519_sk": "A"}"#));
        assert_eq!(canonical(&json!({"f": 1.5})), None);
    }

    #[test]
    fn prop_pretty_matches_python_indent2() {
        let v = json!({"b": [], "a": {"k": [1, 2]}, "c": {}});
        assert_eq!(pretty(&v), "{\n  \"a\": {\n    \"k\": [\n      1,\n      2\n    ]\n  },\n  \"b\": [],\n  \"c\": {}\n}");
    }
}
