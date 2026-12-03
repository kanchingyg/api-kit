//! Canonical JSON, RFC 8785 (SPEC section 6). Numbers follow ECMAScript Number::toString,
//! built from the shortest round-trip digits (never serde_json's float output).

use crate::store::{err, Result};
use serde_json::Value;

/// ECMAScript `Number::toString` for a finite f64.
pub fn number(v: f64) -> Result<String> {
    if !v.is_finite() {
        return err("NaN and Infinity are not allowed");
    }
    if v == 0.0 {
        return Ok("0".into());
    }
    let sci = format!("{:e}", v.abs()); // shortest digits, e.g. "7.3e3"
    let (mant, exp) = sci.split_once('e').expect("LowerExp always has an exponent");
    let digits: String = mant.chars().filter(|c| *c != '.').collect();
    let digits = digits.trim_end_matches('0');
    let k = digits.len() as i32;
    let n = exp.parse::<i32>().expect("exponent") + 1;
    let body = if k <= n && n <= 21 {
        format!("{digits}{}", "0".repeat((n - k) as usize))
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", "0".repeat((-n) as usize))
    } else {
        let e = n - 1;
        let m = if k > 1 { format!("{}.{}", &digits[..1], &digits[1..]) } else { digits.to_owned() };
        format!("{m}e{}{}", if e >= 0 { "+" } else { "-" }, e.abs())
    };
    Ok(if v < 0.0 { format!("-{body}") } else { body })
}

fn string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let s = match (n.as_i64(), n.as_u64()) {
                (Some(i), _) if i.unsigned_abs() <= 1 << 53 => i.to_string(),
                (_, Some(u)) if u <= 1 << 53 => u.to_string(),
                _ => number(n.as_f64().unwrap_or(0.0)).unwrap_or_else(|_| "0".into()),
            };
            out.push_str(&s);
        }
        Value::String(s) => string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(x, out);
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16())); // UTF-16 code unit order
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                string(k, out);
                out.push(':');
                write(&o[k], out);
            }
            out.push('}');
        }
    }
}

pub fn to_string(v: &Value) -> String {
    let mut out = String::new();
    write(v, &mut out);
    out
}
