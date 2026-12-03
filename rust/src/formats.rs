//! Output formats: json, csv, ndjson (SPEC section 10).

use crate::canonical;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Ndjson,
}

impl Format {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Ndjson => "ndjson",
        }
    }
}

/// The format to use, or `None` when the requested one is unsupported (answer 400).
pub fn negotiate(format: Option<&str>, accept: Option<&str>, allow_ndjson: bool) -> Option<Format> {
    if let Some(f) = format.map(|f| f.trim().to_lowercase()).filter(|f| !f.is_empty()) {
        return match f.as_str() {
            "json" => Some(Format::Json),
            "csv" => Some(Format::Csv),
            "ndjson" if allow_ndjson => Some(Format::Ndjson),
            _ => None,
        };
    }
    let wants_ndjson = accept.is_some_and(|a| {
        a.split(',').any(|p| matches!(p.split(';').next().unwrap_or("").trim().to_lowercase().as_str(), "application/x-ndjson" | "application/ndjson"))
    });
    Some(if allow_ndjson && wants_ndjson { Format::Ndjson } else { Format::Json })
}

fn cell(v: Option<&Value>) -> String {
    let s = match v {
        None | Some(Value::Null) => return String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => canonical::to_string(other),
    };
    if s.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// RFC 4180: CRLF after every row including the last. `rows` are JSON objects.
pub fn to_csv(columns: &[&str], rows: &[Value]) -> String {
    let mut out = columns.iter().map(|c| cell(Some(&Value::String((*c).to_owned())))).collect::<Vec<_>>().join(",");
    out.push_str("\r\n");
    for r in rows {
        out.push_str(&columns.iter().map(|c| cell(r.get(*c))).collect::<Vec<_>>().join(","));
        out.push_str("\r\n");
    }
    out
}

pub fn to_ndjson(rows: &[Value]) -> String {
    rows.iter().map(|r| canonical::to_string(r) + "\n").collect()
}
