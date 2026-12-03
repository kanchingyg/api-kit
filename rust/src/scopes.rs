//! Scopes and registries (SPEC section 2).

use crate::store::{err, Result};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Registry {
    pub defaults: Vec<String>,
    pub allowed: Vec<String>,
}

impl Registry {
    pub fn new<S: AsRef<str>>(defaults: &[S], allowed: &[S]) -> Result<Self> {
        let d: Vec<String> = defaults.iter().map(|s| s.as_ref().to_owned()).collect();
        let a: Vec<String> = allowed.iter().map(|s| s.as_ref().to_owned()).collect();
        if !d.iter().all(|s| a.contains(s)) {
            return err("defaults must be a subset of allowed");
        }
        Ok(Self { defaults: d, allowed: a })
    }

    /// `None` means defaults. Trim, drop empties and duplicates, keep order. Unknown is an error.
    pub fn normalize<S: AsRef<str>>(&self, scopes: Option<&[S]>) -> Result<Vec<String>> {
        let Some(scopes) = scopes else { return Ok(self.defaults.clone()) };
        let mut out: Vec<String> = Vec::new();
        for s in scopes {
            let s = s.as_ref().trim();
            if s.is_empty() || out.iter().any(|o| o == s) {
                continue;
            }
            if !self.allowed.iter().any(|a| a == s) {
                return err(format!("unknown scope: {s}"));
            }
            out.push(s.to_owned());
        }
        Ok(out)
    }

    /// Scopes of a stored column. NULL, empty or unparseable means defaults, never everything.
    pub fn granted(&self, stored: Option<&str>) -> Vec<String> {
        let Some(raw) = stored.filter(|s| !s.is_empty()) else { return self.defaults.clone() };
        match serde_json::from_str::<Value>(raw) {
            Ok(Value::Array(items)) => items.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect(),
            _ => self.defaults.clone(),
        }
    }
}

pub fn has_all<G: AsRef<str>, R: AsRef<str>>(granted: &[G], required: &[R]) -> bool {
    required.iter().all(|r| granted.iter().any(|g| g.as_ref() == r.as_ref()))
}
