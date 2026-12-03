mod common;

use api_kit::envelope::{error_body, error_headers, success_body, ErrorCode};
use api_kit::guard::{self, GuardOptions, Series};
use api_kit::quota::{month_window, QuotaStatus};
use api_kit::scopes::{has_all, Registry};
use api_kit::{botshield, canonical, clock, etag, fetch, formats, keys, passwords, ratelimit, webhooks};
use common::vectors;
use serde_json::Value;

fn s(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn opt(v: &Value) -> Option<&str> {
    v.as_str()
}
fn strs(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(|x| s(x).to_owned()).collect()
}
fn series(v: &Value) -> Series {
    v.as_object().unwrap().iter().map(|(k, a)| (k.clone(), a.as_array().unwrap().iter().map(|n| n.as_f64().unwrap()).collect())).collect()
}

#[test]
fn keys_vectors() {
    let k = &vectors()["keys"];
    for c in k["hash"].as_array().unwrap() {
        assert_eq!(keys::hash_key(s(&c["raw"])), s(&c["sha256"]));
    }
    for c in k["display_prefix"].as_array().unwrap() {
        assert_eq!(keys::display_prefix(s(&c["raw"]), s(&c["prefix"])), s(&c["display"]));
    }
    for c in k["allowlist_bucket"].as_array().unwrap() {
        assert_eq!(keys::allowlist_bucket(s(&c["raw"])), s(&c["bucket"]));
    }
    for c in k["valid_shape"].as_array().unwrap() {
        assert_eq!(keys::valid_shape(s(&c["prefix"]), s(&c["raw"])), c["ok"].as_bool().unwrap());
    }
    for c in k["extract"].as_array().unwrap() {
        let got = keys::extract(opt(&c["authorization"]), opt(&c["x_api_key"]));
        assert_eq!(got.as_deref(), opt(&c["out"]), "{c}");
    }
    let raw = keys::generate("fx_live");
    assert!(keys::valid_shape("fx_live", &raw));
    assert!(keys::constant_time_eq("abc", "abc") && !keys::constant_time_eq("abc", "abcd"));
}

#[test]
fn scopes_vectors() {
    let sc = &vectors()["scopes"];
    let reg = Registry::new(&strs(&sc["registry"]["defaults"]), &strs(&sc["registry"]["allowed"])).unwrap();
    for c in sc["normalize"].as_array().unwrap() {
        let input = (!c["in"].is_null()).then(|| strs(&c["in"]));
        let got = reg.normalize(input.as_deref());
        if c.get("error").is_some() {
            assert!(got.is_err());
        } else {
            assert_eq!(got.unwrap(), strs(&c["out"]));
        }
    }
    for c in sc["granted"].as_array().unwrap() {
        assert_eq!(reg.granted(opt(&c["stored"])), strs(&c["out"]), "{c}");
    }
    for c in sc["has_all"].as_array().unwrap() {
        assert_eq!(has_all(&strs(&c["granted"]), &strs(&c["required"])), c["out"].as_bool().unwrap());
    }
}

#[test]
fn ratelimit_vectors() {
    let r = &vectors()["ratelimit"];
    for c in r["window"].as_array().unwrap() {
        let (start, retry) = ratelimit::window(c["now"].as_f64().unwrap(), c["window"].as_u64().unwrap());
        assert_eq!((start, retry), (c["window_start"].as_u64().unwrap(), c["retry_after"].as_u64().unwrap()));
        assert_eq!(ratelimit::bucket_key("apikey:k1", start), s(&c["key"]));
    }
    for c in r["decide"].as_array().unwrap() {
        let got = ratelimit::decide(c["count"].as_i64().unwrap(), c["limit"].as_i64().unwrap());
        assert_eq!(got, (c["allowed"].as_bool().unwrap(), c["remaining"].as_i64().unwrap()));
    }
    for c in r["headers"].as_array().unwrap() {
        let h = ratelimit::headers(
            c["limit"].as_i64().unwrap(),
            c["remaining"].as_i64().unwrap(),
            c["retry_after"].as_u64().unwrap(),
            c["window"].as_u64().unwrap(),
            c["allowed"].as_bool().unwrap(),
        );
        let want: std::collections::BTreeMap<String, String> =
            c["out"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_owned())).collect();
        assert_eq!(h, want);
    }
}

#[test]
fn quota_vectors() {
    let q = &vectors()["quota"];
    for c in q["month"].as_array().unwrap() {
        let w = month_window(clock::parse_iso(s(&c["now"])).unwrap());
        assert_eq!((w.first_day.as_str(), w.next_first_day.as_str(), w.reset_iso.as_str()), (s(&c["first_day"]), s(&c["next_first_day"]), s(&c["reset_iso"])));
    }
    for c in q["headers"].as_array().unwrap() {
        let st = QuotaStatus {
            limit: c["limit"].as_i64().unwrap(),
            used: c["used"].as_i64().unwrap(),
            reset_iso: s(&c["reset_iso"]).into(),
            plan: "x".into(),
            scope: s(&c["scope"]).into(),
        };
        assert_eq!(st.exceeded(), c["exceeded"].as_bool().unwrap());
        let want: std::collections::BTreeMap<String, String> =
            c["out"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), s(v).to_owned())).collect();
        assert_eq!(st.headers(), want);
    }
}

#[test]
fn canonical_and_etag_vectors() {
    let v = vectors();
    for c in v["canonical"].as_array().unwrap() {
        assert_eq!(canonical::to_string(&c["value"]), s(&c["canonical"]));
        assert_eq!(etag::content_etag(&c["value"]), s(&c["etag"]));
    }
    for c in v["if_none_match"].as_array().unwrap() {
        assert_eq!(etag::if_none_match_matches(opt(&c["header"]), s(&c["etag"])), c["out"].as_bool().unwrap(), "{c}");
    }
}

#[test]
fn retry_vectors() {
    let r = &vectors()["retry"];
    assert_eq!(fetch::DEFAULT_ATTEMPTS as u64, r["defaults"]["attempts"].as_u64().unwrap());
    let d: Vec<f64> = r["defaults"]["delays_s"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
    assert_eq!(fetch::DEFAULT_DELAYS_S.to_vec(), d);
    for c in r["delay_after_attempt"].as_array().unwrap() {
        let delays: Vec<f64> = c["delays_s"].as_array().unwrap().iter().map(|x| x.as_f64().unwrap()).collect();
        assert_eq!(fetch::delay_after_attempt(&delays, c["attempt"].as_u64().unwrap() as usize), c["out"].as_f64().unwrap());
    }
}

#[test]
fn guard_vectors() {
    let g = &vectors()["guard"];
    let o = &g["options"];
    let opts = GuardOptions {
        max_move: o["max_move"].as_f64().unwrap(),
        min_keep_ratio: o["min_keep_ratio"].as_f64().unwrap(),
        confirmations_needed: o["confirmations_needed"].as_u64().unwrap() as u32,
        max_prev_age_s: o["max_prev_age_s"].as_f64().unwrap(),
    };
    for c in g["cases"].as_array().unwrap() {
        let prev = (!c["prev"].is_null()).then(|| series(&c["prev"]));
        let r = guard::check(prev.as_ref(), &series(&c["new"]), c["prev_age_s"].as_f64().unwrap(), c["prior_sightings"].as_u64().unwrap() as u32, &opts);
        assert_eq!((r.action.as_str(), r.reason.as_deref()), (s(&c["action"]), opt(&c["reason"])), "{}", c["name"]);
    }
    for c in g["monotonic"].as_array().unwrap() {
        assert_eq!(guard::monotonic_ok(opt(&c["stored"]), s(&c["incoming"])), c["ok"].as_bool().unwrap());
    }
    for c in g["fingerprint"].as_array().unwrap() {
        assert_eq!(guard::fingerprint(&series(&c["value"])), s(&c["out"]));
    }
}

#[test]
fn envelope_vectors() {
    let e = &vectors()["envelope"];
    let codes = e["errors"].as_array().unwrap();
    assert_eq!(codes.len(), ErrorCode::ALL.len());
    for (c, code) in codes.iter().zip(ErrorCode::ALL) {
        assert_eq!(code.as_str(), s(&c["code"]));
        assert_eq!(code.status() as u64, c["status"].as_u64().unwrap());
        assert_eq!(error_body(code, None), c["body"]);
    }
    assert_eq!(error_headers(ErrorCode::Unauthorized).get("WWW-Authenticate").map(String::as_str), Some("Bearer"));
    assert!(error_headers(ErrorCode::NotFound).is_empty());
    for c in e["success"].as_array().unwrap() {
        assert_eq!(success_body(c["data"].clone(), c["meta"].clone()), c["body"]);
    }
}

#[test]
fn formats_vectors() {
    let f = &vectors()["formats"];
    for c in f["negotiate"].as_array().unwrap() {
        let got = formats::negotiate(opt(&c["format"]), opt(&c["accept"]), c["allow_ndjson"].as_bool().unwrap());
        assert_eq!(got.map(|x| x.as_str()), opt(&c["out"]), "{c}");
    }
    for c in f["csv"].as_array().unwrap() {
        let cols = strs(&c["columns"]);
        let cols: Vec<&str> = cols.iter().map(String::as_str).collect();
        assert_eq!(formats::to_csv(&cols, c["rows"].as_array().unwrap()), s(&c["out"]));
    }
}

#[test]
fn botshield_vectors() {
    for c in vectors()["botshield"].as_array().unwrap() {
        let cf = (!c["cf"].is_null()).then(|| &c["cf"]);
        let got = botshield::evaluate(s(&c["path"]), s(&c["method"]), opt(&c["ua"]), cf);
        assert_eq!(got.as_deref(), opt(&c["out"]), "{c}");
    }
}

#[test]
fn password_vectors() {
    let p = &vectors()["passwords"];
    assert_eq!(passwords::DEFAULT_ROUNDS as u64, p["default_rounds"].as_u64().unwrap());
    for c in p["verify"].as_array().unwrap() {
        assert_eq!(passwords::verify_password(s(&c["password"]), s(&c["stored"])), c["ok"].as_bool().unwrap(), "{c}");
        assert_eq!(passwords::needs_rehash(s(&c["stored"]), passwords::DEFAULT_ROUNDS), c["needs_rehash"].as_bool().unwrap());
    }
    for c in p["token_hash"].as_array().unwrap() {
        assert_eq!(passwords::token_hash(s(&c["token"])), s(&c["sha256"]));
    }
}

#[test]
fn password_roundtrip() {
    let stored = passwords::hash_password("s3cret", passwords::DEFAULT_ROUNDS);
    assert!(stored.starts_with("pbkdf2_sha256$100000$"));
    assert!(passwords::verify_password("s3cret", &stored) && !passwords::verify_password("nope", &stored));
    assert!(!passwords::needs_rehash(&stored, passwords::DEFAULT_ROUNDS));
}

#[test]
fn webhook_vectors() {
    let w = &vectors()["webhooks"];
    assert_eq!(webhooks::TOLERANCE_S, w["tolerance_s"].as_f64().unwrap());
    for c in w["sign"].as_array().unwrap() {
        let got = webhooks::sign(s(&c["secret"]), s(&c["id"]), c["timestamp"].as_i64().unwrap(), s(&c["body"]).as_bytes()).unwrap();
        assert_eq!(got, s(&c["signature"]));
    }
    for c in w["verify"].as_array().unwrap() {
        let got = webhooks::verify(s(&c["secret"]), s(&c["id"]), s(&c["timestamp"]), s(&c["body"]).as_bytes(), s(&c["signature"]), c["now"].as_f64().unwrap(), webhooks::TOLERANCE_S);
        assert_eq!(got, c["ok"].as_bool().unwrap(), "{}", c["name"]);
    }
}
