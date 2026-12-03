//! Vectors load integral floats as ints, so the float paths need their own tests.
use api_kit::canonical::{number, to_string};
use serde_json::json;

#[test]
fn numbers_follow_ecmascript() {
    let cases: [(f64, &str); 18] = [
        (7300.0, "7300"),
        (-0.0, "0"),
        (1e-5, "0.00001"),
        (1e-6, "0.000001"),
        (1e-7, "1e-7"),
        (1.5e-7, "1.5e-7"),
        (1e21, "1e+21"),
        (1e20, "100000000000000000000"),
        (1.5e300, "1.5e+300"),
        (f64::MAX, "1.7976931348623157e+308"),
        (5e-324, "5e-324"),
        (0.1 + 0.2, "0.30000000000000004"),
        (123456.789, "123456.789"),
        (-0.5, "-0.5"),
        (1234.5e10, "12345000000000"),
        (9007199254740994.0, "9007199254740994"),
        (2f64.powi(70), "1.1805916207174113e+21"),
        (7012.35, "7012.35"),
    ];
    for (v, want) in cases {
        assert_eq!(number(v).unwrap(), want, "{v:e}");
    }
}

#[test]
fn non_finite_is_an_error() {
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(number(bad).is_err());
    }
}

#[test]
fn values_use_ecmascript_numbers_not_serde_output() {
    let v = json!({"f": 7300.0, "s": 1e-5, "big": 1e21, "n": -0.0, "i": 42, "u": u64::MAX});
    assert_eq!(to_string(&v), r#"{"big":1e+21,"f":7300,"i":42,"n":0,"s":0.00001,"u":18446744073709552000}"#);
}

#[test]
fn keys_sort_by_utf16_units_and_control_chars_escape() {
    assert_eq!(to_string(&json!({"\u{ff21}": 1, "\u{1f600}": 2})), "{\"\u{1f600}\":2,\"\u{ff21}\":1}");
    assert_eq!(to_string(&json!("\u{8}\u{c}\u{1f}\u{7f}")), "\"\\b\\f\\u001f\u{7f}\"");
}
