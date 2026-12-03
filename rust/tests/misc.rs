use api_kit::fetch::{fetch_with_retries, FetchError, RetryOptions};
use api_kit::jobs::{job, run_jobs};
use futures_executor::block_on;
use futures_util::future::{pending, ready};
use serde_json::json;
use std::cell::{Cell, RefCell};

#[test]
fn retries_failures_and_empty_bodies_with_the_delay_schedule() {
    let calls = Cell::new(0);
    let slept = RefCell::new(vec![]);
    let once = |_: &str| {
        calls.set(calls.get() + 1);
        ready(match calls.get() {
            1 => Err("reset".to_owned()),
            2 => Ok("  \n".to_owned()),
            _ => Ok("ok".to_owned()),
        })
    };
    let got = block_on(fetch_with_retries(once, "u", RetryOptions { timeout_s: None, ..Default::default() }, |d| {
        slept.borrow_mut().push(d.as_secs_f64());
        ready(())
    }));
    assert_eq!(got.unwrap(), "ok");
    assert_eq!((calls.get(), slept.borrow().clone()), (3, vec![0.25, 0.75]));
}

#[test]
fn gives_up_with_the_last_error_and_no_trailing_sleep() {
    let slept = RefCell::new(vec![]);
    let got = block_on(fetch_with_retries(
        |_: &str| ready(Ok(String::new())),
        "u",
        RetryOptions { attempts: 2, timeout_s: None, ..Default::default() },
        |d| {
            slept.borrow_mut().push(d.as_secs_f64());
            ready(())
        },
    ));
    assert_eq!(got, Err(FetchError::EmptyBody));
    assert_eq!(*slept.borrow(), vec![0.25]);
}

#[test]
fn each_attempt_has_its_own_timeout() {
    let calls = Cell::new(0);
    let got = block_on(fetch_with_retries(
        |_: &str| {
            calls.set(calls.get() + 1);
            pending::<Result<String, String>>()
        },
        "u",
        RetryOptions { attempts: 3, delays_s: &[], timeout_s: Some(0.01) },
        |_| ready(()), // the injected timer fires at once
    ));
    assert_eq!((got, calls.get()), (Err(FetchError::Timeout), 3));
}

#[test]
fn jobs_are_isolated() {
    let res = block_on(run_jobs(vec![
        job("a", async { Err(api_kit::Error("boom".into())) }),
        job("b", async { Ok(json!(7)) }),
    ]));
    assert_eq!(res.iter().map(|r| (r.name.as_str(), r.ok)).collect::<Vec<_>>(), [("a", false), ("b", true)]);
    assert_eq!((res[0].error.as_deref(), res[1].value.clone()), (Some("boom"), Some(json!(7))));
}
