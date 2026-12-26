//! A server's `Retry-After` holds the pacer back, on the runtime's (paused) clock.

use std::time::Duration;

use policy::{EgressPacer, NoiseProfile};
use tokio::time::advance;

const HOST: &str = "api.lab.local:443";

fn pacer() -> EgressPacer {
    EgressPacer::from_profile(NoiseProfile::Balanced)
}

/// Whether the host is still held after `secs - 0.1` and free after `secs + 0.1`.
async fn held_for(pacer: &EgressPacer, secs: f64) -> bool {
    advance(Duration::from_secs_f64(secs - 0.1)).await;
    let held = !pacer.try_acquire(HOST);
    advance(Duration::from_secs_f64(0.2)).await;
    held && pacer.try_acquire(HOST)
}

#[tokio::test(start_paused = true)]
async fn delta_seconds_delay_the_next_request_to_that_host() {
    for status in [429, 503] {
        let pacer = pacer();
        pacer.record_status(HOST, status, Some(" 5 "));
        assert!(pacer.try_acquire("other.lab.local:443"));
        assert!(held_for(&pacer, 5.0).await, "{status}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_http_date_and_huge_delays_are_clamped_to_the_backoff_ceiling() {
    for value in [
        "Fri, 31 Dec 2100 23:59:59 GMT",
        "86400",
        "99999999999999999999",
    ] {
        let pacer = pacer();
        pacer.record_status(HOST, 429, Some(value));
        assert!(held_for(&pacer, 60.0).await, "{value}");
    }
}

#[tokio::test(start_paused = true)]
async fn other_statuses_past_dates_and_junk_add_no_delay() {
    for (status, value) in [
        (200, "30"),
        (429, "Sun, 06 Nov 1994 08:49:37 GMT"),
        (429, "soon"),
        (429, "-5"),
    ] {
        let pacer = pacer();
        pacer.record_status(HOST, status, Some(value));
        // Past the profile's own short backoff on 429.
        advance(Duration::from_secs(4)).await;
        assert!(pacer.try_acquire(HOST), "{status} {value}");
    }
}

/// The circuit breaker's own, shorter backoff does not cut the server's delay short.
#[tokio::test(start_paused = true)]
async fn a_tripped_circuit_still_waits_as_long_as_the_server_asked() {
    let pacer = pacer();
    for _ in 0..16 {
        pacer.record_status(HOST, 503, None);
    }
    pacer.record_status(HOST, 503, Some("45"));
    for _ in 0..16 {
        pacer.record_status(HOST, 429, None);
    }
    assert!(held_for(&pacer, 45.0).await);
}
