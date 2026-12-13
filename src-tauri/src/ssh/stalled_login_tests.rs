//! Issue #1: two cores pinned for 33 hours. A login the server never answered
//! waited forever, and russh before 0.66 spun its session loop once the
//! keepalive timer fired on that unauthenticated session.

use super::*;
use crate::testserver as harness;

#[tokio::test]
async fn a_login_the_server_never_answers_is_abandoned() {
    let port = harness::start().await;
    let kh = harness::known_hosts("stalled-login");
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(
        AUTH_TIMEOUT + Duration::from_secs(10),
        connect_password("127.0.0.1", port, "someone", harness::stall_password(), &kh),
    )
    .await
    .expect("the login must give up on its own, not hang");
    let err = outcome
        .err()
        .expect("a login that got no answer cannot succeed");
    assert!(
        err.to_string()
            .contains("stopped responding while logging in"),
        "unexpected error: {err:#}"
    );
    assert!(started.elapsed() < AUTH_TIMEOUT + Duration::from_secs(5));
}

/// Process CPU time, from `ps`, in seconds. Unix only, like its one caller.
#[cfg(unix)]
fn cpu_secs() -> f64 {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &std::process::id().to_string()])
        .output()
        .expect("ps");
    let text = String::from_utf8_lossy(&out.stdout);
    let clock = text
        .trim()
        .rsplit('-')
        .next()
        .unwrap_or_default()
        .to_string();
    clock.split(':').fold(0.0, |acc, part| {
        acc * 60.0 + part.parse::<f64>().unwrap_or(0.0)
    })
}

/// Measures the whole process's CPU time, so other tests running beside it
/// would skew it: run alone with
/// `cargo test stalled_login -- --ignored --test-threads=1`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measures process CPU time; run on its own"]
async fn a_stalled_login_does_not_spin_the_session_loop() {
    let port = harness::start().await;
    let handler = Client {
        host: "127.0.0.1".into(),
        port,
        known_hosts: harness::known_hosts("stalled-spin"),
        policy: HostKeyPolicy::LearnUnknown,
        fingerprint: Default::default(),
        first_contact: Default::default(),
        changed: Default::default(),
        publish: Default::default(),
    };
    // A keepalive far shorter than the app's, so the timer that used to
    // spin fires within the test.
    let cfg = Arc::new(Config {
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_millis(200)),
        keepalive_max: 3,
        ..Default::default()
    });
    let mut handle = client::connect(cfg, ("127.0.0.1", port), handler)
        .await
        .expect("handshake");
    let login = tokio::spawn(async move {
        let _ = handle
            .authenticate_password("someone", harness::stall_password())
            .await;
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = cpu_secs();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let used = cpu_secs() - before;
    login.abort();
    assert!(
        used < 1.0,
        "{used:.2}s of CPU in 3s while a login was stalled"
    );
}
