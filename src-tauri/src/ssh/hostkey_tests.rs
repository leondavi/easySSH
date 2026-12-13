//! Host key checks end to end, against the in-process test server: the gaps
//! a second review found in how known_hosts was read (see `hostpin`).

use super::*;
use crate::testserver as harness;

/// Pinned under one key type, the server presents another: that is a
/// changed key to show the user, not a first contact to trust silently.
#[tokio::test]
async fn a_pin_of_another_key_type_is_a_changed_key() {
    let port = harness::start().await;
    let kh = harness::known_hosts("other-type");
    let dir = kh.parent().unwrap();
    // The test server's key is ed25519; pin the host to an RSA key.
    std::fs::write(
        &kh,
        format!(
            "[127.0.0.1]:{port} ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDBVDjVe8rX5V3M+nl1brGb2MfgcRXlzYxPq0MS7A4m8HG9du+EWVtU0goJdYc1Nm49CUFuTft8FeZua1cehhtBzSQWtSXka/spog6PSY8AheqJXW53ctBFZlCybv2d5l57fL4kr/C3LlPSFI0XYjySfoCN142pOV9NS6FoJhN+dw==\n"
        ),
    )
    .unwrap();

    let err = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .err()
        .expect("a host pinned to another key type must not be trusted on first use");
    let change = err
        .downcast_ref::<HostKeyChanged>()
        .unwrap_or_else(|| panic!("not reported as a changed key: {err:#}"))
        .clone();

    // Trusting the new key replaces the RSA pin, and the host is then known.
    assert_eq!(
        crate::knownhosts::replace(dir, "127.0.0.1", port, &change.presented).unwrap(),
        1
    );
    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("the accepted key should now be trusted");
    assert!(!session.first_contact);
}

/// A key the user revoked is refused even though it is the server's real
/// key, and it is not quietly learned again.
#[tokio::test]
async fn a_revoked_host_key_is_refused() {
    let port = harness::start().await;
    let kh = harness::known_hosts("revoked");
    // Meet the server once to learn its key, then revoke that key.
    connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("first contact");
    let learned = std::fs::read_to_string(&kh).unwrap();
    let key = learned
        .split_whitespace()
        .skip(1)
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    std::fs::write(&kh, format!("@revoked * {key}\n")).unwrap();

    assert!(
        connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
            .await
            .is_err(),
        "a revoked key must be refused"
    );
    let after = std::fs::read_to_string(&kh).unwrap();
    assert_eq!(
        after.lines().count(),
        1,
        "the revoked key was learned again: {after}"
    );
}

/// ssh compares host names without regard to case; a pin written in capitals
/// still pins.
#[tokio::test]
async fn a_pin_matches_whatever_the_case() {
    let port = harness::start().await;
    let kh = harness::known_hosts("case");
    connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("first contact");
    // Re-record under "LOCALHOST" and connect as "localhost".
    let learned = std::fs::read_to_string(&kh).unwrap();
    let key = learned
        .split_whitespace()
        .skip(1)
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    std::fs::write(&kh, format!("[LOCALHOST]:{port} {key}\n")).unwrap();
    let session = connect_password("localhost", port, "someone", harness::password(), &kh)
        .await
        .expect("a pin in another case still pins");
    assert!(!session.first_contact);
}
