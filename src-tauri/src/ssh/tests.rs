//! Tests for the SSH client, against the in-process test server.

use super::*;
use crate::testserver as harness;

#[cfg(unix)]
async fn shell_session(tag: &str) -> Session {
    let home = std::env::temp_dir().join(format!("easyssh-limit-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    // The test server runs commands synchronously inside its handler; on
    // its own runtime and thread, a long command there cannot stall the
    // client's timers here.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            tx.send(harness::start_with_shell(home).await).unwrap();
            std::future::pending::<()>().await;
        });
    });
    let port = rx.recv().unwrap();
    let kh = harness::known_hosts(&format!("limit-{tag}"));
    connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("connect")
}

/// Output past the cap is dropped and the channel hung up on. (The test
/// server only replies once a command exits, so this uses a finite flood
/// rather than `yes`.)
#[cfg(unix)]
#[tokio::test]
async fn a_flood_of_output_is_cut_off_at_the_cap() {
    let session = shell_session("cap").await;
    let flood = "head -c 6000000 /dev/zero | tr '\\0' y";
    let out = exec_limited(&session.handle, flood, 1024 * 1024, None)
        .await
        .expect("exec");
    assert!(out.stdout.len() >= 1024 * 1024, "{}", out.stdout.len());
    assert!(out.stdout.len() < 6_000_000, "{}", out.stdout.len());
    assert!(out.stderr.contains("cut off"), "{}", out.stderr);
    assert_ne!(out.code, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn a_command_that_runs_too_long_is_hung_up_on() {
    let session = shell_session("timeout").await;
    let started = std::time::Instant::now();
    let out = exec_limited(
        &session.handle,
        "sleep 6",
        usize::MAX,
        Some(std::time::Duration::from_secs(1)),
    )
    .await
    .expect("exec");
    assert!(started.elapsed() < std::time::Duration::from_secs(4));
    assert!(out.stderr.contains("stopped after 1s"), "{}", out.stderr);
    assert_ne!(out.code, 0);
}

#[tokio::test]
async fn exec_collects_stdout_stderr_and_exit_status() {
    let port = harness::start().await;
    let kh = harness::known_hosts("exec");

    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("connect");

    let out = exec(&session.handle, "echo hello").await.expect("exec");

    assert_eq!(out.stdout, "out:echo hello\n", "stdout was not collected");
    assert_eq!(out.stderr, "err:diagnostic\n", "stderr was not collected");
    assert_eq!(out.code, 3, "exit status was not collected");
    assert_eq!(out.combined(), "out:echo hello\nerr:diagnostic");
}

#[tokio::test]
async fn a_first_contact_host_is_recorded_in_known_hosts() {
    let port = harness::start().await;
    let kh = harness::known_hosts("tofu");

    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("connect");

    assert!(
        session.first_contact,
        "a host absent from known_hosts is first contact"
    );
    assert!(kh.is_file(), "the host key should have been recorded");

    // Connecting again must recognise the host rather than re-learn it.
    let again = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("reconnect");
    assert!(!again.first_contact, "the host should now be known");
}

/// A server rebuilt with a new key (a recreated cloud VM, say) is refused
/// with a typed error carrying the key it presented, and trusting that key
/// lets the next connection through.
#[tokio::test]
async fn a_changed_host_key_is_refused_then_fixable() {
    let port = harness::start().await;
    let kh = harness::known_hosts("changed");
    let dir = kh.parent().unwrap();

    // Record some other ed25519 key for this host, as if from before a rebuild.
    let stale = ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
    russh::keys::known_hosts::learn_known_hosts_path("127.0.0.1", port, stale.public_key(), &kh)
        .unwrap();

    let err = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .err()
        .expect("a changed host key must be refused");
    let change = err
        .downcast_ref::<HostKeyChanged>()
        .unwrap_or_else(|| panic!("not reported as a changed key: {err:#}"))
        .clone();
    assert_ne!(&change.presented, stale.public_key());

    assert_eq!(
        crate::knownhosts::replace(dir, "127.0.0.1", port, &change.presented).unwrap(),
        1
    );
    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("the accepted key should now be trusted");
    assert_eq!(session.fingerprint, change.fingerprint());
    assert!(!session.first_contact);
}

/// The authorized_keys script is the heart of the headline feature, and a
/// string that merely looks right is not evidence. These run it under a
/// real shell with HOME pointed at a temp directory.
#[cfg(unix)]
#[tokio::test]
async fn installs_the_public_key_and_is_idempotent() {
    let home = harness::known_hosts("install")
        .parent()
        .unwrap()
        .to_path_buf();
    let port = harness::start_with_shell(home.clone()).await;
    let kh = harness::known_hosts("install-kh");

    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("connect");

    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample easySSH@studio";

    let (already, _) = install_public_key(&session.handle, key)
        .await
        .expect("install");
    assert!(
        !already,
        "a fresh authorized_keys should not report the key as present"
    );

    let authorized = home.join(".ssh/authorized_keys");
    let body = std::fs::read_to_string(&authorized).expect("authorized_keys written");
    assert_eq!(body.trim(), key);

    // Permissions are the usual reason sshd silently ignores a key.
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&authorized), 0o600, "authorized_keys must be private");
    assert_eq!(mode(&home.join(".ssh")), 0o700, "~/.ssh must be private");

    // Running again must not duplicate the line.
    let (already, _) = install_public_key(&session.handle, key)
        .await
        .expect("reinstall");
    assert!(
        already,
        "the second run should report the key as already present"
    );
    let body = std::fs::read_to_string(&authorized).unwrap();
    assert_eq!(body.matches(key).count(), 1, "the key was appended twice");
}

#[cfg(unix)]
#[tokio::test]
async fn installing_a_second_key_keeps_the_first() {
    let home = harness::known_hosts("two-keys")
        .parent()
        .unwrap()
        .to_path_buf();
    let port = harness::start_with_shell(home.clone()).await;
    let kh = harness::known_hosts("two-keys-kh");

    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("connect");

    let first = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFirst first@host";
    let second = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISecond second@host";
    install_public_key(&session.handle, first)
        .await
        .expect("first");
    install_public_key(&session.handle, second)
        .await
        .expect("second");

    let body = std::fs::read_to_string(home.join(".ssh/authorized_keys")).unwrap();
    assert!(body.contains(first), "the existing key was clobbered");
    assert!(body.contains(second));
}

/// Patience short enough to keep the suite quick; the app's own is longer.
const TEST_PATIENCE: Duration = Duration::from_millis(600);

/// The check the whole tunnel supervisor rests on, in the failure mode that
/// matters most: the connection is silently going nowhere.
///
/// This is the case `is_closed` alone gets wrong, and getting it wrong is
/// what left easySSH's tunnels looking alive while the browser hung.
#[tokio::test]
async fn a_session_that_has_gone_silent_is_not_healthy() {
    let net = harness::start_cuttable().await;
    let kh = harness::known_hosts("health-silent");

    let session = connect_password("127.0.0.1", net.port, "someone", harness::password(), &kh)
        .await
        .expect("connect");
    assert!(
        healthy_within(&session.handle, TEST_PATIENCE).await,
        "a freshly connected session must be healthy"
    );

    net.blackhole();

    assert!(
        !session.handle.is_closed(),
        "this test is only meaningful while russh still believes the \
         session is open — that is the whole point of probing it"
    );
    assert!(
        !healthy_within(&session.handle, TEST_PATIENCE).await,
        "a session that relays nothing was reported healthy"
    );
}

/// The easier half: the transport was reset, so russh knows.
#[tokio::test]
async fn a_session_whose_transport_was_reset_is_not_healthy() {
    let net = harness::start_cuttable().await;
    let kh = harness::known_hosts("health-reset");

    let session = connect_password("127.0.0.1", net.port, "someone", harness::password(), &kh)
        .await
        .expect("connect");
    assert!(healthy_within(&session.handle, TEST_PATIENCE).await);

    net.cut();

    for _ in 0..40 {
        if !healthy_within(&session.handle, TEST_PATIENCE).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("a session whose transport was reset was still reported healthy");
}

#[tokio::test]
async fn a_wrong_password_is_rejected_with_a_readable_message() {
    let port = harness::start().await;
    let kh = harness::known_hosts("badpw");

    let err = match connect_password(
        "127.0.0.1",
        port,
        "someone",
        &harness::wrong_password(),
        &kh,
    )
    .await
    {
        Ok(_) => panic!("a wrong password must not authenticate"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("username or password"),
        "unhelpful error: {err}"
    );
}

#[test]
fn keeps_a_normal_key_intact() {
    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample easySSH@studio";
    assert_eq!(sanitize_public_key(line).unwrap(), line);
}

#[test]
fn strips_quotes_from_the_comment_rather_than_failing() {
    // A comment is free-form text; an apostrophe in it must not break the
    // single-quoted shell string we build, nor block the install.
    let line = "ssh-rsa AAAAB3NzaC1yc2EAAAA O'Brien's laptop";
    let out = sanitize_public_key(line).unwrap();
    assert_eq!(out, "ssh-rsa AAAAB3NzaC1yc2EAAAA OBriens laptop");
    assert!(!out.contains('\''));
}

#[test]
fn accepts_a_key_with_no_comment() {
    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample";
    assert_eq!(sanitize_public_key(line).unwrap(), line);
}

#[test]
fn rejects_input_that_is_not_a_key() {
    assert!(sanitize_public_key("").is_err());
    assert!(sanitize_public_key("ssh-ed25519").is_err());
    assert!(sanitize_public_key("ssh-ed25519 not+valid+base64!!").is_err());
    // A newline could smuggle a second authorized_keys entry.
    assert!(sanitize_public_key("ssh-ed25519 AAAA me\nssh-rsa BBBB attacker").is_err());
}

/// Found in review: russh's defaults accepted every channel a server opened
/// on its own (sessions, X11, agent forwarding) and left it open. easySSH
/// asks for none of them, so all are refused.
#[tokio::test]
async fn channels_the_server_opens_unasked_are_refused() {
    let port = harness::start().await;
    let kh = harness::known_hosts("backchannels");
    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .unwrap();
    let out = exec(&session.handle, harness::PROBE_BACK_CHANNELS)
        .await
        .unwrap();
    assert_eq!(out.stdout.trim(), "session:false x11:false agent:false");
}
