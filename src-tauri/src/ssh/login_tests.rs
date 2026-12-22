//! Logging in the way real servers ask for it, against small in-process
//! servers built for each case: OpenSSH with PAM, which asks for the
//! password over keyboard-interactive in more than one round; a host with
//! several host keys, pinned by only one of them; and a server that goes
//! silent in the middle of the key exchange.

use std::borrow::Cow;

use russh::server::{Auth, Response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::testserver as harness;

/// A server that refuses `password` and asks over keyboard-interactive in
/// the rounds given, each with that many prompts — `[1, 0]` is what
/// OpenSSH with PAM sends. Like sshd, a round answered with the wrong
/// number of replies ends the login.
#[derive(Clone)]
struct Pam {
    rounds: Vec<usize>,
    /// Which round is waiting for its answers.
    asked: usize,
}

impl Pam {
    fn round(&self, index: usize) -> Auth {
        let prompts: Vec<(Cow<'static, str>, bool)> =
            vec![(Cow::Borrowed("Password: "), false); self.rounds[index]];
        Auth::Partial {
            name: Cow::Borrowed(""),
            instructions: Cow::Borrowed(""),
            prompts: Cow::Owned(prompts),
        }
    }
}

impl russh::server::Handler for Pam {
    type Error = russh::Error;

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        Ok(Auth::reject())
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        _user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        let Some(response) = response else {
            self.asked = 0;
            return Ok(self.round(0));
        };
        let answers: Vec<_> = response.collect();
        if answers.len() != self.rounds[self.asked] {
            // sshd: "fatal: input_userauth_info_response: wrong number of replies".
            return Err(russh::Error::Inconsistent);
        }
        if answers
            .iter()
            .any(|a| a.as_ref() != harness::password().as_bytes())
        {
            return Ok(Auth::reject());
        }
        self.asked += 1;
        if self.asked < self.rounds.len() {
            Ok(self.round(self.asked))
        } else {
            Ok(Auth::Accept)
        }
    }
}

/// Serve `handler` with the given host keys on an ephemeral port.
async fn serve(keys: Vec<ssh_key::PrivateKey>, handler: Pam) -> u16 {
    let config = Arc::new(russh::server::Config {
        keys,
        auth_rejection_time: Duration::from_millis(20),
        ..Default::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (config, handler) = (config.clone(), handler.clone());
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                    let _ = session.await;
                }
            });
        }
    });
    port
}

fn host_key(algorithm: ssh_key::Algorithm) -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::random(&mut rand::rng(), algorithm).expect("host key")
}

async fn pam_server(rounds: &[usize]) -> u16 {
    let handler = Pam {
        rounds: rounds.to_vec(),
        asked: 0,
    };
    serve(vec![host_key(ssh_key::Algorithm::Ed25519)], handler).await
}

/// OpenSSH with PAM: the password prompt, then an empty round that must be
/// answered with no answers before the login is accepted.
#[tokio::test]
async fn a_pam_login_with_an_empty_second_round_succeeds() {
    let port = pam_server(&[1, 0]).await;
    let kh = harness::known_hosts("kbd-pam");
    connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("an empty second round is part of a normal PAM login");
}

/// A round with no prompts gets no answers, wherever it comes.
#[tokio::test]
async fn an_empty_first_round_gets_no_answers() {
    let port = pam_server(&[0, 1]).await;
    let kh = harness::known_hosts("kbd-empty-first");
    connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("answering an empty round with the password breaks the login");
}

#[tokio::test]
async fn a_wrong_password_over_keyboard_interactive_is_refused() {
    let port = pam_server(&[1, 0]).await;
    let kh = harness::known_hosts("kbd-wrong");
    let err = connect_password(
        "127.0.0.1",
        port,
        "someone",
        &harness::wrong_password(),
        &kh,
    )
    .await
    .err()
    .expect("a wrong password cannot log in");
    assert!(err.to_string().contains("rejected"), "{err:#}");
}

/// A server that keeps asking is not asking for a password; give up rather
/// than answer forever.
#[tokio::test]
async fn endless_rounds_are_given_up_on() {
    let port = pam_server(&[1; MAX_KBD_INTERACTIVE_ROUNDS + 2]).await;
    let kh = harness::known_hosts("kbd-endless");
    assert!(
        connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
            .await
            .is_err()
    );
}

#[test]
fn host_key_types_pinned_for_the_host_are_asked_for_first() {
    let defaults: Vec<Algorithm> = Preferred::DEFAULT.key.to_vec();
    assert_eq!(
        host_key_order(&[]),
        defaults,
        "nothing pinned, nothing changes"
    );

    let p256 = Algorithm::new("ecdsa-sha2-nistp256").unwrap();
    let order = host_key_order(&["ecdsa-sha2-nistp256".into()]);
    assert_eq!(order[0], p256);
    assert_eq!(order.len(), defaults.len(), "only reordered: {order:?}");

    // known_hosts calls every RSA key `ssh-rsa`; all RSA signatures move up,
    // SHA-2 first.
    let order = host_key_order(&["ssh-rsa".into(), "nonsense".into()]);
    let names: Vec<String> = order.iter().take(3).map(|a| a.to_string()).collect();
    assert_eq!(names, ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]);
    assert_eq!(order[3], Algorithm::Ed25519);
    assert_eq!(order.len(), defaults.len());

    // A type russh does not offer (DSA) is not added.
    assert_eq!(host_key_order(&["ssh-dss".into()]), defaults);
}

/// A host with both an ed25519 and an ECDSA host key, pinned in known_hosts
/// by the ECDSA key only (as an older ssh, or `ssh-keyscan -t ecdsa`, would
/// leave it). Asking for ed25519 first used to read as a changed key.
#[tokio::test]
async fn a_host_pinned_by_one_of_its_keys_is_not_a_changed_key() {
    let ecdsa = host_key(ssh_key::Algorithm::Ecdsa {
        curve: ssh_key::EcdsaCurve::NistP256,
    });
    let pinned = ecdsa.public_key().to_openssh().unwrap();
    let handler = Pam {
        rounds: vec![1],
        asked: 0,
    };
    let port = serve(vec![host_key(ssh_key::Algorithm::Ed25519), ecdsa], handler).await;
    let kh = harness::known_hosts("pinned-ecdsa");
    std::fs::write(&kh, format!("[127.0.0.1]:{port} {pinned}\n")).unwrap();

    let session = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .expect("the pinned ECDSA key should be negotiated and match");
    assert!(!session.first_contact);
    disconnect(&session.handle).await;
}

/// A server that sends its version and then nothing: the connect times out
/// in the middle of the key exchange. The socket must close then, not an
/// hour later when russh's own inactivity timeout would end its session.
#[tokio::test]
async fn a_connect_that_times_out_mid_handshake_closes_the_socket() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        stream.write_all(b"SSH-2.0-silent\r\n").await.unwrap();
        // Read and ignore whatever the client sends until it hangs up.
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.read(&mut buf).await {
            if n == 0 {
                break;
            }
        }
        let _ = closed_tx.send(());
    });

    let kh = harness::known_hosts("silent-kex");
    let err = connect_password("127.0.0.1", port, "someone", harness::password(), &kh)
        .await
        .err()
        .expect("a server that never finishes the key exchange cannot be connected to");
    assert!(err.to_string().contains("timed out connecting"), "{err:#}");
    tokio::time::timeout(Duration::from_secs(3), closed_rx)
        .await
        .expect("the socket was left open after the connect gave up")
        .unwrap();
}
