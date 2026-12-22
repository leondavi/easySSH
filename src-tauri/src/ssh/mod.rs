//! The SSH client: connecting, running commands, and installing our public key.
//!
//! * this file — connecting and logging in, with the deadlines that keep a
//!   silent server from hanging (or spinning) a login forever;
//! * `handler` — host key policy and server-initiated channels;
//! * `remote` — running commands on the server;
//! * `health` — liveness checks and hanging up.

#[cfg(test)]
mod compat_tests;
mod handler;
mod health;
#[cfg(test)]
mod hostkey_tests;
#[cfg(test)]
mod login_tests;
mod remote;
#[cfg(test)]
mod stalled_login_tests;
#[cfg(test)]
mod tests;

pub use handler::{Client, HostKeyChanged};
pub use health::*;
pub use remote::*;

use std::borrow::Cow;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use russh::client::{self, Config, Handle};
use russh::keys::{load_secret_key, Algorithm, PrivateKeyWithHashAlg};
use russh::{Disconnect, Preferred};

use crate::model::{AuthMethod, Profile};

/// What to do about a host that is not in `known_hosts` yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostKeyPolicy {
    /// Accept it and record it — trust on first use, for a connection the user
    /// asked for and is watching.
    LearnUnknown,
    /// Refuse it. Used by background probes: silently pinning a host key
    /// without the user ever seeing the fingerprint would defeat the point of
    /// showing it to them.
    RequireKnown,
}

/// A live connection plus the facts the UI wants to display about it.
pub struct Session {
    /// Shared so tunnels can open channels on the same connection.
    pub handle: Arc<Handle<Client>>,
    pub fingerprint: String,
    pub first_contact: bool,
    /// Set this to publish a file over the session; see `publish`.
    pub publish: crate::publish::Slot,
    /// When the session last proved it still carries traffic: at login, and
    /// after each health check that passed. Lets a burst of file actions share
    /// one check instead of paying a channel round trip each.
    pub proven_at: Arc<Mutex<std::time::Instant>>,
}

/// Result of running a single remote command.
pub struct Output {
    pub code: u32,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn combined(&self) -> String {
        let mut s = self.stdout.trim().to_string();
        let err = self.stderr.trim();
        if !err.is_empty() {
            if !s.is_empty() {
                s.push('\n');
            }
            s.push_str(err);
        }
        s
    }
}

/// How long logging in may take once the handshake is done.
///
/// russh puts no deadline of its own on authentication, so a server that goes
/// quiet after the key exchange — a half-open socket after the laptop slept, a
/// `sshd` stuck in PAM — would leave the login awaiting a reply forever. Kept
/// below the keepalive interval so a stalled login is abandoned before the
/// session loop's keepalive timer first fires on it: russh before 0.66 never
/// re-armed that timer on an unauthenticated session and spun a core at 100%
/// from then on (issue #1), and nothing is gained by waiting that long anyway.
#[cfg(not(test))]
const AUTH_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(test)]
const AUTH_TIMEOUT: Duration = Duration::from_secs(4);

/// Run the login steps on a freshly opened connection under `AUTH_TIMEOUT`.
async fn logging_in<T>(
    host: &str,
    steps: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(AUTH_TIMEOUT, steps)
        .await
        .map_err(|_| {
            anyhow!(
                "{host} stopped responding while logging in (no answer in {}s)",
                AUTH_TIMEOUT.as_secs()
            )
        })?
}

fn config(pinned: &[String]) -> Arc<Config> {
    Arc::new(Config {
        // Long enough to survive a slow VPN handshake, short enough to fail visibly.
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        preferred: Preferred {
            key: Cow::Owned(host_key_order(pinned)),
            ..Preferred::DEFAULT
        },
        ..Default::default()
    })
}

/// russh's host key types, reordered so the types `known_hosts` already
/// records for this host (`pinned`, from `hostpin::pinned_algorithms`) come
/// first.
///
/// The server presents the key of whichever type is negotiated, and russh
/// alone asks for ed25519 first. A host pinned only by its ECDSA or RSA key
/// would then show a key known_hosts has never seen for it, and be refused
/// as changed. Nothing is added or dropped, only reordered, so an unpinned
/// host negotiates exactly as before.
fn host_key_order(pinned: &[String]) -> Vec<Algorithm> {
    let defaults = Preferred::DEFAULT.key;
    let mut order: Vec<Algorithm> = Vec::with_capacity(defaults.len());
    for name in pinned {
        let Ok(recorded) = Algorithm::new(name) else {
            continue;
        };
        for candidate in defaults.iter() {
            let same = match (&recorded, candidate) {
                // known_hosts writes every RSA key as `ssh-rsa`, but the key
                // is the same whichever hash signs with it, so all three RSA
                // names move up, SHA-2 first as russh already orders them.
                (Algorithm::Rsa { .. }, Algorithm::Rsa { .. }) => true,
                _ => recorded == *candidate,
            };
            if same && !order.contains(candidate) {
                order.push(candidate.clone());
            }
        }
    }
    for candidate in defaults.iter() {
        if !order.contains(candidate) {
            order.push(candidate.clone());
        }
    }
    order
}

/// How long reaching a host and finishing the key exchange may take.
#[cfg(not(test))]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(test)]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The socket for russh, and a second handle on the same socket that can
/// shut it down after russh has taken the first one away.
fn split_off_shutter(
    socket: tokio::net::TcpStream,
) -> Result<(tokio::net::TcpStream, std::net::TcpStream)> {
    let socket = socket
        .into_std()
        .context("could not set up the connection")?;
    let shutter = socket
        .try_clone()
        .context("could not set up the connection")?;
    let socket =
        tokio::net::TcpStream::from_std(socket).context("could not set up the connection")?;
    Ok((socket, shutter))
}

/// What `open` hands back, before authentication.
struct Opened {
    handle: Handle<Client>,
    fingerprint: Arc<Mutex<Option<String>>>,
    first_contact: Arc<AtomicBool>,
    publish: crate::publish::Slot,
}

async fn open(host: &str, port: u16, known_hosts: &Path, policy: HostKeyPolicy) -> Result<Opened> {
    let fingerprint = Arc::new(Mutex::new(None));
    let first_contact = Arc::new(AtomicBool::new(false));
    let changed = Arc::new(Mutex::new(None));
    let publish = crate::publish::Slot::default();
    let handler = Client {
        host: host.to_string(),
        port,
        known_hosts: known_hosts.to_path_buf(),
        policy,
        fingerprint: fingerprint.clone(),
        first_contact: first_contact.clone(),
        changed: changed.clone(),
        publish: publish.clone(),
    };

    let config = config(&crate::hostpin::pinned_algorithms(known_hosts, host, port));

    // Resolve, connect and finish the key exchange under one bounded deadline:
    // an unreachable host should not leave the UI spinning on the OS default
    // of ~75 seconds.
    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
    let timed_out = || anyhow!("timed out connecting to {host}:{port}");
    let socket = tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect((host, port)))
        .await
        .map_err(|_| timed_out())?
        .with_context(|| format!("could not reach {host}:{port}"))?;
    if let Err(e) = socket.set_nodelay(true) {
        log::warn!("could not set TCP_NODELAY for {host}:{port}: {e}");
    }

    // russh runs the session on a task of its own from the start of the key
    // exchange, and abandoning the connect does not stop it: that task, and
    // the socket, would live on until the hour-long inactivity timeout,
    // since keepalives only start after login. A second handle on the same
    // socket lets a connect that ran out of time shut it, which ends the task.
    let (socket, shutter) = split_off_shutter(socket)?;
    let connect = client::connect_stream(config, socket, handler);
    let connected = match tokio::time::timeout_at(deadline, connect).await {
        Ok(connected) => connected,
        Err(_) => {
            let _ = shutter.shutdown(std::net::Shutdown::Both);
            return Err(timed_out());
        }
    };
    // Closing this duplicate leaves the session's own socket open.
    drop(shutter);
    let handle = match connected {
        Ok(handle) => handle,
        Err(e) => {
            // A refused host key surfaces from russh as a generic handshake
            // failure; say what actually happened.
            if let Some(presented) = changed.lock().ok().and_then(|mut g| g.take()) {
                return Err(anyhow::Error::new(HostKeyChanged {
                    host: host.to_string(),
                    port,
                    presented,
                }));
            }
            return Err(anyhow::Error::new(e).context(format!("could not reach {host}:{port}")));
        }
    };

    Ok(Opened {
        handle,
        fingerprint,
        first_contact,
        publish,
    })
}

fn finish(opened: Opened) -> Session {
    let fp = opened
        .fingerprint
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| "unknown".into());
    Session {
        handle: Arc::new(opened.handle),
        fingerprint: fp,
        first_contact: opened.first_contact.load(Ordering::Relaxed),
        publish: opened.publish,
        proven_at: Arc::new(Mutex::new(std::time::Instant::now())),
    }
}

/// Connect using a username and password.
pub async fn connect_password(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    known_hosts: &Path,
) -> Result<Session> {
    connect_password_with(
        host,
        port,
        username,
        password,
        known_hosts,
        HostKeyPolicy::LearnUnknown,
    )
    .await
}

/// As `connect_password`, with an explicit host key policy. The key is checked
/// during the handshake, before the password is sent, so `RequireKnown` means
/// an unknown host never sees it.
pub async fn connect_password_with(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    known_hosts: &Path,
    policy: HostKeyPolicy,
) -> Result<Session> {
    let mut opened = open(host, port, known_hosts, policy).await?;
    let handle = &mut opened.handle;
    logging_in(host, password_login(handle, username, password)).await?;
    Ok(finish(opened))
}

async fn password_login(handle: &mut Handle<Client>, username: &str, password: &str) -> Result<()> {
    let result = handle
        .authenticate_password(username, password)
        .await
        .context("password authentication failed")?;

    if !result.success() && !keyboard_interactive_login(handle, username, password).await {
        return Err(anyhow!("the server rejected that username or password"));
    }
    Ok(())
}

/// The most info-request rounds answered in one keyboard-interactive login.
/// OpenSSH with PAM takes two (the password prompt, then an empty round);
/// a server still asking after this many is not asking for a password.
const MAX_KBD_INTERACTIVE_ROUNDS: usize = 5;

/// Log in over `keyboard-interactive` with the password, for hosts that
/// disable `password` and only offer this, which for a plain password prompt
/// takes the same secret.
///
/// The server may ask in several rounds. OpenSSH with PAM sends the password
/// prompt, then a second request with no prompts at all, which must be
/// answered (with no answers) before it says whether the login worked. Each
/// round gets exactly as many answers as it has prompts: sshd drops the
/// connection outright when the count is wrong.
async fn keyboard_interactive_login(
    handle: &mut Handle<Client>,
    username: &str,
    password: &str,
) -> bool {
    use russh::client::KeyboardInteractiveAuthResponse as Reply;

    let mut reply = handle
        .authenticate_keyboard_interactive_start(username, None)
        .await;
    for _ in 0..MAX_KBD_INTERACTIVE_ROUNDS {
        match reply {
            Ok(Reply::Success) => return true,
            Ok(Reply::InfoRequest { prompts, .. }) => {
                let answers = vec![password.to_string(); prompts.len()];
                reply = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await;
            }
            Ok(Reply::Failure { .. }) | Err(_) => return false,
        }
    }
    matches!(reply, Ok(Reply::Success))
}

/// Connect using a private key file.
pub async fn connect_key(
    host: &str,
    port: u16,
    username: &str,
    key_path: &Path,
    passphrase: Option<&str>,
    known_hosts: &Path,
    policy: HostKeyPolicy,
) -> Result<Session> {
    let key = load_secret_key(key_path, passphrase).map_err(|e| {
        anyhow!(
            "could not load {}: {e}. If the key has a passphrase, enter it and try again.",
            key_path.display()
        )
    })?;

    let mut opened = open(host, port, known_hosts, policy).await?;
    let handle = &mut opened.handle;

    let result = logging_in(host, async {
        // RSA keys must be signed with a hash the server actually accepts;
        // older servers want SHA-1 while modern ones require SHA-2.
        let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
        handle
            .authenticate_publickey(
                username,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
            )
            .await
            .context("public key authentication failed")
    })
    .await?;

    if !result.success() {
        return Err(anyhow!(
            "the server did not accept {}. Is the public key in the remote's authorized_keys?",
            key_path.display()
        ));
    }

    Ok(finish(opened))
}

/// The most keys offered in one discovery attempt.
///
/// `sshd` drops a client after `MaxAuthTries` failures (6 by default), and
/// every failed offer counts towards it and lands in the server's auth log.
/// Staying under the limit keeps discovery from ever looking like an attack.
pub const MAX_KEYS_OFFERED: usize = 5;

/// Find a key on this machine that already logs in to a host, without a
/// password.
///
/// Every candidate is offered on one connection, in order, the way `ssh`
/// itself tries the keys it knows about, rather than one handshake per key.
/// Keys that need a passphrase cannot be tried unattended and are skipped.
/// Returns the key that worked and the session it opened, or `None` when the
/// server turned every candidate down.
pub async fn find_working_key(
    host: &str,
    port: u16,
    username: &str,
    candidates: &[std::path::PathBuf],
    known_hosts: &Path,
    policy: HostKeyPolicy,
) -> Result<Option<(std::path::PathBuf, Session)>> {
    let loaded: Vec<(std::path::PathBuf, russh::keys::PrivateKey)> = candidates
        .iter()
        .filter_map(|p| load_secret_key(p, None).ok().map(|k| (p.clone(), k)))
        .take(MAX_KEYS_OFFERED)
        .collect();
    if loaded.is_empty() {
        return Ok(None);
    }

    let mut opened = open(host, port, known_hosts, policy).await?;
    let handle = &mut opened.handle;

    let found = logging_in(host, async {
        let hash_alg = handle.best_supported_rsa_hash().await?.flatten();
        for (path, key) in loaded {
            let result = handle
                .authenticate_publickey(
                    username,
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .context("public key authentication failed")?;
            if result.success() {
                return Ok(Some(path));
            }
        }
        Ok(None)
    })
    .await?;
    if let Some(path) = found {
        return Ok(Some((path, finish(opened))));
    }

    let _ = handle
        .disconnect(Disconnect::ByApplication, "easySSH closing", "en")
        .await;
    Ok(None)
}

/// Connect a profile, taking the secret the UI collected for it, under an
/// explicit host key policy. Reconnects nobody is watching, and agents, use
/// `RequireKnown`, so a secret is never handed to a host the user has not seen.
pub async fn connect_profile_with(
    profile: &Profile,
    secret: Option<&str>,
    known_hosts: &Path,
    policy: HostKeyPolicy,
) -> Result<Session> {
    match profile.auth {
        AuthMethod::Password => {
            let password = secret.ok_or_else(|| anyhow!("a password is required"))?;
            connect_password_with(
                &profile.host,
                profile.port,
                &profile.username,
                password,
                known_hosts,
                policy,
            )
            .await
        }
        AuthMethod::Key => {
            let path = profile
                .key_path
                .as_deref()
                .ok_or_else(|| anyhow!("no private key is selected for this connection"))?;
            connect_key(
                &profile.host,
                profile.port,
                &profile.username,
                Path::new(path),
                secret.filter(|s| !s.is_empty()),
                known_hosts,
                policy,
            )
            .await
        }
    }
}
