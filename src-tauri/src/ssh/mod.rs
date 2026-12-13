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
mod remote;
#[cfg(test)]
mod stalled_login_tests;
#[cfg(test)]
mod tests;

pub use handler::{Client, HostKeyChanged};
pub use health::*;
pub use remote::*;

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use russh::client::{self, Config, Handle};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::Disconnect;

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

fn config() -> Arc<Config> {
    Arc::new(Config {
        // Long enough to survive a slow VPN handshake, short enough to fail visibly.
        inactivity_timeout: Some(Duration::from_secs(3600)),
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        nodelay: true,
        ..Default::default()
    })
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

    // Resolve and connect with a bounded timeout: an unreachable host should not
    // leave the UI spinning on the OS default of ~75 seconds.
    let connect = client::connect(config(), (host, port), handler);
    let handle = match tokio::time::timeout(Duration::from_secs(20), connect)
        .await
        .map_err(|_| anyhow!("timed out connecting to {host}:{port}"))?
    {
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

    if !result.success() {
        // Some hosts disable `password` and only offer `keyboard-interactive`,
        // which for a plain password prompt takes the same secret.
        let ki = handle
            .authenticate_keyboard_interactive_start(username, None)
            .await;
        let ok = match ki {
            Ok(russh::client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. }) => {
                let answers = vec![password.to_string(); prompts.len().max(1)];
                matches!(
                    handle
                        .authenticate_keyboard_interactive_respond(answers)
                        .await,
                    Ok(russh::client::KeyboardInteractiveAuthResponse::Success)
                )
            }
            Ok(russh::client::KeyboardInteractiveAuthResponse::Success) => true,
            _ => false,
        };
        if !ok {
            return Err(anyhow!("the server rejected that username or password"));
        }
    }
    Ok(())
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

/// Connect a profile, taking the secret the UI collected for it.
pub async fn connect_profile(
    profile: &Profile,
    secret: Option<&str>,
    known_hosts: &Path,
) -> Result<Session> {
    connect_profile_with(profile, secret, known_hosts, HostKeyPolicy::LearnUnknown).await
}

/// As `connect_profile`, with an explicit host key policy. Reconnects nobody is
/// watching use `RequireKnown`, so a secret is never handed to a host the user
/// has not seen.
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
