//! The SSH client: connecting, running commands, and installing our public key.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use russh::client::{self, Config, Handle};
use russh::keys::{load_secret_key, PrivateKeyWithHashAlg};
use russh::{ChannelMsg, Disconnect};

use crate::model::{AuthMethod, Profile};

/// Marker the remote echoes so we can tell "command ran" from "shell printed noise".
const OK_MARKER: &str = "__EASYSSH_OK__";
const PRESENT_MARKER: &str = "__EASYSSH_ALREADY_PRESENT__";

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

/// Host key policy. easySSH uses trust-on-first-use against `~/.ssh/known_hosts`:
/// an unknown host is accepted and recorded, but a host whose key *changed*
/// is refused, because that is what a man-in-the-middle looks like.
pub struct Client {
    host: String,
    port: u16,
    /// The `known_hosts` file for the `.ssh` location the user has selected.
    /// russh's convenience helpers assume `~/.ssh/known_hosts`, which would
    /// disagree with the rest of the app once another location is chosen.
    known_hosts: std::path::PathBuf,
    policy: HostKeyPolicy,
    /// Filled in during the handshake so the UI can show the fingerprint.
    fingerprint: Arc<Mutex<Option<String>>>,
    /// Set when we accepted a host we had never seen before.
    first_contact: Arc<AtomicBool>,
    /// The key the server presented, when it differs from the one recorded
    /// for it. Kept so the user can be offered exactly this key as the fix.
    changed: Arc<Mutex<Option<russh::keys::PublicKey>>>,
    /// What to answer connections the server forwards back to us with — the
    /// file or folder this connection is publishing, if any.
    publish: crate::publish::Slot,
}

impl client::Handler for Client {
    type Error = russh::Error;

    /// A program on the server fetched a published URL. The server's remote
    /// forward hands that connection to us as a channel, and it is answered
    /// right here — nothing listens on this machine's network.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let shared = self.publish.read().ok().and_then(|slot| slot.clone());
        match shared {
            Some(shared) => {
                reply.accept().await;
                tokio::spawn(crate::publish::serve(channel.into_stream(), shared));
            }
            // Nothing published: dropping the handle refuses the channel, so
            // the client on the server sees its connection close.
            None => drop(reply),
        }
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // We pin the plain host key. A host presenting a certificate is trusted by
        // its CA, which is a policy easySSH does not try to second-guess.
        let server_public_key = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => return Ok(true),
        };
        let fp = server_public_key
            .fingerprint(Default::default())
            .to_string();
        if let Ok(mut slot) = self.fingerprint.lock() {
            *slot = Some(fp);
        }

        match russh::keys::check_known_hosts_path(
            &self.host,
            self.port,
            server_public_key,
            &self.known_hosts,
        ) {
            // Known and matching.
            Ok(true) => Ok(true),
            // Not in known_hosts at all.
            Ok(false) if self.policy == HostKeyPolicy::RequireKnown => Ok(false),
            Ok(false) => {
                // Trust on first use and remember it.
                self.first_contact.store(true, Ordering::Relaxed);
                if let Err(e) = russh::keys::known_hosts::learn_known_hosts_path(
                    &self.host,
                    self.port,
                    server_public_key,
                    &self.known_hosts,
                ) {
                    log::warn!("could not record host key in known_hosts: {e}");
                }
                Ok(true)
            }
            // The host is known under a different key. Refuse: this is the case
            // worth being loud about. Remember what it presented so the user can
            // review it and, if the change was legitimate, trust it.
            Err(russh::keys::Error::KeyChanged { line }) => {
                log::error!(
                    "host key for {}:{} does not match known_hosts line {line}",
                    self.host,
                    self.port
                );
                if let Ok(mut slot) = self.changed.lock() {
                    *slot = Some(server_public_key.clone());
                }
                Ok(false)
            }
            Err(e) => {
                log::error!(
                    "host key check failed for {}:{} — {e}",
                    self.host,
                    self.port
                );
                Ok(false)
            }
        }
    }
}

/// The server presented a different host key from the one `known_hosts` has
/// for it. Either the server was rebuilt or reinstalled — common with cloud
/// VMs, which get a fresh key when recreated — or someone is in the middle.
///
/// Carried as a typed error so callers can tell it apart from every other
/// failure and offer the fix instead of a dead end.
#[derive(Debug, Clone)]
pub struct HostKeyChanged {
    pub host: String,
    pub port: u16,
    /// The key the server presented this time.
    pub presented: russh::keys::PublicKey,
}

impl HostKeyChanged {
    pub fn fingerprint(&self) -> String {
        self.presented.fingerprint(Default::default()).to_string()
    }
}

impl std::fmt::Display for HostKeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the host key for {}:{} has changed — the server now presents {}, \
             which does not match known_hosts",
            self.host,
            self.port,
            self.fingerprint()
        )
    }
}

impl std::error::Error for HostKeyChanged {}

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

/// Run one command on the remote and collect its output.
pub async fn exec(handle: &Handle<Client>, command: &str) -> Result<Output> {
    exec_limited(handle, command, usize::MAX, None).await
}

/// Like [`exec`], for commands typed by the user: output beyond `max_bytes`
/// is dropped and the command is hung up on after `timeout`, so `tail -f`,
/// `yes` or a huge `cat` cannot hold a channel open forever or eat the app's
/// memory. What arrived until then is still returned, with a note saying why
/// it stops.
pub async fn exec_limited(
    handle: &Handle<Client>,
    command: &str,
    max_bytes: usize,
    timeout: Option<std::time::Duration>,
) -> Result<Output> {
    let mut channel = handle.channel_open_session().await?;
    channel.exec(true, command).await?;
    // Nothing will be written to the command's stdin, so say so. A command
    // that reads stdin would otherwise wait for input that never comes.
    let _ = channel.eof().await;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = None;
    let mut signal = None;
    let mut cut_short = None;

    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    loop {
        let msg = match deadline {
            Some(d) => match tokio::time::timeout_at(d, channel.wait()).await {
                Ok(msg) => msg,
                Err(_) => {
                    cut_short = Some(format!(
                        "[stopped after {}s — easySSH does not wait longer for a command]",
                        timeout.unwrap_or_default().as_secs()
                    ));
                    break;
                }
            },
            None => channel.wait().await,
        };
        let Some(msg) = msg else { break };
        match msg {
            ChannelMsg::Data { ref data } => stdout.extend_from_slice(data),
            ChannelMsg::ExtendedData { ref data, ext } => {
                // ext == 1 is stderr; anything else is not something we asked for.
                if ext == 1 {
                    stderr.extend_from_slice(data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            ChannelMsg::ExitSignal { signal_name, .. } => signal = Some(signal_name),
            _ => {}
        }
        if stdout.len() + stderr.len() > max_bytes {
            cut_short = Some(format!(
                "[output cut off after {} MiB]",
                max_bytes / (1024 * 1024)
            ));
            break;
        }
    }
    if cut_short.is_some() {
        // Hang up without waiting on it: a stuck peer is the reason we are
        // here, and the result is ready now.
        tokio::spawn(async move {
            let _ = channel.close().await;
        });
    }

    let mut stderr = String::from_utf8_lossy(&stderr).into_owned();
    let mut note = |line: String| {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&line);
    };
    // No exit status means the command did not finish normally. Reporting 0
    // would pass off partial output — a cut-off directory listing, say — as
    // complete and successful.
    let code = match (code, signal, cut_short) {
        (_, _, Some(why)) => {
            note(why);
            code.unwrap_or(255)
        }
        (Some(c), _, None) => c,
        (None, Some(sig), None) => {
            note(format!("[killed by signal {sig:?}]"));
            255
        }
        (None, None, None) => {
            note("[the connection closed before the command reported an exit status]".into());
            255
        }
    };

    Ok(Output {
        code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr,
    })
}

/// Append `public_key` to the remote's `~/.ssh/authorized_keys`, idempotently.
///
/// Returns `true` if the key was already there before we ran.
pub async fn install_public_key(
    handle: &Handle<Client>,
    public_key: &str,
) -> Result<(bool, String)> {
    let key = sanitize_public_key(public_key)?;
    let key = key.as_str();

    // umask 077 so a freshly created authorized_keys is private from the start.
    // `restorecon` fixes the SELinux label on RHEL-family hosts and is ignored elsewhere.
    let script = format!(
        r#"umask 077
mkdir -p ~/.ssh || exit 11
touch ~/.ssh/authorized_keys || exit 12
chmod 700 ~/.ssh || exit 13
chmod 600 ~/.ssh/authorized_keys || exit 14
if grep -qxF '{key}' ~/.ssh/authorized_keys 2>/dev/null; then
  printf '%s\n' '{present}'
else
  printf '%s\n' '{key}' >> ~/.ssh/authorized_keys || exit 15
fi
command -v restorecon >/dev/null 2>&1 && restorecon -F ~/.ssh ~/.ssh/authorized_keys >/dev/null 2>&1
printf '%s\n' '{ok}'
"#,
        key = key,
        present = PRESENT_MARKER,
        ok = OK_MARKER,
    );

    let out = exec(handle, &script).await?;
    let already_present = out.stdout.contains(PRESENT_MARKER);

    if !out.stdout.contains(OK_MARKER) {
        let reason = match out.code {
            11 => "could not create ~/.ssh on the remote".to_string(),
            12 | 15 => "could not write ~/.ssh/authorized_keys on the remote".to_string(),
            13 | 14 => "could not set permissions on the remote's ~/.ssh".to_string(),
            other => format!("the remote command exited with status {other}"),
        };
        let detail = out.combined();
        return Err(if detail.is_empty() {
            anyhow!("{reason}")
        } else {
            anyhow!("{reason}: {detail}")
        });
    }

    // Strip our markers so the UI shows only what the remote genuinely said.
    let message = out
        .combined()
        .lines()
        .filter(|l| !l.contains(OK_MARKER) && !l.contains(PRESENT_MARKER))
        .collect::<Vec<_>>()
        .join("\n");

    Ok((already_present, message))
}

/// Make a public key line safe to embed in a single-quoted shell string.
///
/// The algorithm and base64 fields can only contain characters that are already
/// safe. The trailing comment is free-form and belongs to whoever made the key,
/// so a quote or a control character there is stripped rather than treated as
/// an error — the comment carries no meaning to `sshd`.
fn sanitize_public_key(line: &str) -> Result<String> {
    let line = line.trim();
    if line.is_empty() {
        return Err(anyhow!("the public key is empty"));
    }
    if line.contains('\n') || line.contains('\r') {
        return Err(anyhow!("a public key must be a single line"));
    }

    let mut parts = line.splitn(3, ' ');
    let algorithm = parts.next().unwrap_or_default();
    let body = parts.next().unwrap_or_default();
    let comment = parts.next().unwrap_or_default();

    if algorithm.is_empty() || body.is_empty() {
        return Err(anyhow!("'{line}' is not an OpenSSH public key"));
    }
    if !algorithm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '@' || c == '.')
    {
        return Err(anyhow!("the public key's algorithm field looks malformed"));
    }
    if !body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
    {
        return Err(anyhow!("the public key's body is not valid base64"));
    }

    let comment: String = comment
        .chars()
        .filter(|c| !c.is_control() && *c != '\'' && *c != '\\')
        .collect();

    Ok(if comment.trim().is_empty() {
        format!("{algorithm} {body}")
    } else {
        format!("{algorithm} {body} {}", comment.trim())
    })
}

/// Ask the remote for a one-line description of itself, for the session header.
pub async fn describe_remote(handle: &Handle<Client>) -> String {
    match exec(handle, "uname -sr 2>/dev/null || ver").await {
        Ok(out) => {
            let s = out.combined();
            let line = s.lines().next().unwrap_or("").trim();
            if line.is_empty() {
                "connected".into()
            } else {
                line.to_string()
            }
        }
        Err(_) => "connected".into(),
    }
}

/// How long a health probe waits for the server to open a channel. A forward
/// that takes longer than this is already useless to a browser.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(8);

/// Is this session still able to carry a forward?
///
/// `is_closed` alone is not enough. It reports a transport whose task has
/// already exited, and a session can stop carrying traffic long before that:
/// after the laptop sleeps, or a NAT table drops the flow, the socket lingers
/// half-open, russh has noticed nothing, and every channel opened on it hangs
/// instead of failing. That is exactly the state in which easySSH's tunnels
/// look alive in the UI while the browser gets nothing — the bug this exists
/// to detect. Opening one real channel and closing it is the only check that
/// distinguishes the two, so that is what this does.
pub async fn healthy(handle: &Handle<Client>) -> bool {
    healthy_within(handle, HEALTH_TIMEOUT).await
}

/// `healthy` with an explicit deadline, so tests need not wait out the one the
/// app uses.
pub async fn healthy_within(handle: &Handle<Client>, patience: Duration) -> bool {
    if handle.is_closed() {
        return false;
    }
    match tokio::time::timeout(patience, handle.channel_open_session()).await {
        Ok(Ok(channel)) => {
            // Close it politely; a server that refuses is still reachable, and
            // the channel would be dropped anyway.
            let _ = channel.close().await;
            true
        }
        // The server said no. That is still an answer, and an answer can only
        // arrive over a working transport: a host that refuses session
        // channels — a forced command, a restricted account, `MaxSessions`
        // reached — while forwarding happily is healthy for our purposes, and
        // tearing it down every sweep would break exactly the tunnels we are
        // trying to keep.
        Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
            log::debug!("session health probe refused ({reason:?}); the session is alive");
            true
        }
        Ok(Err(e)) => {
            log::debug!("session health probe failed: {e}");
            false
        }
        Err(_) => {
            log::debug!("session health probe timed out after {patience:?}");
            false
        }
    }
}

/// Hang up, without waiting indefinitely on a connection that may be wedged.
///
/// The bound matters because this is called on connections already known to be
/// broken — a session being replaced after it stopped relaying. A polite
/// goodbye down a socket nothing is reading must not hold up the caller.
pub async fn disconnect(handle: &Handle<Client>) {
    let goodbye = handle.disconnect(Disconnect::ByApplication, "easySSH closing", "en");
    if tokio::time::timeout(Duration::from_secs(5), goodbye)
        .await
        .is_err()
    {
        log::debug!("gave up waiting for a disconnect to be acknowledged");
    }
}

#[cfg(test)]
mod tests {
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
        connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
            .await
            .expect("connect");

        assert!(
            session.first_contact,
            "a host absent from known_hosts is first contact"
        );
        assert!(kh.is_file(), "the host key should have been recorded");

        // Connecting again must recognise the host rather than re-learn it.
        let again = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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
        let stale =
            ssh_key::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519).unwrap();
        russh::keys::known_hosts::learn_known_hosts_path(
            "127.0.0.1",
            port,
            stale.public_key(),
            &kh,
        )
        .unwrap();

        let err = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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
        let session = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", net.port, "someone", harness::PASSWORD, &kh)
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

        let session = connect_password("127.0.0.1", net.port, "someone", harness::PASSWORD, &kh)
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

        let err = match connect_password("127.0.0.1", port, "someone", "nope", &kh).await {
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
}

/// Issue #1: two cores pinned for 33 hours. A login the server never answered
/// waited forever, and russh before 0.66 spun its session loop once the
/// keepalive timer fired on that unauthenticated session.
#[cfg(test)]
mod stalled_login {
    use super::*;
    use crate::testserver as harness;

    #[tokio::test]
    async fn a_login_the_server_never_answers_is_abandoned() {
        let port = harness::start().await;
        let kh = harness::known_hosts("stalled-login");
        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(
            AUTH_TIMEOUT + Duration::from_secs(10),
            connect_password("127.0.0.1", port, "someone", harness::STALL_PASSWORD, &kh),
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

    /// Process CPU time, from `ps`, in seconds.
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
                .authenticate_password("someone", harness::STALL_PASSWORD)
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
}
