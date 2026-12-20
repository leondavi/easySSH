//! Serializable types shared with the UI.

use serde::{Deserialize, Serialize};

fn default_port() -> u16 {
    22
}

/// How we authenticate to a host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Interactive password. Never persisted to disk.
    Password,
    /// A private key file on this machine.
    #[default]
    Key,
}

/// A local port that is forwarded to a `host:port` reachable from the remote.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tunnel {
    pub id: String,
    pub name: String,
    pub local_port: u16,
    /// Address as seen *from the remote machine*. `localhost` means the remote itself.
    #[serde(default = "default_remote_host")]
    pub remote_host: String,
    pub remote_port: u16,
    /// Start this tunnel as soon as the session connects.
    #[serde(default)]
    pub auto_start: bool,
    /// `http` or `https`; used to build the URL for the "Open" button.
    #[serde(default = "default_scheme")]
    pub scheme: String,
}

fn default_remote_host() -> String {
    "localhost".into()
}

fn default_scheme() -> String {
    "http".into()
}

impl Tunnel {
    pub fn local_url(&self) -> String {
        format!("{}://127.0.0.1:{}", self.scheme, self.local_port)
    }
}

/// A saved connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub username: String,
    #[serde(default)]
    pub auth: AuthMethod,
    /// Absolute path to the private key used when `auth == Key`.
    #[serde(default)]
    pub key_path: Option<String>,
    #[serde(default)]
    pub tunnels: Vec<Tunnel>,
    /// Unix seconds of the last successful connection.
    #[serde(default)]
    pub last_connected: Option<u64>,
    /// Accent colour swatch shown in the sidebar.
    #[serde(default)]
    pub color: Option<String>,
    /// Set once we have installed our public key in the remote's authorized_keys.
    #[serde(default)]
    pub key_installed: bool,
    /// True for entries derived from an ssh config file. These are rebuilt from
    /// the config on every refresh and are never written to profiles.json; the
    /// first time the user changes or connects to one it becomes theirs.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub from_config: bool,
    /// The `Host` alias this came from. Kept even after the user makes the
    /// connection their own, so we can tell where it originated.
    #[serde(default)]
    pub config_alias: Option<String>,
    /// True once the user has explicitly edited this connection. Merely
    /// connecting does not set it: the ssh config stays the source of truth
    /// for hosts the user has not customised, so deleting a `Host` block
    /// removes the connection here too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub customized: bool,
    /// The sidebar group this connection is filed under, if any. Only
    /// connections easySSH owns can be grouped: the name is kept in
    /// `ez_config.json` beside them, never in the user's own ssh config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The agent that added this connection through the agent API, as it
    /// named itself. Shown in the window, so the user knows to check where a
    /// connection they did not make points before typing a password into it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
}

impl Profile {
    /// `user@host` — what you would type after `ssh`.
    pub fn target(&self) -> String {
        format!("{}@{}", self.username, self.host)
    }
}

/// How a tunnel's automatic restore has gone, for the restore lamp.
///
/// Three states rather than a boolean: "it has never needed putting back" and
/// "it was put back and is fine now" both mean the tunnel works, but only the
/// second is worth the user knowing about, because a link that keeps dropping
/// is a different problem from one that never has.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RestoreState {
    /// Never broken since the session opened — the green lamp.
    #[default]
    Never,
    /// Broken and put back automatically — the yellow lamp.
    Restored,
    /// Broken and could not be put back — the red lamp.
    Failed,
}

/// Live status of one tunnel, pushed to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
    pub id: String,
    pub running: bool,
    pub url: String,
    /// Number of connections proxied since the tunnel started.
    pub connections: u64,
    pub error: Option<String>,
    /// Whether this forward has ever had to be rebuilt under the user, and
    /// whether the last attempt worked.
    pub restore: RestoreState,
    /// How many times it has been rebuilt since the session opened.
    pub restores: u32,
    /// Unix seconds of the last restore attempt, successful or not.
    pub restored_at: Option<u64>,
    /// What happened last time — "the connection dropped and was rebuilt", or
    /// why it could not be.
    pub restore_note: Option<String>,
}

/// Live status of one session, pushed to the UI.
#[derive(Debug, Clone, Serialize)]
pub struct SessionStatus {
    pub profile_id: String,
    pub connected: bool,
    /// True when the session is open in easySSH's books but its SSH transport
    /// has stopped carrying traffic and has not yet been replaced. Shown so the
    /// user is not left staring at a green lamp beside a browser that hangs.
    pub degraded: bool,
    /// SHA256 fingerprint of the server host key.
    pub server_fingerprint: Option<String>,
    /// True when this host was not in known_hosts and we have just recorded it.
    pub first_contact: bool,
    pub tunnels: Vec<TunnelStatus>,
}

/// Result of the "connect for the first time and install my key" flow.
#[derive(Debug, Clone, Serialize)]
pub struct SetupResult {
    pub installed: bool,
    /// True when the key was already present in authorized_keys.
    pub already_present: bool,
    /// True when the key already logged in before anything was installed, so
    /// the password was never sent.
    pub already_worked: bool,
    pub key_path: String,
    pub public_key: String,
    pub server_fingerprint: String,
    pub remote_message: String,
}

/// A private key discovered on this machine.
#[derive(Debug, Clone, Serialize)]
pub struct KeyInfo {
    pub path: String,
    pub name: String,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
    pub encrypted: bool,
    /// `OpenSSH`, `PEM` or `PuTTY` — how the file is encoded. Shown because a
    /// `.pem` from AWS looks nothing like the key `ssh-keygen` writes.
    pub format: String,
    /// True when the file's permissions are looser than 0600, which the system
    /// `ssh` refuses outright. easySSH's own connection does not care, so this
    /// is the difference between a key that works here and one that also works
    /// in the terminal.
    pub permissions_open: bool,
}

/// A key the user picked in the file dialog, once easySSH has worked out what
/// it actually is and put it into a state `ssh` accepts.
#[derive(Debug, Clone, Serialize)]
pub struct KeyChoice {
    pub key: KeyInfo,
    /// What had to be done to it — tightened permissions, a copy into the
    /// `.ssh` directory, the private half found beside the public one. Empty
    /// when the file was usable exactly as it was.
    pub note: String,
}

/// Something easySSH quietly put right about a key on the way to using it.
#[derive(Debug, Clone, Serialize)]
pub struct KeyNotice {
    pub path: String,
    /// A sentence for the UI: what was fixed, or what the user has to do.
    pub message: String,
    /// False when the key is still one the system `ssh` will refuse.
    pub fixed: bool,
}

/// A place on this machine where SSH configuration and keys live.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshLocation {
    /// Stable id: the absolute directory path.
    pub id: String,
    /// What the picker shows, e.g. "Personal (~/.ssh)".
    pub label: String,
    pub dir: String,
    /// The `config` file inside `dir`, whether or not it exists yet.
    pub config_path: String,
    pub dir_exists: bool,
    pub config_exists: bool,
    /// How many private keys and `Host` entries we found here.
    pub key_count: usize,
    pub host_count: usize,
    /// True for the conventional per-user location for this OS.
    pub is_default: bool,
    /// `user` or `system`; system locations are read-only for key generation.
    pub scope: String,
    /// True for a folder the user added by hand, which they can also remove.
    /// The ones easySSH finds on its own cannot be removed.
    pub added: bool,
}

/// One `Host` block from an ssh config file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshHostEntry {
    /// The name you would type after `ssh`.
    pub alias: String,
    pub hostname: String,
    pub user: Option<String>,
    pub port: u16,
    pub identity_file: Option<String>,
    /// The config file this block came from, once Includes are followed.
    pub source: String,
    /// True when easySSH already has a profile for this alias/host.
    pub already_imported: bool,
    /// True when this host can log in without typing a password: an
    /// `IdentityFile` that exists on disk, or a default key ssh would try.
    pub auto_auth: bool,
    /// Why `auto_auth` is what it is, shown next to the host.
    pub auth_note: String,
}

/// User settings that are not tied to one connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Settings {
    /// The `.ssh` directory the app is currently focused on. `None` means the default.
    #[serde(default)]
    pub ssh_dir: Option<String>,
    /// Whether hosts read from the user's ssh config are listed alongside the
    /// connections easySSH owns. Off leaves only easySSH's own list.
    #[serde(default = "yes")]
    pub show_config_hosts: bool,
    /// Whether easySSH watches its own forwards and rebuilds the ones that
    /// have stopped carrying traffic. On by default: a dead forward is
    /// indistinguishable from a slow server in the browser, so leaving it to
    /// the user to notice is the behaviour this setting exists to replace.
    #[serde(default = "yes")]
    pub auto_restore_tunnels: bool,
    /// The terminal app the Terminal button opens, by the id `terminal::available`
    /// gives it. `None` leaves the choice to easySSH, as before this existed.
    #[serde(default)]
    pub terminal: Option<String>,
    /// The sidebar order as kept by 1.6.7 and earlier. It now lives in each
    /// location's `ez_config.json` (`SidebarLayout`); this is read once to
    /// carry an existing arrangement across, then cleared.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profile_order: Vec<String>,
    /// Folders holding an ssh config that the user added to the location
    /// picker, beyond the ones easySSH finds on its own. Absolute paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_ssh_dirs: Vec<String>,
    /// Whether the local Agents API is switched on. Off until the user turns
    /// it on from the window; agents cannot change it.
    #[serde(default)]
    pub agent_api: bool,
}

/// How the sidebar sorts connections.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortMode {
    /// The order the user arranged by dragging, or the automatic order (live
    /// first, then most recently used) until they arrange one.
    #[default]
    Custom,
    /// A to Z by connection name.
    Name,
    /// By host, then user.
    Host,
    /// Most recently connected first.
    Recent,
}

/// How the sidebar is arranged for one `.ssh` location. Saved with that
/// location's connections in `ez_config.json`, so the arrangement travels
/// with them rather than living in the app's own settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidebarLayout {
    #[serde(default)]
    pub sort: SortMode,
    /// Profile ids in the order the user arranged, used by `SortMode::Custom`.
    /// Empty means the automatic order. Includes hosts from the ssh config,
    /// whose ids are stable for a given location.
    #[serde(default)]
    pub order: Vec<String>,
    /// Groups of hosts read from the user's ssh config, by profile id.
    /// Kept here rather than by copying those hosts into ez_config: a copy
    /// would be included first and take over `ssh <alias>` for the whole
    /// machine, which filing a host in a group must never do.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub config_groups: std::collections::BTreeMap<String, String>,
}

/// `serde` needs a function to default a `bool` to true.
fn yes() -> bool {
    true
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            ssh_dir: None,
            show_config_hosts: true,
            auto_restore_tunnels: true,
            terminal: None,
            profile_order: Vec::new(),
            extra_ssh_dirs: Vec::new(),
            agent_api: false,
        }
    }
}

/// A terminal app installed on this machine that easySSH knows how to drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TerminalApp {
    /// Stable handle stored in the settings.
    pub id: String,
    /// What the settings menu calls it.
    pub name: String,
}

/// One entry in a `known_hosts` file.
#[derive(Debug, Clone, Serialize)]
pub struct KnownHost {
    /// 1-based line number in the file — the handle used to remove it.
    pub line: usize,
    /// Host patterns this entry covers. Empty when the entry is hashed.
    pub hosts: Vec<String>,
    /// True for `HashKnownHosts` entries, whose names cannot be recovered.
    pub hashed: bool,
    /// `cert-authority` or `revoked`, when the line carries a marker.
    pub marker: Option<String>,
    pub algorithm: String,
    pub fingerprint: String,
    pub comment: String,
    /// Names of saved connections that rely on this entry.
    pub used_by: Vec<String>,
    /// False when the line could not be understood; it is still listed so it
    /// can be removed.
    pub parsed: bool,
}

/// Identifies an entry to remove, including the fingerprint the UI showed, so
/// a file edited underneath us cannot cause the wrong line to be deleted.
#[derive(Debug, Clone, Deserialize)]
pub struct KnownHostRef {
    pub line: usize,
    pub fingerprint: String,
}

/// A server whose host key no longer matches `known_hosts`, as shown to the
/// user so they can decide whether to trust the new key.
#[derive(Debug, Clone, Serialize)]
pub struct HostKeyChange {
    pub host: String,
    pub port: u16,
    pub algorithm: String,
    /// The fingerprint the server presents now.
    pub fingerprint: String,
    /// The `known_hosts` file the stale entries are in.
    pub known_hosts: String,
    /// The entries recording the old key, which accepting will remove.
    pub previous: Vec<KnownHost>,
}

/// The result of running one command on a connected host.
///
/// Returned in full rather than as a single string: a command that prints
/// nothing is indistinguishable from a command that failed to run unless the
/// exit status comes back with it.
#[derive(Debug, Clone, Serialize)]
pub struct CommandResult {
    pub code: u32,
    pub stdout: String,
    pub stderr: String,
}

/// Result of the background health checks for one connection.
///
/// Every field is optional because "we have not looked yet" is a distinct state
/// from "we looked and the answer is no" — the UI shows them differently.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ProbeStatus {
    pub profile_id: String,
    /// Whether the SSH port accepted a TCP connection.
    pub reachable: Option<bool>,
    pub reachable_at: Option<u64>,
    /// Whether the configured key logs in without a password.
    pub key_auth: Option<bool>,
    pub key_auth_at: Option<u64>,
    /// Why `key_auth` is false, or why it could not be determined.
    pub key_auth_note: Option<String>,
    /// The key found to log in without a password, when one did — which may
    /// not be the one the connection was set to use.
    pub passwordless_key: Option<String>,
    /// The server presented a host key that does not match `known_hosts`.
    /// Details, and the fix, come from the `host_key_change` command.
    pub host_key_changed: bool,
}
