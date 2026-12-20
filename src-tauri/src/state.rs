//! Everything the app holds in memory: profiles, live sessions, live tunnels.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::model::{
    ProbeStatus, Profile, RestoreState, SessionStatus, Settings, SidebarLayout, Tunnel,
    TunnelStatus,
};
use crate::ssh::Session;
use crate::tunnels::RunningTunnel;

/// What has happened to one forward since its session opened, for the restore
/// lamp. Lives in memory only: a fresh connection starts with a clean sheet,
/// which is what the green "never restored" lamp is meant to mean.
#[derive(Debug, Clone, Default)]
pub struct RestoreRecord {
    /// Successful rebuilds.
    pub count: u32,
    /// True when the most recent attempt failed, so the lamp goes red rather
    /// than yellow. Cleared by the next attempt that works.
    pub failed: bool,
    /// Unix seconds of the last attempt, successful or not.
    pub at: Option<u64>,
    /// A sentence for the tooltip: what broke, and what was done about it.
    pub note: Option<String>,
}

impl RestoreRecord {
    pub fn state(&self) -> RestoreState {
        if self.failed {
            RestoreState::Failed
        } else if self.count > 0 {
            RestoreState::Restored
        } else {
            RestoreState::Never
        }
    }
}

/// One connected host and the forwards running over it.
pub struct LiveSession {
    pub session: Session,
    pub tunnels: HashMap<String, RunningTunnel>,
    /// Errors reported by tunnel tasks after they started, keyed by tunnel id.
    pub tunnel_errors: Arc<Mutex<HashMap<String, String>>>,
    pub remote_description: String,
    /// Tunnel ids the user wants up. A forward whose id is still in here when
    /// it stops is one to rebuild; one the user switched off is not, and the
    /// distinction is the whole difference between restoring a tunnel and
    /// fighting the user over it.
    pub desired: HashSet<String>,
    /// Restore history per tunnel id.
    pub restores: HashMap<String, RestoreRecord>,
    /// The secret this session authenticated with — a password, or a key
    /// passphrase — kept in memory for as long as the session is open so it can
    /// be rebuilt without prompting again. Never persisted, never logged, and
    /// dropped with the session.
    pub secret: Option<String>,
    /// True while the SSH transport is known to be broken and easySSH has not
    /// managed to replace it. The UI needs this because a session in that state
    /// is still open as far as the connection list is concerned, but nothing
    /// sent through it arrives — the exact state that used to be invisible.
    pub degraded: bool,
    /// Consecutive failed attempts to rebuild this session, used to grow the
    /// wait between them.
    pub restore_failures: u32,
    /// When the next rebuild may be attempted. `None` means "as soon as the
    /// supervisor notices".
    pub next_restore: Option<std::time::Instant>,
    /// The one file or folder this connection is publishing as a URL, if any.
    /// One per connection, by design: a second would need its own port and
    /// its own link to keep track of, for no real gain.
    pub publication: Option<crate::publish::Publication>,
    /// Unique to this session object. Background work that snapshots a
    /// session and comes back later (a rebuild, a tunnel restart) checks it
    /// still matches, so it never acts on a session the user has since closed
    /// and reopened under the same connection id.
    pub generation: u64,
    /// The agent that opened this session, as it named itself; `None` when
    /// the user did. An agent is asked not to close a session it did not open.
    pub opened_by: Option<String>,
}

/// Source of `LiveSession::generation`.
static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl LiveSession {
    /// A session that has just been opened: nothing wanted, nothing restored.
    pub fn new(session: Session, remote_description: String, secret: Option<String>) -> Self {
        Self {
            session,
            tunnels: HashMap::new(),
            tunnel_errors: Arc::new(Mutex::new(HashMap::new())),
            remote_description,
            desired: HashSet::new(),
            restores: HashMap::new(),
            secret,
            degraded: false,
            restore_failures: 0,
            next_restore: None,
            publication: None,
            generation: GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            opened_by: None,
        }
    }
}

impl LiveSession {
    pub async fn status(&self, profile: &Profile) -> SessionStatus {
        let errors = self.tunnel_errors.lock().await.clone();
        let tunnels = profile
            .tunnels
            .iter()
            .map(|spec| self.tunnel_status(spec, &errors))
            .collect();

        SessionStatus {
            profile_id: profile.id.clone(),
            connected: true,
            // A transport that has closed under a session with no tunnels was
            // never noticed by the sweep (it only checks sessions with
            // forwards to keep), so the lamp stayed green on a dead session.
            degraded: self.degraded || self.session.handle.is_closed(),
            server_fingerprint: Some(self.session.fingerprint.clone()),
            first_contact: self.session.first_contact,
            tunnels,
        }
    }

    fn tunnel_status(&self, spec: &Tunnel, errors: &HashMap<String, String>) -> TunnelStatus {
        let running = self.tunnels.get(&spec.id);
        let restore = self.restores.get(&spec.id);
        TunnelStatus {
            id: spec.id.clone(),
            running: running.map(|t| t.is_alive()).unwrap_or(false),
            url: spec.local_url(),
            connections: running
                .map(|t| t.connections.load(std::sync::atomic::Ordering::Relaxed))
                .unwrap_or(0),
            error: errors.get(&spec.id).cloned(),
            restore: restore.map(|r| r.state()).unwrap_or_default(),
            restores: restore.map(|r| r.count).unwrap_or(0),
            restored_at: restore.and_then(|r| r.at),
            restore_note: restore.and_then(|r| r.note.clone()),
        }
    }

    /// Note that a forward was rebuilt successfully.
    pub fn record_restored(&mut self, tunnel_id: &str, why: &str) {
        let record = self.restores.entry(tunnel_id.to_string()).or_default();
        record.count = record.count.saturating_add(1);
        record.failed = false;
        record.at = Some(crate::store::now());
        record.note = Some(format!("{why} — rebuilt automatically ({}x)", record.count));
    }

    /// Note that a forward could not be rebuilt. The successful-restore count is
    /// kept: "restored twice, then failed" is more useful than either alone.
    pub fn record_restore_failed(&mut self, tunnel_id: &str, why: &str) {
        let record = self.restores.entry(tunnel_id.to_string()).or_default();
        record.failed = true;
        record.at = Some(crate::store::now());
        record.note = Some(why.to_string());
    }
}

/// What the background checks know about one connection, plus the bookkeeping
/// that keeps a failing key from being retried too eagerly.
#[derive(Default)]
pub struct ProbeRecord {
    pub status: ProbeStatus,
    /// Consecutive key-login failures, used to grow the retry interval.
    pub failures: u32,
    /// When the key may next be tested. `None` means "as soon as possible".
    pub next_key_check: Option<std::time::Instant>,
}

/// The `.ssh` directory a set of settings points at. Free-standing so startup
/// can find the connection store before there is an `Inner` to ask.
pub fn ssh_dir_for(settings: &Settings) -> std::path::PathBuf {
    match &settings.ssh_dir {
        Some(dir) if !dir.is_empty() => std::path::PathBuf::from(dir),
        _ => crate::keys::default_ssh_dir_path().unwrap_or_default(),
    }
}

#[derive(Default)]
pub struct Inner {
    pub profiles: Vec<Profile>,
    pub sessions: HashMap<String, LiveSession>,
    pub settings: Settings,
    pub probes: HashMap<String, ProbeRecord>,
    /// Connections whose server presented a changed host key, with the key it
    /// presented — the one the user is offered to trust in its place.
    pub host_key_changes: HashMap<String, crate::ssh::HostKeyChanged>,
    /// How the sidebar is arranged for the focused `.ssh` location. Saved in
    /// that location's `ez_config.json` with its connections.
    pub layout: SidebarLayout,
}

impl Inner {
    /// Whether a connection appears in the sidebar, which decides whether the
    /// background probes test it. Mirrors the front end's filter: a host that
    /// only comes from the ssh config is hidden while `show_config_hosts` is
    /// off, unless it is connected. Probing hidden hosts sent handshakes and
    /// TCP connects to servers the user had chosen not to see, for lamps
    /// nobody could look at.
    pub fn is_shown(&self, p: &Profile) -> bool {
        !p.from_config || self.settings.show_config_hosts || self.sessions.contains_key(&p.id)
    }

    /// The `.ssh` directory the user is focused on, falling back to the
    /// conventional one for this OS.
    pub fn ssh_dir(&self) -> std::path::PathBuf {
        ssh_dir_for(&self.settings)
    }

    /// Write the connections easySSH owns, and the sidebar layout, to
    /// `ez_config` and its sidecar in that directory.
    pub fn persist(&self) -> std::io::Result<()> {
        crate::ezconfig::save(&self.ssh_dir(), &self.profiles, &self.layout)
    }

    /// Make a change and save it, or leave nothing changed. Found in review:
    /// commands changed the in-memory list or layout before saving, so a
    /// save that failed (and that the UI rolled back) came back on the next
    /// reload, and was written by the next save that worked.
    pub fn change_and_persist<T>(
        &mut self,
        change: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let (profiles, layout) = (self.profiles.clone(), self.layout.clone());
        let undo = |inner: &mut Self| {
            inner.profiles = profiles;
            inner.layout = layout;
        };
        match change(self) {
            Ok(value) => match self.persist() {
                Ok(()) => Ok(value),
                Err(e) => {
                    undo(self);
                    Err(e.to_string())
                }
            },
            Err(e) => {
                undo(self);
                Err(e)
            }
        }
    }

    /// The connections as the UI should see them: a host from the ssh
    /// config shows the group kept for it in the layout (see
    /// `SidebarLayout::config_groups`).
    pub fn listed_profiles(&self) -> Vec<Profile> {
        let mut out = self.profiles.clone();
        for p in &mut out {
            if p.group.is_none() {
                p.group = self.layout.config_groups.get(&p.id).cloned();
            }
        }
        out
    }

    /// Load the sidebar layout of the focused location. A location without
    /// one takes the order 1.6.7 kept in the app's settings, once: the
    /// setting is then cleared, so choosing the automatic order later is not
    /// undone by the next start.
    ///
    /// Returns true when the settings changed and need saving; the caller
    /// saves them, which keeps this free of the app's real settings file.
    #[must_use]
    pub fn load_layout(&mut self) -> bool {
        self.layout = crate::ezconfig::load_layout(&self.ssh_dir());
        if !self.layout.order.is_empty() || self.settings.profile_order.is_empty() {
            return false;
        }
        self.layout.order = std::mem::take(&mut self.settings.profile_order);
        if self.persist().is_ok() {
            return true;
        }
        // Put it back: the move is retried on the next start.
        self.settings.profile_order = self.layout.order.clone();
        false
    }

    /// Remember that this connection's server presented a changed host key,
    /// and flag it on the connection's health so the UI can offer the fix.
    pub fn record_host_key_change(&mut self, profile_id: &str, change: crate::ssh::HostKeyChanged) {
        let record = self.probes.entry(profile_id.to_string()).or_default();
        record.status.profile_id = profile_id.to_string();
        record.status.host_key_changed = true;
        self.host_key_changes.insert(profile_id.to_string(), change);
    }

    /// The host key matches again — fixed here, by hand, or with `ssh-keygen -R`.
    pub fn clear_host_key_change(&mut self, profile_id: &str) {
        self.host_key_changes.remove(profile_id);
        if let Some(record) = self.probes.get_mut(profile_id) {
            record.status.host_key_changed = false;
        }
    }

    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn profile_mut(&mut self, id: &str) -> Option<&mut Profile> {
        self.profiles.iter_mut().find(|p| p.id == id)
    }

    /// Rebuild the connection list's config-derived entries from the focused
    /// `.ssh` directory, so choosing a configuration immediately shows the
    /// servers defined in it.
    ///
    /// A host already covered by a saved profile is left alone — the user's own
    /// settings for it win over what the config file says.
    pub fn sync_config_profiles(&mut self) {
        let dir = self.ssh_dir();
        let defined = crate::sshconfig::parse_config(&crate::sshconfig::config_path_for(&dir))
            .unwrap_or_default();

        // Link a saved connection back to the config when it plainly came from
        // there: same host and port, and nothing the user has added since.
        // Earlier versions copied config hosts into profiles.json as free-
        // standing entries, which then shadowed the config file and could not
        // be removed by deleting their `Host` block.
        for p in &mut self.profiles {
            let untouched = p.config_alias.is_none()
                && !p.customized
                && p.tunnels.is_empty()
                && !p.key_installed;
            if !untouched {
                continue;
            }
            // Require the name to match the alias too. The old import flow
            // named every copy after its `Host` alias, so this identifies them
            // precisely, while a connection the user typed in themselves keeps
            // its own name and is left alone.
            if let Some(host) = defined.iter().find(|h| {
                h.port == p.port && h.hostname.eq_ignore_ascii_case(&p.host) && h.alias == p.name
            }) {
                p.config_alias = Some(host.alias.clone());
            }
        }

        // An entry that came from a config file and was never explicitly edited
        // is not the user's own, however it ended up in profiles.json. Treating
        // it as derived here means it tracks the config — including vanishing
        // when its `Host` block is deleted.
        for p in &mut self.profiles {
            if p.config_alias.is_some() && !p.customized {
                p.from_config = true;
            }
        }

        // Anything still connected must survive, or we would orphan its session.
        self.profiles
            .retain(|p| !p.from_config || self.sessions.contains_key(&p.id));

        let owned: Vec<Profile> = self
            .profiles
            .iter()
            .filter(|p| !p.from_config)
            .cloned()
            .collect();
        let Ok(hosts) = crate::sshconfig::hosts_for(&dir, &owned) else {
            return;
        };

        for host in hosts {
            if host.already_imported {
                continue;
            }
            let id = derived_id(&dir.display().to_string(), &host.alias);
            if self.profiles.iter().any(|p| p.id == id) {
                continue; // already present and connected
            }

            // A host with a key configured locally can go straight to key auth.
            let auth = if host.auto_auth && host.identity_file.is_some() {
                crate::model::AuthMethod::Key
            } else {
                crate::model::AuthMethod::Password
            };

            self.profiles.push(Profile {
                id,
                name: host.alias.clone(),
                host: host.hostname.clone(),
                port: host.port,
                username: host
                    .user
                    .clone()
                    .unwrap_or_else(crate::ezconfig::local_user),
                auth,
                key_path: host.identity_file.clone(),
                tunnels: Vec::new(),
                last_connected: None,
                color: None,
                key_installed: false,
                from_config: true,
                config_alias: Some(host.alias),
                customized: false,
                group: None,
                added_by: None,
            });
        }
    }

    /// Record that `key_path` logs in to a connection without a password, and
    /// make the connection use it.
    ///
    /// This is what makes "Set Up" unnecessary for a server that already
    /// trusts a key on this machine: the connection switches to that key and
    /// counts as set up, exactly as if easySSH had installed it. Returns true
    /// when anything the UI shows changed.
    ///
    /// A connection derived from the ssh config is updated in memory only.
    /// Writing it out would take it over from the config, which only an
    /// explicit edit is allowed to do.
    pub fn record_working_key(&mut self, profile_id: &str, key_path: &str) -> bool {
        let record = self.probes.entry(profile_id.to_string()).or_default();
        record.status.profile_id = profile_id.to_string();
        record.status.key_auth = Some(true);
        record.status.key_auth_note = None;
        record.status.key_auth_at = Some(crate::store::now());
        record.status.passwordless_key = Some(key_path.to_string());
        record.failures = 0;

        let Some(p) = self.profile_mut(profile_id) else {
            return false;
        };
        let already = p.auth == crate::model::AuthMethod::Key
            && p.key_path.as_deref() == Some(key_path)
            && p.key_installed;
        if already {
            return false;
        }
        p.auth = crate::model::AuthMethod::Key;
        p.key_path = Some(key_path.to_string());
        p.key_installed = true;
        let owned = !p.from_config;
        if owned {
            if let Err(e) = self.persist() {
                log::warn!("could not save the discovered key for {profile_id}: {e}");
            }
        }
        true
    }

    /// Mark a connection as the user's own, so it persists independently of
    /// the ssh config. Only an explicit edit does this — see `customized`.
    pub fn adopt(&mut self, id: &str) {
        if let Some(p) = self.profile_mut(id) {
            p.from_config = false;
            p.customized = true;
        }
    }
}

/// Stable across refreshes, so the selected row does not jump when the list
/// is rebuilt.
fn derived_id(dir: &str, alias: &str) -> String {
    format!("config:{dir}:{alias}")
}

/// Tauri managed state. A single lock keeps profile edits and session
/// bookkeeping from racing each other.
#[derive(Default)]
pub struct AppState {
    pub inner: Mutex<Inner>,
    /// Held for the duration of a tunnel-restore sweep, so only one runs at a
    /// time. Two overlapping sweeps would each rebuild the same forwards, and
    /// the loser of the race for the local port would be recorded as a restore
    /// that failed — a red lamp over a tunnel that is working perfectly well.
    pub sweeping: Mutex<()>,
    /// Sends and fetches in flight, for the window and the agent API alike.
    pub transfers: crate::transfers::Registry,
    /// The local Agents API: whether it is listening, and what agents did.
    pub agent: crate::agentapi::Control,
}

impl AppState {
    pub fn new(profiles: Vec<Profile>, settings: Settings) -> Self {
        let mut inner = Inner {
            profiles,
            sessions: HashMap::new(),
            settings,
            probes: HashMap::new(),
            host_key_changes: HashMap::new(),
            layout: SidebarLayout::default(),
        };
        // Populate the config-derived connections before the window opens, so
        // the sidebar is already complete on first paint.
        inner.sync_config_profiles();
        if inner.load_layout() {
            let _ = crate::store::save_settings(&inner.settings);
        }
        Self {
            inner: Mutex::new(inner),
            sweeping: Mutex::new(()),
            transfers: Default::default(),
            agent: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AuthMethod, Settings};

    /// A password connection whose server already trusts a key is switched to
    /// that key and counts as set up — and it is saved, so it sticks.
    #[test]
    fn a_working_key_switches_an_owned_connection_and_is_saved() {
        let dir = config_dir("working-owned", "");
        let mut inner = inner_for(&dir, vec![saved("Mine", "10.0.0.5", 22)]);
        let id = inner.profiles[0].id.clone();

        assert!(inner.record_working_key(&id, "/keys/id_ed25519"));
        let p = inner.profile(&id).unwrap();
        assert_eq!(p.auth, AuthMethod::Key);
        assert_eq!(p.key_path.as_deref(), Some("/keys/id_ed25519"));
        assert!(p.key_installed, "it should count as set up");
        assert_eq!(inner.probes[&id].status.key_auth, Some(true));

        let saved = std::fs::read_to_string(crate::ezconfig::path_for(&dir)).unwrap();
        assert!(saved.contains("/keys/id_ed25519"), "not saved:\n{saved}");

        // Seeing it again is not news.
        assert!(!inner.record_working_key(&id, "/keys/id_ed25519"));
    }

    /// A host from the ssh config is updated in memory only: writing it out
    /// would take it over from the config without the user editing it.
    #[test]
    fn a_working_key_does_not_take_over_a_config_host() {
        let dir = config_dir("working-config", "Host web\n  HostName 10.0.0.5\n");
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();
        let id = inner.profiles[0].id.clone();

        assert!(inner.record_working_key(&id, "/keys/id_ed25519"));
        assert!(inner.profile(&id).unwrap().key_installed);
        assert!(inner.profile(&id).unwrap().from_config, "it was adopted");
        let saved = std::fs::read_to_string(crate::ezconfig::path_for(&dir)).unwrap_or_default();
        assert!(!saved.contains("10.0.0.5"), "a config host was written out");
    }

    /// The three lamp colours the user asked for, in the order they happen.
    #[test]
    fn the_restore_lamp_reads_green_then_yellow_then_red() {
        let mut r = RestoreRecord::default();
        assert_eq!(r.state(), RestoreState::Never, "a fresh forward is green");

        r.count = 1;
        assert_eq!(
            r.state(),
            RestoreState::Restored,
            "a forward that was put back is yellow"
        );

        r.failed = true;
        assert_eq!(
            r.state(),
            RestoreState::Failed,
            "a forward that could not be put back is red"
        );

        // A later success clears the red without forgetting the history.
        r.failed = false;
        r.count = 2;
        assert_eq!(r.state(), RestoreState::Restored);
        assert_eq!(r.count, 2);
    }

    /// Red must win over yellow. A forward that was restored twice and then
    /// failed is broken now, and that is what the lamp has to say.
    #[test]
    fn a_failed_restore_outranks_earlier_successes() {
        let r = RestoreRecord {
            count: 2,
            failed: true,
            ..Default::default()
        };
        assert_eq!(r.state(), RestoreState::Failed);
    }

    fn config_dir(tag: &str, body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("easyssh-state-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config"), body).unwrap();
        dir
    }

    fn inner_for(dir: &std::path::Path, profiles: Vec<Profile>) -> Inner {
        Inner {
            profiles,
            sessions: HashMap::new(),
            settings: Settings {
                ssh_dir: Some(dir.display().to_string()),
                ..Settings::default()
            },
            probes: HashMap::new(),
            host_key_changes: HashMap::new(),
            layout: SidebarLayout::default(),
        }
    }

    fn saved(name: &str, host: &str, port: u16) -> Profile {
        Profile {
            id: format!("saved-{name}"),
            name: name.into(),
            host: host.into(),
            port,
            username: "me".into(),
            auth: AuthMethod::Password,
            key_path: None,
            tunnels: Vec::new(),
            last_connected: None,
            color: None,
            key_installed: false,
            from_config: false,
            config_alias: None,
            customized: false,
            group: None,
            added_by: None,
        }
    }

    #[test]
    fn config_hosts_become_connections() {
        let dir = config_dir(
            "basic",
            "Host web\n  HostName 10.0.0.5\n  User deploy\n  Port 2222\n",
        );
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();

        assert_eq!(inner.profiles.len(), 1);
        let p = &inner.profiles[0];
        assert_eq!(p.host, "10.0.0.5");
        assert_eq!(p.username, "deploy");
        assert_eq!(p.port, 2222);
        assert!(p.from_config);
        assert_eq!(p.config_alias.as_deref(), Some("web"));
    }

    #[test]
    fn a_differently_named_connection_to_a_config_host_is_left_alone() {
        // Same host as a config block but the user's own name for it: not an
        // import copy, so it keeps its identity rather than being relinked.
        let dir = config_dir("named", "Host web\n  HostName 10.0.0.5\n");
        let mut inner = inner_for(&dir, vec![saved("My box", "10.0.0.5", 22)]);
        inner.sync_config_profiles();

        let kept = inner
            .profiles
            .iter()
            .find(|p| !p.from_config)
            .expect("kept");
        assert_eq!(kept.name, "My box");
        assert!(kept.config_alias.is_none());
    }

    #[test]
    fn a_saved_profile_wins_over_the_same_config_host() {
        let dir = config_dir("dedupe", "Host web\n  HostName 10.0.0.5\n  User deploy\n");
        let mut inner = inner_for(&dir, vec![saved("Mine", "10.0.0.5", 22)]);
        inner.sync_config_profiles();

        // One entry, and it is the user's — not a duplicate from the config.
        assert_eq!(inner.profiles.len(), 1);
        assert_eq!(inner.profiles[0].name, "Mine");
        assert!(!inner.profiles[0].from_config);
    }

    #[test]
    fn refreshing_is_stable_and_does_not_accumulate() {
        let dir = config_dir(
            "stable",
            "Host a\n  HostName a.example\nHost b\n  HostName b.example\n",
        );
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();
        let first: Vec<String> = inner.profiles.iter().map(|p| p.id.clone()).collect();

        inner.sync_config_profiles();
        let second: Vec<String> = inner.profiles.iter().map(|p| p.id.clone()).collect();

        assert_eq!(inner.profiles.len(), 2);
        // Ids must be stable, or the selected row would jump on every refresh.
        assert_eq!(first, second);
    }

    #[test]
    fn adopting_makes_an_entry_the_users_own() {
        let dir = config_dir("adopt", "Host web\n  HostName 10.0.0.5\n");
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();
        let id = inner.profiles[0].id.clone();

        inner.adopt(&id);
        assert!(!inner.profiles[0].from_config);

        // Once adopted it survives a refresh rather than being rebuilt.
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 1);
        assert!(!inner.profiles[0].from_config);
    }

    #[test]
    fn switching_location_replaces_the_derived_entries() {
        let a = config_dir("switch-a", "Host alpha\n  HostName alpha.example\n");
        let b = config_dir("switch-b", "Host beta\n  HostName beta.example\n");

        let mut inner = inner_for(&a, vec![saved("Mine", "mine.example", 22)]);
        inner.sync_config_profiles();
        assert!(inner.profiles.iter().any(|p| p.host == "alpha.example"));

        inner.settings.ssh_dir = Some(b.display().to_string());
        inner.sync_config_profiles();

        // The previous location's hosts must be gone, not merged in.
        assert!(!inner.profiles.iter().any(|p| p.host == "alpha.example"));
        assert!(inner.profiles.iter().any(|p| p.host == "beta.example"));
        assert!(inner.profiles.iter().any(|p| p.host == "mine.example"));
        assert_eq!(inner.profiles.len(), 2);
    }

    #[test]
    fn a_location_with_no_hosts_clears_the_derived_entries() {
        let a = config_dir("empty-a", "Host alpha\n  HostName alpha.example\n");
        // A config with only a wildcard block defines no connectable host —
        // this is what /etc/ssh/ssh_config normally looks like.
        let empty = config_dir("empty-b", "Host *\n  ServerAliveInterval 60\n");

        let mut inner = inner_for(&a, vec![saved("Mine", "mine.example", 22)]);
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 2);

        inner.settings.ssh_dir = Some(empty.display().to_string());
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 1);
        assert_eq!(inner.profiles[0].name, "Mine");
    }

    #[test]
    fn a_missing_directory_is_a_valid_selection() {
        let a = config_dir("missing-a", "Host alpha\n  HostName alpha.example\n");
        let mut inner = inner_for(&a, Vec::new());
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 1);

        inner.settings.ssh_dir = Some("/nonexistent/easyssh/path".into());
        inner.sync_config_profiles();
        assert!(inner.profiles.is_empty());
    }

    #[test]
    fn deleting_a_host_from_the_config_removes_the_connection() {
        let dir = config_dir(
            "deleted",
            "Host web\n  HostName 10.0.0.5\nHost db\n  HostName db.internal\n",
        );
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 2);

        // Connecting must not take ownership, or the entry would outlive its
        // Host block. Simulate what `connect` does: record the time only.
        let id = inner.profiles[0].id.clone();
        inner.profile_mut(&id).unwrap().last_connected = Some(1);

        // The user removes `web` from the config file.
        std::fs::write(dir.join("config"), "Host db\n  HostName db.internal\n").unwrap();
        inner.sync_config_profiles();

        let hosts: Vec<&str> = inner.profiles.iter().map(|p| p.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["db.internal"],
            "the deleted host is still listed"
        );
    }

    #[test]
    fn a_connection_the_user_edited_survives_config_deletion() {
        let dir = config_dir("edited", "Host web\n  HostName 10.0.0.5\n");
        let mut inner = inner_for(&dir, Vec::new());
        inner.sync_config_profiles();
        let id = inner.profiles[0].id.clone();

        // An explicit edit makes it theirs; their work should not evaporate.
        inner.adopt(&id);
        assert!(inner.profiles[0].customized);

        std::fs::write(dir.join("config"), "").unwrap();
        inner.sync_config_profiles();

        assert_eq!(inner.profiles.len(), 1);
        assert_eq!(inner.profiles[0].host, "10.0.0.5");
    }

    #[test]
    fn repairs_hosts_persisted_by_an_earlier_version() {
        // An older build saved a config host into profiles.json as soon as you
        // connected. Such an entry is owned but never customised, and it must
        // start tracking the config again rather than linger forever.
        let dir = config_dir("legacy", "Host db\n  HostName db.internal\n");
        let stale = Profile {
            id: "config:old:web".into(),
            name: "web".into(),
            host: "10.0.0.5".into(),
            port: 22,
            username: "deploy".into(),
            auth: AuthMethod::Key,
            key_path: None,
            tunnels: Vec::new(),
            last_connected: Some(1),
            color: None,
            key_installed: false,
            from_config: false, // persisted as "owned"
            config_alias: Some("web".into()),
            customized: false, // but never actually edited
            group: None,
            added_by: None,
        };
        let mut inner = inner_for(&dir, vec![stale]);
        inner.sync_config_profiles();

        let hosts: Vec<&str> = inner.profiles.iter().map(|p| p.host.as_str()).collect();
        assert_eq!(
            hosts,
            vec!["db.internal"],
            "the stale entry was not cleaned up"
        );
    }

    #[test]
    fn relinks_copies_made_by_the_old_import_flow() {
        // The removed "import from config" feature wrote free-standing copies
        // with no link back to the config. They shadowed the real Host block
        // and survived its deletion, which is the bug this repairs.
        let dir = config_dir(
            "relink",
            "Host Jet1\n  HostName 192.168.0.228\n  User david\n",
        );
        let mut imported = saved("Jet1", "192.168.0.228", 22);
        imported.config_alias = None;
        imported.customized = false;

        let mut inner = inner_for(&dir, vec![imported]);
        inner.sync_config_profiles();

        // It is now the config's entry, not an independent copy.
        assert_eq!(
            inner.profiles.len(),
            1,
            "the copy and the config host both appeared"
        );
        assert!(inner.profiles[0].from_config);
        assert_eq!(inner.profiles[0].config_alias.as_deref(), Some("Jet1"));

        // Deleting the Host block now removes it, as the user expects.
        std::fs::write(dir.join("config"), "").unwrap();
        inner.sync_config_profiles();
        assert!(inner.profiles.is_empty());
    }

    #[test]
    fn a_copy_the_user_invested_in_is_not_relinked() {
        // Same host as a config block, but carrying the user's own tunnel:
        // silently replacing it with the config's version would lose work.
        let dir = config_dir("invested", "Host Jet1\n  HostName 192.168.0.228\n");
        let mut owned = saved("Jet1", "192.168.0.228", 22);
        owned.tunnels.push(crate::model::Tunnel {
            id: "t1".into(),
            name: "Web".into(),
            local_port: 8080,
            remote_host: "localhost".into(),
            remote_port: 3000,
            auto_start: false,
            scheme: "http".into(),
        });

        let mut inner = inner_for(&dir, vec![owned]);
        inner.sync_config_profiles();

        let kept = inner
            .profiles
            .iter()
            .find(|p| !p.from_config)
            .expect("kept");
        assert_eq!(kept.tunnels.len(), 1);
        assert!(kept.config_alias.is_none());
    }

    #[test]
    fn an_orphaned_copy_of_a_deleted_host_stays_put() {
        // Nothing in the config matches it any more, so easySSH cannot know it
        // ever came from there. Deleting it is the user's call, not ours.
        let dir = config_dir("orphan", "Host other\n  HostName 10.0.0.9\n");
        let orphan = saved("cells-models-serv", "35.188.133.141", 22);

        let mut inner = inner_for(&dir, vec![orphan]);
        inner.sync_config_profiles();

        assert!(inner
            .profiles
            .iter()
            .any(|p| p.host == "35.188.133.141" && !p.from_config));
    }

    #[test]
    fn a_hand_made_connection_is_never_touched_by_the_config() {
        let dir = config_dir("handmade", "Host web\n  HostName 10.0.0.5\n");
        // No config_alias: the user typed this one in themselves.
        let mut inner = inner_for(&dir, vec![saved("Mine", "mine.example", 22)]);
        inner.sync_config_profiles();

        std::fs::write(dir.join("config"), "").unwrap();
        inner.sync_config_profiles();

        assert_eq!(inner.profiles.len(), 1);
        assert_eq!(inner.profiles[0].name, "Mine");
    }

    #[test]
    fn derived_entries_are_not_written_to_disk() {
        let dir = config_dir("persist", "Host web\n  HostName 10.0.0.5\n");
        let mut inner = inner_for(&dir, vec![saved("Mine", "other.example", 22)]);
        inner.sync_config_profiles();
        assert_eq!(inner.profiles.len(), 2);

        let json = serde_json::to_string(
            &inner
                .profiles
                .iter()
                .filter(|p| !p.from_config)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(json.contains("other.example"));
        assert!(!json.contains("10.0.0.5"));
    }

    /// 1.6.7 kept the sidebar order in the app's settings. It moves into the
    /// location's ez_config.json once, and is not brought back after that.
    #[test]
    fn the_old_sidebar_order_moves_into_ez_config_once() {
        let dir = config_dir("layout-migrate", "");
        let mut inner = inner_for(&dir, Vec::new());
        inner.settings.profile_order = vec!["b".into(), "a".into()];

        assert!(inner.load_layout(), "the settings changed and need saving");
        assert_eq!(inner.layout.order, ["b", "a"]);
        assert!(inner.settings.profile_order.is_empty());
        assert_eq!(crate::ezconfig::load_layout(&dir).order, ["b", "a"]);

        // The user then picks the automatic order; nothing restores the old one.
        inner.layout.order.clear();
        inner.persist().unwrap();
        assert!(!inner.load_layout());
        assert!(inner.layout.order.is_empty());
    }

    /// Found in review: a change whose save failed stayed in memory, came
    /// back on the next reload and was written by the next save. It is now
    /// undone when the save fails.
    #[cfg(unix)]
    #[test]
    fn a_change_that_cannot_be_saved_is_undone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = config_dir("rollback", "");
        let mut inner = inner_for(&dir, Vec::new());
        let ez = dir.join("ez_config");
        std::fs::write(&ez, "").unwrap();
        std::fs::set_permissions(&ez, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&ez).is_ok() {
            return; // running as root reads anything
        }
        let result = inner.change_and_persist(|i| {
            i.layout.sort = crate::model::SortMode::Name;
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(inner.layout.sort, crate::model::SortMode::Custom);
        std::fs::set_permissions(&ez, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
