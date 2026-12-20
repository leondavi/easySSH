//! Creating, editing, ordering and deleting saved connections.

use tauri::{AppHandle, State};

use super::groups::clean_group;
use super::session::disconnect;
use crate::model::{AuthMethod, Profile, SidebarLayout, SortMode};
use crate::state::AppState;
use crate::{ezconfig, sshconfig};

// ---------------------------------------------------------------- profiles

#[tauri::command]
pub async fn list_profiles(state: State<'_, AppState>) -> Result<Vec<Profile>, String> {
    Ok(state.inner.lock().await.listed_profiles())
}

#[tauri::command]
pub async fn save_profile(
    state: State<'_, AppState>,
    mut profile: Profile,
) -> Result<Profile, String> {
    let previous = state.inner.lock().await.profile(&profile.id).cloned();
    validate_profile(&mut profile, previous.as_ref())?;
    if profile.id.is_empty() {
        profile.id = uuid::Uuid::new_v4().to_string();
    }
    // Editing an entry that came from the ssh config makes it the user's own,
    // so their changes survive a refresh instead of being rebuilt away.
    profile.from_config = false;
    profile.customized = true;

    state.inner.lock().await.change_and_persist(|inner| {
        match inner.profile_mut(&profile.id) {
            Some(existing) => *existing = profile.clone(),
            None => inner.profiles.push(profile.clone()),
        }
        Ok(profile)
    })
}

/// Check and tidy a connection before it is saved. Shared by the UI's save
/// and the agent API, so both refuse exactly the same things.
///
/// Length limits apply only to names that changed: older versions did not
/// check them, and a connection saved then must stay editable.
pub(crate) fn validate_profile(
    profile: &mut Profile,
    previous: Option<&Profile>,
) -> Result<(), String> {
    profile.host = profile.host.trim().to_string();
    profile.username = profile.username.trim().to_string();
    profile.name = profile.name.trim().to_string();
    if profile.host.is_empty() {
        return Err("a host name or IP address is required".into());
    }
    if profile.username.is_empty() {
        return Err("a user name is required".into());
    }
    if profile.port == 0 {
        return Err("the port must be between 1 and 65535".into());
    }
    // Both are written into ez_config, which the user's ssh config includes:
    // a stray quote or line break would make ssh reject the file — for every
    // host on the machine, not just this one.
    if profile
        .host
        .contains(|c: char| c.is_whitespace() || c.is_control() || "\"'#".contains(c))
    {
        return Err("the host cannot contain spaces, quotes or '#'".into());
    }
    if profile
        .username
        .contains(|c: char| c.is_control() || c == '"')
    {
        return Err("the user name cannot contain quotes or line breaks".into());
    }
    // A leading `-` would make either one read as an ssh option on the
    // command line easySSH builds for the terminal.
    if profile.host.starts_with('-') || profile.username.starts_with('-') {
        return Err("the host and user name cannot start with '-'".into());
    }
    if let Some(key) = &profile.key_path {
        if key.contains(|c: char| c.is_control() || c == '"') {
            return Err("the key path cannot contain quotes or line breaks".into());
        }
    }
    if profile.auth == AuthMethod::Key && profile.key_path.as_deref().unwrap_or("").is_empty() {
        return Err("choose a private key, or switch this connection to password".into());
    }
    if profile.name.is_empty() {
        profile.name = profile.host.clone();
    }
    let name_changed = previous.is_none_or(|p| p.name != profile.name);
    if name_changed && profile.name.chars().count() > MAX_NAME {
        return Err(format!("keep the name under {MAX_NAME} characters"));
    }
    if profile.name.contains(|c: char| c.is_control()) {
        return Err("the name cannot contain line breaks".into());
    }
    // The colour lands in an inline style in the sidebar, so only a plain hex
    // colour is accepted.
    if let Some(c) = profile.color.as_deref() {
        let hex = c.strip_prefix('#').unwrap_or("");
        if !(3..=8).contains(&hex.len()) || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err("the colour must be a hex colour such as #f26b21".into());
        }
    }
    profile.group = clean_group(profile.group.as_deref())?;

    // Two tunnels on the same local port would make the second one fail at bind time.
    let mut seen = std::collections::HashSet::new();
    for t in &profile.tunnels {
        if t.local_port == 0 || t.remote_port == 0 {
            return Err(format!(
                "the tunnel \"{}\" needs ports between 1 and 65535",
                t.name
            ));
        }
        let known =
            previous.is_some_and(|p| p.tunnels.iter().any(|o| o.id == t.id && o.name == t.name));
        if t.name.contains(|c: char| c.is_control())
            || (!known && t.name.chars().count() > MAX_NAME)
        {
            return Err("a tunnel name must be one short line".into());
        }
        if !matches!(t.scheme.as_str(), "http" | "https") {
            return Err(format!(
                "the tunnel \"{}\" must open as http or https",
                t.name
            ));
        }
        if !seen.insert(t.local_port) {
            return Err(format!(
                "local port {} is used by more than one tunnel in this connection",
                t.local_port
            ));
        }
        // Refuse it here rather than discovering it in the config file: this
        // is written as a `LocalForward` line, and one ssh cannot parse stops
        // ssh reading the whole file — every connection on the machine, not
        // just this one.
        if !ezconfig::is_forwardable_host(&t.remote_host) {
            return Err(format!(
                "\"{}\" is not an address the server can be asked to reach. \
                 Give the tunnel \"{}\" a host name or IP as the server sees it \
                 — \"localhost\", not a full URL.",
                t.remote_host.trim(),
                t.name
            ));
        }
    }
    Ok(())
}

/// The longest name the sidebar will take. Anything longer is a paste gone
/// wrong, not a name.
const MAX_NAME: usize = 80;

/// Give a connection a new display name, from the sidebar.
///
/// A host read from the ssh config becomes the user's own, as any edit makes
/// it, and keeps answering to its old alias so `ssh <alias>` still works.
#[tauri::command]
pub async fn rename_profile(
    state: State<'_, AppState>,
    profile_id: String,
    name: String,
) -> Result<Profile, String> {
    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("a connection needs a name".into());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("keep the name under {MAX_NAME} characters"));
    }
    if name.contains(|c: char| c.is_control()) {
        return Err("the name cannot contain line breaks".into());
    }

    state.inner.lock().await.change_and_persist(|inner| {
        let profile = inner
            .profile_mut(&profile_id)
            .ok_or("that connection no longer exists")?;
        if profile.name != name {
            adopt(profile);
            profile.name = name;
        }
        Ok(profile.clone())
    })
}

/// Make a connection easySSH's own, as any edit from the sidebar does. A
/// host read from the ssh config keeps answering to its old alias, so
/// `ssh <alias>` still works, and is saved to `ez_config` from now on.
pub(super) fn adopt(profile: &mut Profile) {
    if profile.from_config && profile.config_alias.is_none() {
        profile.config_alias = Some(profile.name.clone());
    }
    profile.from_config = false;
    profile.customized = true;
}

/// The ids a stored order can sensibly hold. Each id appears once, and the
/// list is capped so a page bug cannot grow the file without bound.
const MAX_ORDER: usize = 5000;

/// Remember the order the user arranged the sidebar in. An empty list goes
/// back to the automatic order. Arranging by hand means a custom order, so a
/// sorted sidebar switches to it.
#[tauri::command]
pub async fn set_profile_order(
    state: State<'_, AppState>,
    order: Vec<String>,
) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    let order: Vec<String> = order
        .into_iter()
        .filter(|id| seen.insert(id.clone()))
        .take(MAX_ORDER)
        .collect();
    state.inner.lock().await.change_and_persist(|inner| {
        inner.layout.order = order;
        inner.layout.sort = SortMode::Custom;
        Ok(())
    })
}

/// Choose how the sidebar sorts. The custom order is kept while another sort
/// is in use, so switching back restores it.
#[tauri::command]
pub async fn set_sort_mode(state: State<'_, AppState>, sort: SortMode) -> Result<(), String> {
    state.inner.lock().await.change_and_persist(|inner| {
        inner.layout.sort = sort;
        Ok(())
    })
}

/// How the sidebar is arranged for the focused `.ssh` location.
#[tauri::command]
pub async fn sidebar_layout(state: State<'_, AppState>) -> Result<SidebarLayout, String> {
    Ok(state.inner.lock().await.layout.clone())
}

#[tauri::command]
pub async fn delete_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    {
        let inner = state.inner.lock().await;
        if let Some(p) = inner.profile(&profile_id) {
            if p.from_config {
                return Err(format!(
                    "\"{}\" comes from {}. Remove its Host block from that file to stop it appearing here.",
                    p.name,
                    sshconfig::config_path_for(&inner.ssh_dir()).display()
                ));
            }
        }
    }

    // Tear the live session down first so we do not leak listening ports.
    disconnect(app, state.clone(), profile_id.clone())
        .await
        .ok();

    state.inner.lock().await.change_and_persist(|inner| {
        inner.profiles.retain(|p| p.id != profile_id);
        Ok(())
    })
}
