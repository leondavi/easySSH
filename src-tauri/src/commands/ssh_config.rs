//! The `.ssh` location in focus, the hosts its config defines, and the app
//! settings tied to them.

use std::path::Path;

use tauri::{AppHandle, Emitter, State};

use super::{anyhow_err, err};
use crate::model::{Profile, SshHostEntry, SshLocation};
use crate::state::AppState;
use crate::{sshconfig, store};

// ------------------------------------------------- ssh config locations

/// Every `.ssh` directory easySSH can see on this machine.
#[tauri::command]
pub async fn list_ssh_locations(state: State<'_, AppState>) -> Result<Vec<SshLocation>, String> {
    let pinned = state.inner.lock().await.settings.ssh_dir.clone();
    let mut locations = sshconfig::discover_locations();

    // A directory the user picked by hand belongs in the list even though it is
    // not one of the conventional spots.
    if let Some(dir) = pinned {
        if !dir.is_empty() && !locations.iter().any(|l| l.dir == dir) {
            locations.push(sshconfig::location_for_dir(Path::new(&dir)));
        }
    }
    Ok(locations)
}

/// The location currently in focus.
#[tauri::command]
pub async fn active_ssh_location(state: State<'_, AppState>) -> Result<SshLocation, String> {
    let dir = state.inner.lock().await.ssh_dir();
    Ok(sshconfig::location_for_dir(&dir))
}

/// Focus a different `.ssh` directory. Passing `None` returns to the default.
#[tauri::command]
pub async fn set_ssh_location(
    app: AppHandle,
    state: State<'_, AppState>,
    dir: Option<String>,
) -> Result<SshLocation, String> {
    // A directory that does not exist, or holds no config file, is a valid
    // choice — it simply contributes no connections. Refusing it here would
    // leave the previous location's hosts on screen under the new selection.
    let mut inner = state.inner.lock().await;
    let before = inner.ssh_dir();
    let mut next = inner.settings.clone();
    next.ssh_dir = dir.filter(|d| !d.is_empty());
    let after = crate::state::ssh_dir_for(&next);

    if after != before {
        // Each location has its own ez_config. The connections in memory
        // belong to the old one; carried across, the next save would write
        // them over the new location's file and lose what it holds.
        let open_owned = inner
            .profiles
            .iter()
            .any(|p| !p.from_config && inner.sessions.contains_key(&p.id));
        if open_owned {
            return Err("disconnect your open connections before switching .ssh location".into());
        }
    }
    inner.settings = next;
    store::save_settings(&inner.settings).map_err(err)?;
    if after != before {
        let open: Vec<Profile> = inner
            .profiles
            .iter()
            .filter(|p| p.from_config && inner.sessions.contains_key(&p.id))
            .cloned()
            .collect();
        let mut profiles = crate::ezconfig::load(&after);
        profiles.extend(open);
        inner.profiles = profiles;
    }
    inner.sync_config_profiles();
    let active = inner.ssh_dir();
    drop(inner);

    let _ = app.emit("profiles-changed", ());
    let _ = app.emit("ssh-location-changed", ());
    Ok(sshconfig::location_for_dir(&active))
}

/// Hosts defined in the active location's config file.
#[tauri::command]
pub async fn list_ssh_hosts(state: State<'_, AppState>) -> Result<Vec<SshHostEntry>, String> {
    let inner = state.inner.lock().await;
    let dir = inner.ssh_dir();
    sshconfig::hosts_for(&dir, &inner.profiles).map_err(anyhow_err)
}

/// The settings the front end needs to render: which `.ssh` directory is in
/// focus, and whether config hosts are listed.
#[tauri::command]
pub async fn app_settings(state: State<'_, AppState>) -> Result<crate::model::Settings, String> {
    Ok(state.inner.lock().await.settings.clone())
}

/// Copy a host defined in the user's ssh config into easySSH's own store.
///
/// Until this is done, a config host is shown but not owned: it is rebuilt
/// from the config on every refresh and vanishes with its `Host` block.
/// Importing writes it to `ez_config`, so it keeps tunnels, a colour and the
/// key easySSH installed for it.
#[tauri::command]
pub async fn import_ssh_host(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Profile, String> {
    let mut inner = state.inner.lock().await;
    let profile = inner
        .profile_mut(&profile_id)
        .ok_or("that connection no longer exists")?;
    if !profile.from_config {
        return Err("that connection is already saved in easySSH".into());
    }
    // Remember where it came from so the alias, and the link back to the
    // user's config, survive the import.
    if profile.config_alias.is_none() {
        profile.config_alias = Some(profile.name.clone());
    }
    profile.from_config = false;
    profile.customized = true;
    let imported = profile.clone();

    inner.persist().map_err(err)?;
    drop(inner);

    let _ = app.emit("profiles-changed", ());
    Ok(imported)
}

/// Show or hide the hosts that come from the user's ssh config, leaving just
/// the connections easySSH owns.
#[tauri::command]
pub async fn set_show_config_hosts(
    app: AppHandle,
    state: State<'_, AppState>,
    show: bool,
) -> Result<(), String> {
    let mut inner = state.inner.lock().await;
    inner.settings.show_config_hosts = show;
    store::save_settings(&inner.settings).map_err(err)?;
    drop(inner);

    let _ = app.emit("profiles-changed", ());
    Ok(())
}

/// Write a profile into the active config file as a `Host` block, so
/// `ssh <alias>` works from any terminal afterwards.
#[tauri::command]
pub async fn add_to_ssh_config(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    alias: String,
    include_tunnels: bool,
) -> Result<String, String> {
    let (dir, profile) = {
        let inner = state.inner.lock().await;
        (
            inner.ssh_dir(),
            inner
                .profile(&profile_id)
                .ok_or("that connection no longer exists")?
                .clone(),
        )
    };

    let block =
        sshconfig::append_host(&dir, &alias, &profile, include_tunnels).map_err(anyhow_err)?;

    state.inner.lock().await.sync_config_profiles();
    let _ = app.emit("profiles-changed", ());
    let _ = app.emit("ssh-location-changed", ());
    Ok(block)
}
