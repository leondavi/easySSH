//! The `.ssh` location in focus, the hosts its config defines, and the app
//! settings tied to them.

use std::path::Path;

use tauri::{AppHandle, Emitter, State};

use super::{anyhow_err, err};
use crate::model::{Profile, SshHostEntry, SshLocation};
use crate::state::AppState;
use crate::{sshconfig, store};

// ------------------------------------------------- ssh config locations

/// How many folders can be added by hand: enough for every project a person
/// keeps ssh material for, and a bound on the disk reads each listing does.
const MAX_EXTRA_DIRS: usize = 24;

/// A location for a folder the user added, labelled as theirs.
fn added_location(dir: &str) -> SshLocation {
    let mut loc = sshconfig::describe(Path::new(dir), "Added", "user", false);
    loc.added = true;
    loc
}

/// Every `.ssh` directory easySSH can see on this machine, then the folders
/// the user added.
#[tauri::command]
pub async fn list_ssh_locations(state: State<'_, AppState>) -> Result<Vec<SshLocation>, String> {
    let (pinned, extra) = {
        let inner = state.inner.lock().await;
        (
            inner.settings.ssh_dir.clone(),
            inner.settings.extra_ssh_dirs.clone(),
        )
    };
    // Counting keys and hosts reads every folder: blocking work.
    tauri::async_runtime::spawn_blocking(move || {
        let mut locations = sshconfig::discover_locations();
        for dir in &extra {
            if !locations.iter().any(|l| &l.dir == dir) {
                locations.push(added_location(dir));
            }
        }
        // A directory pinned by an older version, before folders could be
        // added, still belongs in the list.
        if let Some(dir) = pinned {
            if !dir.is_empty() && !locations.iter().any(|l| l.dir == dir) {
                locations.push(sshconfig::location_for_dir(Path::new(&dir)));
            }
        }
        locations
    })
    .await
    .map_err(err)
}

/// The location currently in focus.
#[tauri::command]
pub async fn active_ssh_location(state: State<'_, AppState>) -> Result<SshLocation, String> {
    let (dir, extra) = {
        let inner = state.inner.lock().await;
        (inner.ssh_dir(), inner.settings.extra_ssh_dirs.clone())
    };
    let shown = dir.display().to_string();
    Ok(if extra.contains(&shown) {
        added_location(&shown)
    } else {
        sshconfig::location_for_dir(&dir)
    })
}

/// Check a folder the user wants to add, and return the form to store: the
/// absolute, canonical path, so the same folder cannot be added twice under
/// two spellings. Picking the `config` file itself means its folder.
fn folder_to_add(picked: &str) -> Result<String, String> {
    let mut path = std::path::PathBuf::from(picked.trim());
    if !path.is_absolute() {
        return Err("choose a folder by its full path".into());
    }
    if path.is_file() {
        path.pop();
    }
    if !path.is_dir() {
        return Err(format!("{} is not a folder", path.display()));
    }
    let path = std::fs::canonicalize(&path).map_err(err)?;
    let text = path.display().to_string();
    // The string is written into settings and shown in the picker; anything
    // a file name could hide is refused rather than escaped.
    if text.contains(|c: char| c.is_control()) {
        return Err("that folder's name contains a line break".into());
    }
    Ok(text)
}

/// Add a folder to the location picker. It need not hold a config yet: the
/// summary under the picker says so, as it does for the other locations.
#[tauri::command]
pub async fn add_ssh_location(
    state: State<'_, AppState>,
    dir: String,
) -> Result<SshLocation, String> {
    let dir = folder_to_add(&dir)?;
    let discovered = tauri::async_runtime::spawn_blocking(sshconfig::discover_locations)
        .await
        .map_err(err)?;
    if let Some(found) = discovered.into_iter().find(|l| l.dir == dir) {
        // Already listed on its own; nothing to store.
        return Ok(found);
    }
    let mut inner = state.inner.lock().await;
    if !inner.settings.extra_ssh_dirs.contains(&dir) {
        if inner.settings.extra_ssh_dirs.len() >= MAX_EXTRA_DIRS {
            return Err(format!(
                "up to {MAX_EXTRA_DIRS} folders can be added; remove one first"
            ));
        }
        inner.settings.extra_ssh_dirs.push(dir.clone());
        store::save_settings(&inner.settings).map_err(err)?;
    }
    drop(inner);
    Ok(added_location(&dir))
}

/// Take an added folder out of the picker. Nothing on disk is touched. The
/// folder in focus cannot be removed; switch away from it first.
#[tauri::command]
pub async fn remove_ssh_location(state: State<'_, AppState>, dir: String) -> Result<(), String> {
    let mut inner = state.inner.lock().await;
    if inner.ssh_dir().display().to_string() == dir {
        return Err("switch to another SSH configuration before removing this one".into());
    }
    let before = inner.settings.extra_ssh_dirs.len();
    inner.settings.extra_ssh_dirs.retain(|d| d != &dir);
    if inner.settings.extra_ssh_dirs.len() == before {
        return Err("that folder was not added by hand, so there is nothing to remove".into());
    }
    store::save_settings(&inner.settings).map_err(err)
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
    // Each location keeps its own arrangement beside its connections.
    if after != before && inner.load_layout() {
        store::save_settings(&inner.settings).map_err(err)?;
    }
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
    let imported = state.inner.lock().await.change_and_persist(|inner| {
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
        Ok(profile.clone())
    })?;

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

#[cfg(test)]
mod tests {
    use super::folder_to_add;

    #[test]
    fn a_relative_or_missing_folder_is_refused() {
        assert!(folder_to_add("some/where").is_err());
        assert!(folder_to_add("/definitely/not/here/easyssh").is_err());
    }

    #[test]
    fn a_picked_config_file_means_its_folder_and_the_path_is_canonical() {
        let dir = std::env::temp_dir().join(format!("easyssh-addloc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config"), "Host a\n").unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap().display().to_string();

        assert_eq!(
            folder_to_add(&dir.display().to_string()).unwrap(),
            canonical
        );
        assert_eq!(
            folder_to_add(&dir.join("config").display().to_string()).unwrap(),
            canonical
        );
        // The same folder spelled with a `..` detour is still the same folder.
        let detour = dir.join("..").join(dir.file_name().unwrap());
        assert_eq!(
            folder_to_add(&detour.display().to_string()).unwrap(),
            canonical
        );
    }
}
