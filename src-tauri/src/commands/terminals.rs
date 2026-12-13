//! Opening a system terminal on a connection, and running one-off commands.

use tauri::{AppHandle, State};

use super::key_files::tidy_key;
use super::{anyhow_err, err};
use crate::model::{AuthMethod, CommandResult, Profile, TerminalApp};
use crate::state::AppState;
use crate::{ssh, store, terminal};

// ---------------------------------------------------------------- terminal

#[tauri::command]
pub async fn open_terminal(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    include_tunnels: bool,
) -> Result<String, String> {
    let (profile, forwarded, preferred) = {
        let inner = state.inner.lock().await;
        let profile = inner
            .profile(&profile_id)
            .ok_or("that connection no longer exists")?
            .clone();
        let forwarded = live_forwarded_ports(&inner, &profile);
        (profile, forwarded, inner.settings.terminal.clone())
    };
    // The system ssh is about to take over, and unlike russh it refuses a key
    // anyone else can read. This is the moment that matters most.
    if profile.auth == AuthMethod::Key {
        if let Some(path) = profile.key_path.as_deref() {
            tidy_key(&app, path);
        }
    }
    // Opening a terminal can wait on AppleScript (a cold app launch, or the
    // first-use Automation prompt) or on a child process starting: blocking
    // work that must not sit on an async runtime worker.
    tauri::async_runtime::spawn_blocking(move || {
        terminal::open(&profile, include_tunnels, &forwarded, preferred.as_deref())
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(anyhow_err)
}

/// The terminal apps installed here that the Terminal button can open.
#[tauri::command]
pub async fn list_terminals() -> Result<Vec<TerminalApp>, String> {
    // Probing the disk is quick, but not something to do on the async runtime.
    tauri::async_runtime::spawn_blocking(terminal::available)
        .await
        .map_err(err)
}

/// Choose the terminal the Terminal button opens. `None` lets easySSH pick.
#[tauri::command]
pub async fn set_terminal(state: State<'_, AppState>, id: Option<String>) -> Result<(), String> {
    let id = id.filter(|i| !i.is_empty());
    if let Some(i) = &id {
        let installed = tauri::async_runtime::spawn_blocking(terminal::available)
            .await
            .map_err(|e| e.to_string())?;
        if !installed.iter().any(|t| &t.id == i) {
            return Err(format!("{i} is not installed on this machine"));
        }
    }
    let mut inner = state.inner.lock().await;
    inner.settings.terminal = id;
    store::save_settings(&inner.settings).map_err(err)
}

/// The local ports this connection is already forwarding from inside easySSH.
///
/// The terminal must leave these alone: a second `ssh -L` on the same port
/// cannot bind, and if the terminal gets there first the app's own tunnel is
/// the one that fails.
fn live_forwarded_ports(inner: &crate::state::Inner, profile: &Profile) -> Vec<u16> {
    let Some(live) = inner.sessions.get(&profile.id) else {
        return Vec::new();
    };
    profile
        .tunnels
        .iter()
        .filter(|t| live.tunnels.get(&t.id).map(|r| r.is_alive()) == Some(true))
        .map(|t| t.local_port)
        .collect()
}

/// The exact command the terminal button would run, shown in the UI.
#[tauri::command]
pub async fn terminal_preview(
    state: State<'_, AppState>,
    profile_id: String,
    include_tunnels: bool,
) -> Result<String, String> {
    let inner = state.inner.lock().await;
    let profile = inner
        .profile(&profile_id)
        .ok_or("that connection no longer exists")?;
    let forwarded = live_forwarded_ports(&inner, profile);
    Ok(terminal::ssh_command_line(
        profile,
        include_tunnels,
        &forwarded,
    ))
}

/// Run an arbitrary command on an open session — used by the quick command bar.
#[tauri::command]
pub async fn run_command(
    state: State<'_, AppState>,
    profile_id: String,
    command: String,
) -> Result<CommandResult, String> {
    let command = command.trim().to_string();
    if command.is_empty() {
        return Err("type a command to run".into());
    }

    // Take the handle and release the lock: a long-running command must not
    // block status polling or another connection for its whole duration.
    let handle = {
        let inner = state.inner.lock().await;
        inner
            .sessions
            .get(&profile_id)
            .ok_or("connect to the host first")?
            .session
            .handle
            .clone()
    };

    let out = ssh::exec_limited(
        &handle,
        &command,
        4 * 1024 * 1024,
        Some(std::time::Duration::from_secs(120)),
    )
    .await
    .map_err(anyhow_err)?;
    Ok(CommandResult {
        code: out.code,
        stdout: out.stdout,
        stderr: out.stderr,
    })
}
