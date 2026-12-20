//! The window's side of the Agents API: switching it on and off, the prompt
//! to copy, the activity list, and installing the skill.

use tauri::{AppHandle, Emitter, State};

use super::err;
use crate::agentapi;
use crate::state::AppState;

fn changed(app: &AppHandle) -> agentapi::Status {
    let status = agentapi::status(app);
    let _ = app.emit("agent-api-changed", &status);
    status
}

#[tauri::command]
pub fn agent_api_status(app: AppHandle) -> agentapi::Status {
    agentapi::status(&app)
}

/// Turn agent access on or off, and remember the choice.
#[tauri::command]
pub async fn set_agent_api(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<agentapi::Status, String> {
    {
        let mut inner = state.inner.lock().await;
        inner.settings.agent_api = enabled;
        crate::store::save_settings(&inner.settings).map_err(err)?;
    }
    state.agent.set_enabled(enabled);
    let started = if enabled {
        agentapi::start(&app).map(|_| ())
    } else {
        agentapi::stop(&app);
        Ok(())
    };
    let status = changed(&app);
    started.map(|_| status)
}

/// Stop answering with the current key and start again with a new port and
/// token, cutting off every agent that read the old ones.
#[tauri::command]
pub fn rotate_agent_token(app: AppHandle) -> Result<agentapi::Status, String> {
    agentapi::stop(&app);
    let started = agentapi::start(&app);
    let status = changed(&app);
    started.map(|_| status)
}

/// The prompt to paste into an agent. Never contains the token.
#[tauri::command]
pub fn agent_prompt(selected: Option<String>) -> String {
    agentapi::prompt(selected.as_deref())
}

#[tauri::command]
pub fn agent_activity(app: AppHandle) -> Vec<agentapi::Activity> {
    agentapi::activity(&app)
}

#[tauri::command]
pub fn agent_skill_text() -> String {
    agentapi::SKILL.to_string()
}

/// Install the skill for Claude Code. Fails with `exists:<path>` when a
/// different SKILL.md is already there and `overwrite` is not set.
#[tauri::command]
pub fn install_agent_skill(overwrite: bool) -> Result<String, String> {
    agentapi::install_skill(overwrite)
}

/// Show a key in the file manager, so the user can delete or move it
/// themselves — the place an agent sends them, since neither the API nor the
/// window deletes keys. Only keys easySSH lists.
#[tauri::command]
pub async fn reveal_key(state: State<'_, AppState>, path: String) -> Result<(), String> {
    let dir = state.inner.lock().await.ssh_dir();
    let keys = crate::keys::list_keys_in(&dir).map_err(|e| format!("{e:#}"))?;
    let key = keys
        .iter()
        .find(|k| k.path == path)
        .ok_or("that is not one of the keys easySSH lists")?;
    tauri_plugin_opener::reveal_item_in_dir(&key.path).map_err(err)
}
