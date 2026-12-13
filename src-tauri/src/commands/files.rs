//! Sending and receiving files and folders, and browsing the remote side.

use std::path::Path;
use std::sync::Arc;

use tauri::{AppHandle, Emitter};

use super::anyhow_err;
use crate::ssh;

// ------------------------------------------------------------------- files

/// The live SSH handle for a connection, reopened if it has died, or a
/// sentence saying why not.
async fn live_handle(
    app: &AppHandle,
    profile_id: &str,
) -> Result<Arc<russh::client::Handle<ssh::Client>>, String> {
    crate::restore::usable_handle(app, profile_id).await
}

/// Forward transfer progress to the UI, at most ten times a second. A large
/// folder moves in thousands of chunks, and an event per chunk would only
/// flood the page with repaints nobody can see.
fn progress_reporter(
    app: &AppHandle,
    profile_id: &str,
    direction: &'static str,
) -> impl Fn(crate::transfer::Progress) {
    let app = app.clone();
    let profile_id = profile_id.to_string();
    let last = std::sync::Mutex::new((std::time::Instant::now(), ""));
    move |p: crate::transfer::Progress| {
        let mut last = last.lock().unwrap_or_else(|e| e.into_inner());
        let phase_changed = last.1 != p.phase;
        if !phase_changed && last.0.elapsed() < std::time::Duration::from_millis(100) {
            return;
        }
        *last = (std::time::Instant::now(), p.phase);
        let _ = app.emit(
            "transfer-progress",
            serde_json::json!({
                "profile_id": profile_id,
                "direction": direction,
                "phase": p.phase,
                "done": p.done,
                "total": p.total,
            }),
        );
    }
}

/// Send a local file or folder into a directory on the server.
#[tauri::command]
pub async fn send_path(
    app: AppHandle,
    profile_id: String,
    local_path: String,
    remote_dir: String,
) -> Result<crate::transfer::Outcome, String> {
    let handle = live_handle(&app, &profile_id).await?;
    let progress = progress_reporter(&app, &profile_id, "send");
    crate::transfer::send(&handle, Path::new(&local_path), &remote_dir, progress)
        .await
        .map_err(anyhow_err)
}

/// Fetch a remote file or folder into a directory on this machine.
#[tauri::command]
pub async fn receive_path(
    app: AppHandle,
    profile_id: String,
    remote_path: String,
    local_dir: String,
) -> Result<crate::transfer::Outcome, String> {
    if local_dir.trim().is_empty() {
        return Err("choose a folder on this computer to save into".into());
    }
    let handle = live_handle(&app, &profile_id).await?;
    let progress = progress_reporter(&app, &profile_id, "receive");
    crate::transfer::receive(&handle, &remote_path, Path::new(&local_dir), progress)
        .await
        .map_err(anyhow_err)
}

/// List a directory on the server, for browsing to a file or a destination.
#[tauri::command]
pub async fn list_remote_dir(
    app: AppHandle,
    profile_id: String,
    dir: String,
) -> Result<crate::transfer::RemoteListing, String> {
    let handle = live_handle(&app, &profile_id).await?;
    crate::transfer::list_remote(&handle, &dir)
        .await
        .map_err(anyhow_err)
}

/// Where received files go unless the user picks somewhere else.
#[tauri::command]
pub fn default_receive_dir() -> String {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .map(|d| d.display().to_string())
        .unwrap_or_default()
}

/// Ask the user for a file or a folder on this machine.
///
/// `kind` is `file` or `folder`. One dialog cannot offer both on every
/// platform, so the UI asks which the user means.
#[tauri::command]
pub async fn pick_local_path(
    app: AppHandle,
    kind: String,
    title: Option<String>,
    start_in: Option<String>,
) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    let mut builder = app.dialog().file();
    if let Some(t) = title {
        builder = builder.set_title(t);
    }
    if let Some(dir) = start_in.filter(|d| Path::new(d).is_dir()) {
        builder = builder.set_directory(dir);
    }
    // The dialog must run off the async command thread or it deadlocks the runtime.
    let folder = kind == "folder";
    let picked = tauri::async_runtime::spawn_blocking(move || {
        if folder {
            builder.blocking_pick_folder()
        } else {
            builder.blocking_pick_file()
        }
    })
    .await
    .map_err(|e| format!("the file dialog failed: {e}"))?;
    Ok(picked.map(|p| p.to_string()))
}
