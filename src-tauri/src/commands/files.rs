//! Sending and receiving files and folders, and browsing the remote side.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use tauri::{AppHandle, Emitter, State};

use super::anyhow_err;
use crate::ssh;
use crate::state::AppState;
use crate::transfer::{self, ArchiveFormat};
use crate::transfers::{self, TransferView};

// ------------------------------------------------------------------- files

/// The live SSH handle for a connection, reopened if it has died, or a
/// sentence saying why not.
async fn live_handle(
    app: &AppHandle,
    profile_id: &str,
) -> Result<Arc<russh::client::Handle<ssh::Client>>, String> {
    crate::restore::usable_handle(app, profile_id).await
}

/// Start sending a local file or folder into a directory on the server.
/// Returns at once; progress and the result arrive as `transfer-progress` and
/// `transfer-finished` events.
#[tauri::command]
pub async fn start_send(
    app: AppHandle,
    profile_id: String,
    local_path: String,
    remote_dir: String,
    compress: Option<ArchiveFormat>,
) -> Result<TransferView, String> {
    let req = transfers::SendRequest {
        local_path: PathBuf::from(local_path),
        remote_dir,
        opts: transfer::SendOptions {
            compress,
            refuse_ssh_dir: false,
            // The window says "a file with that name there is replaced".
            replace_archive: true,
        },
    };
    transfers::start_send(&app, &profile_id, req, None).await
}

/// Start fetching a remote file or folder into a folder on this machine.
#[tauri::command]
pub async fn start_fetch(
    app: AppHandle,
    profile_id: String,
    remote_path: String,
    local_dir: String,
) -> Result<TransferView, String> {
    let req = transfers::FetchRequest {
        remote_path,
        local_dir: PathBuf::from(local_dir.trim()),
        opts: transfer::FetchOptions::default(),
    };
    transfers::start_fetch(&app, &profile_id, req, None).await
}

/// Ask a transfer to stop.
#[tauri::command]
pub fn stop_transfer(
    app: AppHandle,
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<TransferView, String> {
    let view = state.transfers.stop(&transfer_id)?;
    let _ = app.emit("transfer-progress", &view);
    Ok(view)
}

/// The transfers running now and the last few finished, so the window can
/// catch up after it reloads.
#[tauri::command]
pub fn list_transfers(state: State<'_, AppState>) -> Vec<TransferView> {
    state.transfers.list()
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
    receive_dir()
        .map(|d| d.display().to_string())
        .unwrap_or_default()
}

/// The Downloads folder, created if it is missing — never the home folder
/// itself. Fetching straight into home put whatever arrived beside the user's
/// shell and ssh configuration; an empty answer makes the user choose.
pub(crate) fn receive_dir() -> Option<PathBuf> {
    if let Some(d) = dirs::download_dir() {
        return Some(d);
    }
    let d = dirs::home_dir()?.join("Downloads");
    std::fs::create_dir_all(&d).ok()?;
    Some(d)
}

/// Whether a local path, such as one dropped onto the window, is a file or a
/// folder: `file`, `folder`, or `None` when it does not exist.
#[tauri::command]
pub fn local_path_kind(path: String) -> Option<&'static str> {
    let meta = std::fs::metadata(&path).ok()?;
    Some(if meta.is_dir() { "folder" } else { "file" })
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
