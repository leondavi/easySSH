//! Viewing and editing `known_hosts`, host key changes, and probe results.

use tauri::{AppHandle, State};

use super::{anyhow_err, emit_probes};
use crate::knownhosts;
use crate::model::{HostKeyChange, KnownHost, KnownHostRef, ProbeStatus};
use crate::state::AppState;

// ------------------------------------------------------------- known hosts

/// Entries in the selected location's `known_hosts` file.
#[tauri::command]
pub async fn list_known_hosts(state: State<'_, AppState>) -> Result<Vec<KnownHost>, String> {
    let inner = state.inner.lock().await;
    let dir = inner.ssh_dir();
    knownhosts::list(&dir, &inner.profiles).map_err(anyhow_err)
}

/// Where that file is, so the UI can name it.
#[tauri::command]
pub async fn known_hosts_path(state: State<'_, AppState>) -> Result<String, String> {
    let dir = state.inner.lock().await.ssh_dir();
    Ok(knownhosts::path_for(&dir).display().to_string())
}

/// Delete the given entries. Returns how many lines were removed.
#[tauri::command]
pub async fn remove_known_hosts(
    state: State<'_, AppState>,
    entries: Vec<KnownHostRef>,
) -> Result<usize, String> {
    let dir = state.inner.lock().await.ssh_dir();
    knownhosts::remove(&dir, &entries).map_err(anyhow_err)
}

/// The changed host key on record for a connection, if any, with the stale
/// `known_hosts` entries that accepting it would replace.
#[tauri::command]
pub async fn host_key_change(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<HostKeyChange>, String> {
    let inner = state.inner.lock().await;
    let Some(change) = inner.host_key_changes.get(&profile_id) else {
        return Ok(None);
    };
    let dir = inner.ssh_dir();
    let previous = knownhosts::conflicting(&dir, &change.host, change.port, &change.presented)
        .map_err(anyhow_err)?;
    Ok(Some(HostKeyChange {
        host: change.host.clone(),
        port: change.port,
        algorithm: change.presented.algorithm().to_string(),
        fingerprint: change.fingerprint(),
        known_hosts: knownhosts::path_for(&dir).display().to_string(),
        previous,
    }))
}

/// Trust the key a connection's server now presents, in place of the one
/// `known_hosts` recorded. Returns how many stale entries were removed.
///
/// Takes the fingerprint the user was shown, and records only the exact key
/// that produced it — never whatever the server happens to present next.
#[tauri::command]
pub async fn accept_host_key(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    fingerprint: String,
) -> Result<usize, String> {
    let removed = {
        let mut inner = state.inner.lock().await;
        let change = inner
            .host_key_changes
            .get(&profile_id)
            .cloned()
            .ok_or("there is no changed host key to accept for this connection")?;
        if change.fingerprint() != fingerprint {
            return Err(
                "the server's key changed again since it was shown — review it again".into(),
            );
        }
        let removed = knownhosts::replace(
            &inner.ssh_dir(),
            &change.host,
            change.port,
            &change.presented,
        )
        .map_err(anyhow_err)?;
        inner.clear_host_key_change(&profile_id);
        // Check key login again soon, now that the handshake can get through.
        if let Some(record) = inner.probes.get_mut(&profile_id) {
            record.next_key_check = None;
            record.failures = 0;
            record.status.key_auth_note = None;
        }
        removed
    };
    emit_probes(&app, &state).await;
    Ok(removed)
}

/// The latest background health-check results, one per connection that has
/// been checked.
#[tauri::command]
pub async fn probe_statuses(state: State<'_, AppState>) -> Result<Vec<ProbeStatus>, String> {
    let inner = state.inner.lock().await;
    Ok(inner.probes.values().map(|r| r.status.clone()).collect())
}
