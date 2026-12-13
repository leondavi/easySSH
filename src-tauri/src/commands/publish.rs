//! Publishing a file or folder to the server over a private, expiring link.

use std::path::Path;
use std::sync::Arc;

use tauri::{AppHandle, Emitter, State};

use super::anyhow_err;
use crate::state::AppState;

// --------------------------------------------------------------- publishing

/// Tell the UI this connection's publication changed, and to fetch it again.
fn publish_changed(app: &AppHandle, profile_id: &str) {
    let _ = app.emit(
        "publish-changed",
        serde_json::json!({ "profile_id": profile_id }),
    );
}

/// Replace a publication's token when it runs out, and tell the UI, for as
/// long as the publication exists.
fn spawn_rotator(
    app: &AppHandle,
    profile_id: &str,
    shared: Arc<crate::publish::Shared>,
) -> tokio::task::JoinHandle<()> {
    let app = app.clone();
    let profile_id = profile_id.to_string();
    tokio::spawn(async move {
        loop {
            // A second past expiry, so `current` is sure to have rotated.
            tokio::time::sleep(shared.expires_in() + std::time::Duration::from_secs(1)).await;
            let _ = shared.current();
            publish_changed(&app, &profile_id);
        }
    })
}

/// What a connection is publishing, if anything.
#[tauri::command]
pub async fn publish_status(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<crate::publish::Status>, String> {
    let inner = state.inner.lock().await;
    Ok(inner
        .sessions
        .get(&profile_id)
        .and_then(|live| live.publication.as_ref())
        .map(|p| p.status(&profile_id)))
}

/// Start answering the server's requests: ask it to listen on its loopback
/// interface and send each connection back down this session.
async fn start_serving(state: &AppState, profile_id: &str) -> Result<(), String> {
    let (handle, slot, shared, running) = {
        let inner = state.inner.lock().await;
        let live = inner
            .sessions
            .get(profile_id)
            .ok_or("connect to the host first")?;
        let publication = live
            .publication
            .as_ref()
            .ok_or("choose a file or folder to publish first")?;
        (
            live.session.handle.clone(),
            live.session.publish.clone(),
            publication.shared.clone(),
            publication.remote_port,
        )
    };

    if let Ok(mut s) = slot.write() {
        *s = Some(shared);
    }
    if running.is_some() {
        return Ok(());
    }
    let port = handle.tcpip_forward("127.0.0.1", 0).await.map_err(|e| {
        format!(
            "the server would not open a port for the link ({e}). Its sshd may have \
                 AllowTcpForwarding or remote forwarding switched off."
        )
    })?;

    let mut inner = state.inner.lock().await;
    match inner
        .sessions
        .get_mut(profile_id)
        .and_then(|l| l.publication.as_mut())
    {
        Some(p) => {
            p.remote_port = Some(port);
            Ok(())
        }
        None => {
            // Cleared while we waited on the server; do not leave its port open.
            drop(inner);
            let _ = handle.cancel_tcpip_forward("127.0.0.1", port).await;
            Err("the publication was removed while it was starting".into())
        }
    }
}

/// Stop answering: close the server's port and forget what to serve, so even a
/// connection already on its way in finds nothing.
async fn stop_serving(state: &AppState, profile_id: &str) {
    let (handle, slot, port) = {
        let mut inner = state.inner.lock().await;
        let Some(live) = inner.sessions.get_mut(profile_id) else {
            return;
        };
        let port = live.publication.as_mut().and_then(|p| p.remote_port.take());
        (
            live.session.handle.clone(),
            live.session.publish.clone(),
            port,
        )
    };
    if let Ok(mut s) = slot.write() {
        *s = None;
    }
    if let Some(port) = port {
        let _ = handle.cancel_tcpip_forward("127.0.0.1", port).await;
    }
}

/// Publish a local file or folder on this connection, replacing whatever it
/// published before, and start serving it.
#[tauri::command]
pub async fn publish_choose(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    path: String,
) -> Result<crate::publish::Status, String> {
    let shared = Arc::new(crate::publish::Shared::new(Path::new(&path)).map_err(anyhow_err)?);
    {
        let mut inner = state.inner.lock().await;
        let live = inner
            .sessions
            .get_mut(&profile_id)
            .ok_or("connect to the host first")?;
        // Keep the server's port when swapping the item: the old link dies with
        // its token, and the new item is reachable at once.
        let port = live.publication.as_ref().and_then(|p| p.remote_port);
        live.publication = Some(crate::publish::Publication {
            rotator: Some(spawn_rotator(&app, &profile_id, shared.clone())),
            shared,
            remote_port: port,
        });
    }
    // Tell the UI either way: when the server refuses a port, the choice is
    // still made, and the UI must show it — switched off — so the user can see
    // what happened and try the switch again.
    let started = start_serving(&state, &profile_id).await;
    publish_changed(&app, &profile_id);
    started?;
    publish_status(state, profile_id)
        .await?
        .ok_or_else(|| "the publication disappeared".into())
}

/// Switch serving on or off, keeping the chosen file or folder.
///
/// Switching on issues a fresh token, so a link from an earlier run does not
/// quietly start working again.
#[tauri::command]
pub async fn publish_serving(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    on: bool,
) -> Result<Option<crate::publish::Status>, String> {
    if on {
        {
            let inner = state.inner.lock().await;
            if let Some(p) = inner
                .sessions
                .get(&profile_id)
                .and_then(|l| l.publication.as_ref())
            {
                if p.remote_port.is_none() {
                    p.shared.rotate();
                }
            }
        }
        let started = start_serving(&state, &profile_id).await;
        publish_changed(&app, &profile_id);
        started?;
    } else {
        stop_serving(&state, &profile_id).await;
        publish_changed(&app, &profile_id);
    }
    publish_status(state, profile_id).await
}

/// Issue a new link now, invalidating the current one.
#[tauri::command]
pub async fn publish_new_link(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<crate::publish::Status>, String> {
    {
        let inner = state.inner.lock().await;
        if let Some(p) = inner
            .sessions
            .get(&profile_id)
            .and_then(|l| l.publication.as_ref())
        {
            p.shared.rotate();
        }
    }
    publish_changed(&app, &profile_id);
    publish_status(state, profile_id).await
}

/// Stop publishing altogether and forget the chosen file or folder.
#[tauri::command]
pub async fn publish_clear(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    stop_serving(&state, &profile_id).await;
    if let Some(live) = state.inner.lock().await.sessions.get_mut(&profile_id) {
        live.publication = None;
    }
    publish_changed(&app, &profile_id);
    Ok(())
}
