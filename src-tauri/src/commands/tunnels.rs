//! Starting, stopping and restoring the local port forwards of a session.

use std::sync::Arc;

use tauri::{AppHandle, State};

use super::{emit_status, err};
use crate::state::AppState;
use crate::{restore, store};

// ----------------------------------------------------------------- tunnels

#[tauri::command]
pub async fn start_tunnel(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    tunnel_id: String,
) -> Result<(), String> {
    let spec = {
        let inner = state.inner.lock().await;
        inner
            .profile(&profile_id)
            .ok_or("that connection no longer exists")?
            .tunnels
            .iter()
            .find(|t| t.id == tunnel_id)
            .ok_or("that tunnel no longer exists")?
            .clone()
    };

    // A rebuild of the connection can swap the session out while the forward
    // is binding, leaving it on a handle that will never carry traffic again
    // yet still reads as running. So the second attempt, on the new handle,
    // is for that case only.
    let mut rebuilt = false;
    loop {
        // Snapshot what the forward needs and let go of the lock before
        // binding, so starting a tunnel never holds up the rest of the app —
        // the restore sweep included.
        let (handle, errors, counter) = {
            let inner = state.inner.lock().await;
            let live = inner
                .sessions
                .get(&profile_id)
                .ok_or("connect to the host before starting a tunnel")?;
            if live.tunnels.get(&tunnel_id).map(|t| t.is_alive()) == Some(true) {
                return Err("that tunnel is already running".into());
            }
            (
                live.session.handle.clone(),
                live.tunnel_errors.clone(),
                // Carry the count forward when this is a dead forward being
                // started again rather than a brand new one.
                live.tunnels.get(&tunnel_id).map(|t| t.connections.clone()),
            )
        };
        let running = if rebuilt {
            // The port was released by our own first attempt a moment ago.
            restore::spawn_rebinding(&app, handle.clone(), errors, spec.clone(), counter).await?
        } else {
            restore::spawn(&app, handle.clone(), errors, spec.clone(), counter).await?
        };

        let mut inner = state.inner.lock().await;
        let Some(live) = inner.sessions.get_mut(&profile_id) else {
            running.stop();
            return Err("the session closed while the tunnel was starting".into());
        };
        if live.tunnels.get(&tunnel_id).is_some_and(|t| t.is_alive()) {
            // Something else brought it up while we were binding; ours
            // cannot have won the port, but stop it all the same.
            running.stop();
            return Err("that tunnel is already running".into());
        }
        if !Arc::ptr_eq(&handle, &live.session.handle) {
            running.stop();
            if rebuilt {
                return Err("the connection was just rebuilt; start the tunnel again".into());
            }
            rebuilt = true;
            continue;
        }
        if let Some(old) = live.tunnels.remove(&tunnel_id) {
            old.stop();
        }
        live.tunnel_errors.lock().await.remove(&tunnel_id);
        // Switching a forward on is what marks it as wanted, which is what
        // lets the supervisor tell a tunnel that broke from one the user
        // turned off.
        live.desired.insert(tunnel_id.clone());
        live.tunnels.insert(tunnel_id, running);
        break;
    }

    emit_status(&app, &state, &profile_id).await;
    Ok(())
}

#[tauri::command]
pub async fn stop_tunnel(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    tunnel_id: String,
) -> Result<(), String> {
    {
        let mut inner = state.inner.lock().await;
        let live = inner
            .sessions
            .get_mut(&profile_id)
            .ok_or("that connection is not open")?;
        if let Some(t) = live.tunnels.remove(&tunnel_id) {
            t.stop();
        }
        live.tunnel_errors.lock().await.remove(&tunnel_id);
        // No longer wanted, so the supervisor leaves it alone. Its restore
        // history goes too: the next time the user starts it, the lamp should
        // describe that run and not the last one.
        live.desired.remove(&tunnel_id);
        live.restores.remove(&tunnel_id);
    }
    emit_status(&app, &state, &profile_id).await;
    Ok(())
}

/// Check this connection now and rebuild whatever has stopped working, rather
/// than waiting for the next sweep.
///
/// Exposed because the supervisor's timer is deliberately unhurried, and a user
/// who is already staring at a page that will not load should not have to wait
/// out an interval chosen to be gentle on the server.
#[tauri::command]
pub async fn restore_tunnels(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    if !state.inner.lock().await.sessions.contains_key(&profile_id) {
        return Err("that connection is not open".into());
    }
    restore::sweep_now(&app, &profile_id).await;
    Ok(())
}

/// Turn the tunnel supervisor on or off.
#[tauri::command]
pub async fn set_auto_restore_tunnels(
    state: State<'_, AppState>,
    enabled: bool,
) -> Result<(), String> {
    let mut inner = state.inner.lock().await;
    inner.settings.auto_restore_tunnels = enabled;
    store::save_settings(&inner.settings).map_err(err)
}
