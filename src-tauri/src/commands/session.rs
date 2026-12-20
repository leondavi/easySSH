//! Opening and closing SSH sessions, and reporting their state to the UI.

use std::sync::Arc;

use tauri::{AppHandle, Emitter, State};

use super::key_files::tidy_key;
use super::{anyhow_err, emit_probes, emit_status, note_host_key_change};
use crate::model::{AuthMethod, SessionStatus, Tunnel};
use crate::state::{AppState, LiveSession};
use crate::{knownhosts, restore, ssh, store};

// ------------------------------------------------------------- connecting

#[tauri::command]
pub async fn connect(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    secret: Option<String>,
) -> Result<SessionStatus, String> {
    // The user is watching, so a host seen for the first time is learned and
    // its fingerprint shown.
    open_session(
        &app,
        &state,
        &profile_id,
        secret,
        ssh::HostKeyPolicy::LearnUnknown,
        None,
    )
    .await
}

/// Open a session for a connection. Shared by the window's Connect and the
/// agent API, which passes `RequireKnown` (a first contact is the user's to
/// make) and its own name as `opened_by`.
pub(crate) async fn open_session(
    app: &AppHandle,
    state: &AppState,
    profile_id: &str,
    secret: Option<String>,
    policy: ssh::HostKeyPolicy,
    opened_by: Option<String>,
) -> Result<SessionStatus, String> {
    let profile_id = profile_id.to_string();
    let (profile, known_hosts) = {
        let inner = state.inner.lock().await;
        if inner.sessions.contains_key(&profile_id) {
            return Err("that connection is already open".into());
        }
        let profile = inner
            .profile(&profile_id)
            .ok_or("that connection no longer exists")?
            .clone();
        (profile, knownhosts::path_for(&inner.ssh_dir()))
    };

    if profile.auth == AuthMethod::Key {
        if let Some(path) = profile.key_path.as_deref() {
            tidy_key(app, path);
        }
    }

    let session =
        match ssh::connect_profile_with(&profile, secret.as_deref(), &known_hosts, policy).await {
            Ok(session) => session,
            Err(e) => {
                note_host_key_change(app, state, &profile_id, &e).await;
                return Err(anyhow_err(e));
            }
        };
    // Got through the handshake, so whatever key problem was on record is fixed.
    let had_change = {
        let mut inner = state.inner.lock().await;
        let had = inner.host_key_changes.contains_key(&profile_id);
        inner.clear_host_key_change(&profile_id);
        had
    };
    if had_change {
        emit_probes(app, state).await;
    }
    let remote_description = ssh::describe_remote(&session.handle).await;

    // The secret goes with the session so the tunnel supervisor can rebuild it
    // after the transport drops without prompting the user again. In memory
    // only, and gone the moment they disconnect.
    let mut live = LiveSession::new(session, remote_description, secret);
    live.opened_by = opened_by;

    // Bring up anything marked auto-start. A tunnel that cannot bind is reported
    // but does not fail the connection itself.
    let auto: Vec<Tunnel> = profile
        .tunnels
        .iter()
        .filter(|t| t.auto_start)
        .cloned()
        .collect();
    for spec in auto {
        match spawn_tunnel(app, &live, spec.clone(), None).await {
            Ok(running) => {
                // Only a forward that actually came up is one to put back later.
                // Marking a failed start as wanted would make the restore lamp
                // go red over a tunnel that never worked in the first place,
                // which is a different problem with a different fix — and the
                // error below already says so.
                live.desired.insert(spec.id.clone());
                live.tunnels.insert(spec.id.clone(), running);
            }
            Err(e) => {
                live.tunnel_errors.lock().await.insert(spec.id.clone(), e);
            }
        }
    }

    let mut inner = state.inner.lock().await;
    let gone = inner.profile(&profile_id).is_none();
    if inner.sessions.contains_key(&profile_id) || gone {
        // Another connect for this profile finished while this one was in its
        // handshake — or the connection was deleted meanwhile, and a session
        // for it would be listed nowhere and hold its ports until quit. Hang
        // this one up: overwriting a live session would drop its forwards
        // without stopping them — `RunningTunnel` does not stop on drop —
        // leaving their local ports held for good.
        drop(inner);
        for (_, t) in live.tunnels {
            t.stop();
        }
        ssh::disconnect(&live.session.handle).await;
        return Err(if gone {
            "that connection was deleted while connecting".into()
        } else {
            "that connection is already open".into()
        });
    }
    // Deliberately not adopted: connecting to a host defined in the ssh config
    // must not copy it into profiles.json, or deleting its `Host` block later
    // would leave a connection here that nothing can remove.
    if let Some(p) = inner.profile_mut(&profile_id) {
        p.last_connected = Some(store::now());
    }
    // A session opened with a key is proof that passwordless login works, so a
    // connection whose key easySSH did not install itself counts as set up.
    let proven = match (profile.auth, profile.key_path.as_deref()) {
        (AuthMethod::Key, Some(k)) => inner.record_working_key(&profile_id, k),
        _ => false,
    };
    let _ = inner.persist();

    let status = live.status(&profile).await;
    inner.sessions.insert(profile_id, live);
    drop(inner);

    if proven {
        let _ = app.emit("profiles-changed", ());
    }
    let _ = app.emit("session-status", status.clone());
    Ok(status)
}

/// Start a forward on a session, wiring its late errors back into that
/// session's error map. The mechanics live in `restore`, which rebuilds
/// forwards on its own too, so both paths behave identically.
async fn spawn_tunnel(
    app: &AppHandle,
    live: &LiveSession,
    spec: Tunnel,
    counter: Option<Arc<std::sync::atomic::AtomicU64>>,
) -> Result<crate::tunnels::RunningTunnel, String> {
    restore::spawn(
        app,
        live.session.handle.clone(),
        live.tunnel_errors.clone(),
        spec,
        counter,
    )
    .await
}

#[tauri::command]
pub async fn disconnect(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<(), String> {
    // Transfers on it stop first, so each reports "stopped" rather than a
    // channel error when the session goes.
    for view in state.transfers.cancel_profile(&profile_id) {
        let _ = app.emit("transfer-progress", &view);
    }
    let live = state.inner.lock().await.sessions.remove(&profile_id);
    if let Some(live) = live {
        for (_, tunnel) in live.tunnels {
            tunnel.stop();
        }
        ssh::disconnect(&live.session.handle).await;
    }
    emit_status(&app, &state, &profile_id).await;
    Ok(())
}

#[tauri::command]
pub async fn session_statuses(state: State<'_, AppState>) -> Result<Vec<SessionStatus>, String> {
    let inner = state.inner.lock().await;
    let mut out = Vec::new();
    for profile in &inner.profiles {
        let status = match inner.sessions.get(&profile.id) {
            Some(live) => live.status(profile).await,
            None => SessionStatus {
                profile_id: profile.id.clone(),
                connected: false,
                degraded: false,
                server_fingerprint: None,
                first_contact: false,
                tunnels: Vec::new(),
            },
        };
        out.push(status);
    }
    Ok(out)
}

#[tauri::command]
pub async fn remote_description(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<String, String> {
    let inner = state.inner.lock().await;
    Ok(inner
        .sessions
        .get(&profile_id)
        .map(|s| s.remote_description.clone())
        .unwrap_or_default())
}
