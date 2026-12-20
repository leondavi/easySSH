//! The API the UI calls. Every command returns `Result<_, String>` so failures
//! arrive in the front end as a readable sentence rather than a stack trace.
//!
//! One file per area of the UI; `main.rs` registers every command through the
//! re-exports below, so callers keep writing `commands::<name>`.

use tauri::{AppHandle, Emitter};

use crate::model::{ProbeStatus, SessionStatus};
use crate::ssh;
use crate::state::AppState;

mod agents;
mod desktop;
mod files;
mod groups;
mod key_files;
mod known_hosts;
mod profiles;
mod publish;
mod session;
mod ssh_config;
mod terminals;
mod tunnels;

pub use agents::*;
pub use desktop::*;
pub use files::*;
pub use groups::*;
pub use key_files::*;
pub use known_hosts::*;
pub use profiles::*;
pub use publish::*;
pub use session::*;
pub use ssh_config::*;
pub use terminals::*;
pub use tunnels::*;

/// Turn any error into the string the UI shows. `{:#}` includes anyhow's context chain.
pub(super) fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

pub(super) fn anyhow_err(e: anyhow::Error) -> String {
    format!("{e:#}")
}

/// Every connection's health, for the sidebar lamps.
pub(crate) async fn emit_probes(app: &AppHandle, state: &AppState) {
    let all: Vec<ProbeStatus> = {
        let inner = state.inner.lock().await;
        inner.probes.values().map(|r| r.status.clone()).collect()
    };
    let _ = app.emit("probe-status", all);
}

/// If `e` is a server presenting a changed host key, remember it against the
/// connection so the UI can explain it and offer the fix.
pub(super) async fn note_host_key_change(
    app: &AppHandle,
    state: &AppState,
    profile_id: &str,
    e: &anyhow::Error,
) {
    let Some(change) = e.downcast_ref::<ssh::HostKeyChanged>() else {
        return;
    };
    state
        .inner
        .lock()
        .await
        .record_host_key_change(profile_id, change.clone());
    emit_probes(app, state).await;
}

/// Push the current status of one profile to the UI.
pub(super) async fn emit_status(app: &AppHandle, state: &AppState, profile_id: &str) {
    let inner = state.inner.lock().await;
    let Some(profile) = inner.profile(profile_id) else {
        return;
    };
    let status = match inner.sessions.get(profile_id) {
        Some(live) => live.status(profile).await,
        None => SessionStatus {
            profile_id: profile_id.to_string(),
            connected: false,
            degraded: false,
            server_fingerprint: None,
            first_contact: false,
            tunnels: Vec::new(),
        },
    };
    let _ = app.emit("session-status", status);
}
