//! Key files on this machine, and the first-run flow that installs one on a
//! server so later logins need no password.

use std::path::Path;

use tauri::{AppHandle, Emitter, State};

use super::{anyhow_err, emit_probes, err, note_host_key_change};
use crate::model::{AuthMethod, KeyChoice, KeyInfo, KeyNotice, SetupResult};
use crate::state::AppState;
use crate::{keys, knownhosts, ssh};

// -------------------------------------------------------------------- keys

#[tauri::command]
pub async fn list_keys(state: State<'_, AppState>) -> Result<Vec<KeyInfo>, String> {
    let dir = state.inner.lock().await.ssh_dir();
    keys::list_keys_in(&dir).map_err(anyhow_err)
}

#[tauri::command]
pub async fn generate_key(
    state: State<'_, AppState>,
    name: String,
    algorithm: String,
    comment: String,
    passphrase: Option<String>,
) -> Result<KeyInfo, String> {
    let dir = state.inner.lock().await.ssh_dir();
    keys::generate(&dir, &name, &algorithm, &comment, passphrase.as_deref()).map_err(anyhow_err)
}

/// Take whatever the user picked in the file dialog and make it usable.
///
/// Deliberately forgiving about what "a key" is: the public half resolves to
/// the private key beside it, a `.pem` from AWS is as good as an OpenSSH key,
/// and a key the system `ssh` would refuse for its permissions is tightened —
/// or copied into the `.ssh` directory at `0600` when it lives somewhere we
/// should not be rewriting, like the downloads folder. `note` says what was
/// done, when anything was.
#[tauri::command]
pub async fn use_key_file(state: State<'_, AppState>, path: String) -> Result<KeyChoice, String> {
    let dir = state.inner.lock().await.ssh_dir();
    let chosen = keys::use_key(&dir, Path::new(&path)).map_err(anyhow_err)?;
    Ok(KeyChoice {
        key: chosen.key,
        note: chosen.note,
    })
}

/// Put a key's permissions right on the way to using it, and say so.
///
/// Every route to using a key goes through here — connecting, installing the
/// key on a server, opening a terminal — because a key easySSH once tightened
/// can go loose again at any time: dragged into `~/.ssh` in the Finder,
/// restored from a backup, unzipped, copied off another machine. easySSH's own
/// connection would still work, and only the terminal would break, with an
/// error from `ssh` that names a mode the user never chose.
///
/// Never fails a connection: a key we could not tighten is still a key russh
/// can use, so the user is told and the attempt goes ahead.
pub(super) fn tidy_key(app: &AppHandle, path: &str) {
    let notice = match keys::fix_permissions(Path::new(path)) {
        Ok(None) => return,
        Ok(Some(message)) => KeyNotice {
            path: path.to_string(),
            message,
            fixed: true,
        },
        Err(e) => KeyNotice {
            path: path.to_string(),
            message: format!("{e}"),
            fixed: false,
        },
    };
    let _ = app.emit("key-notice", notice);
}

/// Tighten a key the user was warned about in the picker.
#[tauri::command]
pub async fn fix_key_permissions(app: AppHandle, path: String) -> Result<KeyInfo, String> {
    keys::fix_permissions(Path::new(&path)).map_err(anyhow_err)?;
    let _ = app.emit("keys-changed", ());
    keys::inspect_path(&path).map_err(anyhow_err)
}

/// The `ssh-rsa AAAA... comment` line for a key, so the user can copy it.
#[tauri::command]
pub async fn public_key_text(path: String) -> Result<String, String> {
    keys::authorized_keys_line(Path::new(&path)).map_err(anyhow_err)
}

// ------------------------------------------------------- first-run key setup

/// Find out whether this connection already logs in without a password,
/// before asking the user for one.
///
/// Offers the connection's own key and then the other keys in the `.ssh`
/// directory. When one works, the connection is switched to it and marked as
/// set up, and its path is returned; `None` means the user does need to run
/// Set Up. Trusts a host on first use, like connecting does: the user asked.
#[tauri::command]
pub async fn detect_passwordless(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<String>, String> {
    let (profile, ssh_dir) = {
        let inner = state.inner.lock().await;
        let profile = inner
            .profile(&profile_id)
            .ok_or("that connection no longer exists")?
            .clone();
        (profile, inner.ssh_dir())
    };
    let known_hosts = knownhosts::path_for(&ssh_dir);

    match crate::probe::key_auth(
        &profile,
        &ssh_dir,
        &known_hosts,
        ssh::HostKeyPolicy::LearnUnknown,
    )
    .await
    {
        crate::probe::KeyAuth::Works(path) => {
            let path = path.to_string_lossy().to_string();
            let changed = state
                .inner
                .lock()
                .await
                .record_working_key(&profile_id, &path);
            if changed {
                let _ = app.emit("profiles-changed", ());
            }
            Ok(Some(path))
        }
        // Set Up would only hit the same wall; say why, so the fix is offered.
        crate::probe::KeyAuth::HostKeyChanged(change) => {
            let msg = change.to_string();
            state
                .inner
                .lock()
                .await
                .record_host_key_change(&profile_id, change);
            emit_probes(&app, &state).await;
            Err(msg)
        }
        // "No key works" and "could not tell" both mean: go ahead with Set Up.
        // A host that is down will fail there with a clearer message.
        _ => Ok(None),
    }
}

/// The headline flow: connect with a password, put our public key on the
/// remote, and flip the profile over to key authentication.
#[tauri::command]
pub async fn setup_key_auth(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    password: String,
    key_path: Option<String>,
    passphrase: Option<String>,
) -> Result<SetupResult, String> {
    let (profile, known_hosts) = {
        let inner = state.inner.lock().await;
        let profile = inner
            .profile(&profile_id)
            .ok_or("that connection no longer exists")?
            .clone();
        (profile, knownhosts::path_for(&inner.ssh_dir()))
    };

    // Use the key the user picked; otherwise fall back to easySSH's own key,
    // generating it if this is the first time.
    let key = match key_path {
        // The path is written into ez_config, so it is held to what
        // save_profile accepts (ezconfig checks again when writing).
        Some(p) if p.contains(|c: char| c.is_control() || c == '"') => {
            return Err("the key path cannot contain quotes or line breaks".into())
        }
        Some(p) if !p.is_empty() => keys::inspect_path(&p).map_err(anyhow_err)?,
        _ => {
            let dir = state.inner.lock().await.ssh_dir();
            keys::ensure_default_key(&dir).map_err(anyhow_err)?
        }
    };
    tidy_key(&app, &key.path);
    let public_key = keys::authorized_keys_line(Path::new(&key.path)).map_err(anyhow_err)?;

    // The install is proven by logging in with the key, which an encrypted
    // key can only do unlocked. Check the passphrase here, before the server
    // is touched: finding out afterwards left the key installed on the
    // server and the connection still on its password.
    let passphrase = passphrase.filter(|p| !p.is_empty());
    if key.encrypted {
        let Some(pass) = passphrase.as_deref() else {
            return Err(format!(
                "{} is protected by a passphrase. Enter it to set up login with this key.",
                key.name
            ));
        };
        if russh::keys::load_secret_key(&key.path, Some(pass)).is_err() {
            return Err(format!("That passphrase does not unlock {}.", key.name));
        }
    }

    // The server may already accept this key. Then there is nothing to install
    // and no reason to have used the password at all.
    if !key.encrypted {
        let probe = ssh::find_working_key(
            &profile.host,
            profile.port,
            &profile.username,
            &[std::path::PathBuf::from(&key.path)],
            &known_hosts,
            ssh::HostKeyPolicy::LearnUnknown,
        )
        .await;
        if let Ok(Some((_, session))) = probe {
            ssh::disconnect(&session.handle).await;
            // Same outcome as a completed Set Up, including taking the
            // connection over from the ssh config: the user asked for this.
            let mut inner = state.inner.lock().await;
            inner.adopt(&profile_id);
            inner.record_working_key(&profile_id, &key.path);
            inner.persist().map_err(err)?;
            drop(inner);
            let _ = app.emit("profiles-changed", ());
            return Ok(SetupResult {
                installed: true,
                already_present: true,
                already_worked: true,
                key_path: key.path,
                public_key,
                server_fingerprint: session.fingerprint,
                remote_message: String::new(),
            });
        }
    }

    let session = match ssh::connect_password(
        &profile.host,
        profile.port,
        &profile.username,
        &password,
        &known_hosts,
    )
    .await
    {
        Ok(session) => session,
        Err(e) => {
            note_host_key_change(&app, &state, &profile_id, &e).await;
            return Err(anyhow_err(e));
        }
    };

    // Hang up whether or not the install worked: returning early on an error
    // used to leave the password session open until it was dropped.
    let installed = ssh::install_public_key(&session.handle, &public_key).await;
    ssh::disconnect(&session.handle).await;
    let (already_present, remote_message) = installed.map_err(anyhow_err)?;

    // Verify by actually authenticating with the key, so we never claim success
    // on a host where, say, PubkeyAuthentication is turned off.
    let verify = ssh::connect_key(
        &profile.host,
        profile.port,
        &profile.username,
        Path::new(&key.path),
        passphrase.as_deref(),
        &known_hosts,
        // The install just ran over a live session to this host, so its key is
        // already recorded; learning is the right policy for a user-driven step.
        ssh::HostKeyPolicy::LearnUnknown,
    )
    .await;

    match verify {
        Ok(s) => ssh::disconnect(&s.handle).await,
        Err(e) => {
            return Err(format!(
                "The key was written to the remote, but logging in with it still failed: {e:#}. \
                 The server may have PubkeyAuthentication disabled, or ~/{} may be on a read-only \
                 or wrongly-owned home directory.",
                ".ssh/authorized_keys"
            ))
        }
    }

    let mut inner = state.inner.lock().await;
    inner.adopt(&profile_id);
    if let Some(p) = inner.profile_mut(&profile_id) {
        p.auth = AuthMethod::Key;
        p.key_path = Some(key.path.clone());
        p.key_installed = true;
    }
    inner.persist().map_err(err)?;
    drop(inner);

    let _ = app.emit("profiles-changed", ());

    Ok(SetupResult {
        installed: true,
        already_present,
        already_worked: false,
        key_path: key.path,
        public_key,
        server_fingerprint: session.fingerprint,
        remote_message,
    })
}
