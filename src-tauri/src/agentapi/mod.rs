//! The Agents API: lets an AI agent on this computer (Claude Code, Codex,
//! Gemini CLI, …) drive easySSH over HTTP on 127.0.0.1.
//!
//! # Shape
//!
//! * Off until the user turns it on, from the window. On, it listens on a
//!   random loopback port with a random token, both new every time it starts.
//! * The port and token are written to a discovery file only this user can
//!   read (`agent-api.json`, plus `agent-api.curl` for `curl -K`), in the app's
//!   data folder, and removed when it stops or the app quits. The prompt the
//!   window copies points at that file and never contains the token.
//! * Every endpoint calls the same functions the window's buttons do, and
//!   emits the same events, so what an agent does shows up live in the window.
//! * Agents create and change; they do not delete, and they never handle
//!   passwords or trust a server's key. Requests for those get a reply with
//!   `ask_user`, telling the agent what to ask the user to do in the window
//!   (see `routes` and `guard`).

pub mod guard;
pub mod http;
mod routes;

use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::state::AppState;

/// The full reference, served at `GET /v1/help`.
pub const HELP: &str = include_str!("help.md");
/// The agent skill, served at `GET /v1/skill` and installed from the window.
pub const SKILL: &str = include_str!("../../../agent-skill/easyssh/SKILL.md");

/// Version of the HTTP API, separate from the app's.
pub const API_VERSION: u32 = 1;

/// How many activity entries are kept for the window.
const ACTIVITY_KEPT: usize = 100;

struct Running {
    port: u16,
    shutdown: CancellationToken,
}

/// The API's state, kept in `AppState`.
#[derive(Default)]
pub struct Control {
    /// The user's setting, mirrored here so status never waits on a lock.
    enabled: std::sync::atomic::AtomicBool,
    running: Mutex<Option<Running>>,
    error: Mutex<Option<String>>,
    activity: Mutex<VecDeque<Activity>>,
    /// Connections and tunnels agents created while the app has been running:
    /// the only ones an agent may delete.
    created_profiles: Mutex<HashSet<String>>,
    created_tunnels: Mutex<HashSet<String>>,
    /// Agent names seen so far, so the window can say when a new one starts.
    agents_seen: Mutex<HashSet<String>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Control {
    pub(crate) fn set_enabled(&self, on: bool) {
        self.enabled.store(on, std::sync::atomic::Ordering::Relaxed);
    }
    pub(crate) fn note_created_profile(&self, id: &str) {
        lock(&self.created_profiles).insert(id.to_string());
    }
    pub(crate) fn created_profile(&self, id: &str) -> bool {
        lock(&self.created_profiles).contains(id)
    }
    pub(crate) fn forget_profile(&self, id: &str) {
        lock(&self.created_profiles).remove(id);
    }
    pub(crate) fn note_created_tunnel(&self, id: &str) {
        lock(&self.created_tunnels).insert(id.to_string());
    }
    pub(crate) fn created_tunnel(&self, id: &str) -> bool {
        lock(&self.created_tunnels).contains(id)
    }
    pub(crate) fn forget_tunnel(&self, id: &str) {
        lock(&self.created_tunnels).remove(id);
    }
}

/// What the window shows about the API.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// The user's setting.
    pub enabled: bool,
    /// Whether it is actually listening.
    pub running: bool,
    pub url: Option<String>,
    pub discovery_path: String,
    pub curl_config_path: String,
    pub error: Option<String>,
}

/// One thing an agent did, or was refused.
#[derive(Debug, Clone, Serialize)]
pub struct Activity {
    pub at: u64,
    pub agent: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub ok: bool,
    /// A sentence for the window, e.g. "connected to web".
    pub summary: String,
    /// Worth a toast: a refusal, a first request from this agent, or a change
    /// the user would want to hear about (a connection made or closed…).
    pub notify: bool,
    pub first_from_agent: bool,
}

/// Where the discovery files live: the app's data folder, which only this
/// user can read.
pub fn discovery_paths() -> (PathBuf, PathBuf) {
    let dir = crate::store::app_dir().unwrap_or_else(|_| std::env::temp_dir());
    (dir.join("agent-api.json"), dir.join("agent-api.curl"))
}

fn new_token() -> String {
    use rand::RngExt;
    let bytes: [u8; 32] = rand::rng().random();
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_discovery(port: u16, token: &str) -> Result<(), String> {
    let (json_path, curl_path) = discovery_paths();
    let url = format!("http://127.0.0.1:{port}");
    let json = serde_json::json!({
        "url": url,
        "token": token,
        "version": env!("CARGO_PKG_VERSION"),
        "api": API_VERSION,
        "pid": std::process::id(),
        "curl_config": curl_path.display().to_string(),
        "help": format!("{url}/v1/help"),
    });
    let body = serde_json::to_string_pretty(&json).map_err(|e| e.to_string())?;
    crate::store::write_atomic(&json_path, body)
        .map_err(|e| format!("could not write {}: {e}", json_path.display()))?;
    // A curl config keeps the token off curl's command line, where any other
    // user could read it with `ps`.
    let curl = format!(
        "# easySSH agent API — read with: curl -sS -K \"{}\" {url}/v1/...\n\
         header = \"Authorization: Bearer {token}\"\n\
         header = \"Content-Type: application/json\"\n",
        curl_path.display()
    );
    crate::store::write_atomic(&curl_path, curl)
        .map_err(|e| format!("could not write {}: {e}", curl_path.display()))
}

/// Remove the discovery files, so nothing is left pointing at a closed port
/// or holding a token after the API stops — but only this process's: a
/// second easySSH running beside it keeps its own.
pub fn remove_discovery() {
    let (a, b) = discovery_paths();
    let ours = std::fs::read_to_string(&a)
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .map(|v| v["pid"].as_u64() == Some(u64::from(std::process::id())))
        // Unreadable or half-written: nobody can use it, so it can go.
        .unwrap_or(true);
    if ours {
        let _ = std::fs::remove_file(a);
        let _ = std::fs::remove_file(b);
    }
}

/// Start listening, if not already. Never blocks the window: a failure is
/// recorded in the status and returned.
pub fn start(app: &AppHandle) -> Result<Status, String> {
    let control = &app.state::<AppState>().agent;
    // Held for the whole start, so two quick "turn on"s cannot both bind and
    // leave a second listener, with a token nobody can revoke, running.
    let mut running = lock(&control.running);
    if running.is_some() {
        drop(running);
        return Ok(status(app));
    }
    let result = (|| {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
            .map_err(|e| format!("could not open a local port: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("could not open a local port: {e}"))?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let token = new_token();
        write_discovery(port, &token)?;
        Ok::<_, String>((listener, port, token))
    })();
    let (listener, port, token) = match result {
        Ok(v) => v,
        Err(e) => {
            *lock(&control.error) = Some(e.clone());
            return Err(e);
        }
    };
    *lock(&control.error) = None;

    let shutdown = CancellationToken::new();
    let token: Arc<str> = Arc::from(token.as_str());
    let limit = Arc::new(Semaphore::new(http::MAX_IN_FLIGHT));
    let conns = Arc::new(Semaphore::new(http::MAX_CONNECTIONS));
    let handler: http::Handler = {
        let app = app.clone();
        Arc::new(move |req| {
            let app = app.clone();
            Box::pin(async move { routes::dispatch(app, req).await })
        })
    };
    let stop = shutdown.clone();
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        let listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(l) => l,
            Err(e) => {
                *lock(&app2.state::<AppState>().agent.error) =
                    Some(format!("could not listen: {e}"));
                return;
            }
        };
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                accepted = listener.accept() => {
                    let (stream, peer) = match accepted {
                        Ok(v) => v,
                        Err(_) => {
                            // Out of file handles, say: wait rather than spin.
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                            continue;
                        }
                    };
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    let Ok(permit) = conns.clone().try_acquire_owned() else {
                        continue; // dropping the stream closes it
                    };
                    let (token, limit, handler) = (token.clone(), limit.clone(), handler.clone());
                    tokio::spawn(async move {
                        http::serve(stream, port, token, limit, handler).await;
                        drop(permit);
                    });
                }
            }
        }
    });
    *running = Some(Running { port, shutdown });
    drop(running);
    log::info!("agent API listening on 127.0.0.1:{port}");
    Ok(status(app))
}

/// Stop listening and remove the discovery files.
pub fn stop(app: &AppHandle) {
    let control = &app.state::<AppState>().agent;
    if let Some(r) = lock(&control.running).take() {
        r.shutdown.cancel();
    }
    remove_discovery();
}

pub fn status(app: &AppHandle) -> Status {
    let state = app.state::<AppState>();
    let control = &state.agent;
    let running = lock(&control.running);
    let enabled = control.enabled.load(std::sync::atomic::Ordering::Relaxed);
    let (json_path, curl_path) = discovery_paths();
    let error = lock(&control.error).clone();
    let status = Status {
        enabled,
        running: running.is_some(),
        url: running
            .as_ref()
            .map(|r| format!("http://127.0.0.1:{}", r.port)),
        discovery_path: json_path.display().to_string(),
        curl_config_path: curl_path.display().to_string(),
        error,
    };
    drop(running);
    status
}

/// The recent activity, newest first.
pub fn activity(app: &AppHandle) -> Vec<Activity> {
    lock(&app.state::<AppState>().agent.activity)
        .iter()
        .cloned()
        .collect()
}

/// Record and announce something an agent did.
pub(crate) fn record(app: &AppHandle, mut entry: Activity) {
    let control = &app.state::<AppState>().agent;
    entry.first_from_agent = lock(&control.agents_seen).insert(entry.agent.clone());
    {
        let mut log = lock(&control.activity);
        log.push_front(entry.clone());
        log.truncate(ACTIVITY_KEPT);
    }
    let _ = app.emit("agent-activity", entry);
}

/// The prompt the window copies. Points at the discovery file and the help
/// endpoint; never contains the token, because prompts end up in agent
/// transcripts and logs.
pub fn prompt(selected: Option<&str>) -> String {
    let (json_path, curl_path) = discovery_paths();
    let focus = selected
        .map(|name| format!("\nI'm currently looking at the connection \"{name}\" in easySSH.\n"))
        .unwrap_or_default();
    format!(
        "You can use easySSH, the SSH app running on my computer, through its local Agents API.\n\
         \n\
         1. Read the connection details from this file (it holds \"url\" and \"token\"):\n   \
            {json}\n   \
            It changes every time easySSH starts — re-read it after a 401 or a refused connection.\n\
         2. Make requests with curl, using the config file beside it so the token stays off the\n   \
            command line:  curl -sS -K \"{curl}\" -H \"X-Agent-Name: <your name>\" <url>/v1/...\n   \
            (send JSON bodies with -d '{{...}}'). Never print or repeat the token.\n\
         3. Start with GET <url>/v1/help — it lists every endpoint with examples.\n\
         \n\
         Rules: easySSH refuses some things to agents — deleting keys or connections I made,\n\
         anything that needs my password, trusting a new or changed server key, and touching\n\
         .ssh folders. If a reply contains \"ask_user\", stop and pass that message on to me\n\
         instead of working around it. Transfers return at once: follow them with\n\
         GET <url>/v1/transfers/<id>?wait=30. Everything you do shows live in the easySSH window.\n\
         {focus}\
         When you are done, tell me what you changed.\n",
        json = json_path.display(),
        curl = curl_path.display(),
    )
}

/// Install the skill for Claude Code, in `~/.claude/skills/easyssh/`.
pub fn install_skill(overwrite: bool) -> Result<String, String> {
    let dir = dirs::home_dir()
        .ok_or("no home folder")?
        .join(".claude")
        .join("skills")
        .join("easyssh");
    let path = dir.join("SKILL.md");
    if path.exists() && !overwrite {
        let current = std::fs::read_to_string(&path).unwrap_or_default();
        if current == SKILL {
            return Ok(path.display().to_string());
        }
        return Err(format!("exists:{}", path.display()));
    }
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    std::fs::write(&path, SKILL).map_err(|e| format!("could not write {}: {e}", path.display()))?;
    Ok(path.display().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_prompt_never_carries_a_token() {
        let p = prompt(Some("web"));
        assert!(p.contains("agent-api.json") && p.contains("/v1/help") && p.contains("ask_user"));
        assert!(!p.to_lowercase().contains("bearer "));
    }

    #[test]
    fn tokens_are_long_and_fresh() {
        let (a, b) = (new_token(), new_token());
        assert_eq!(a.len(), 64);
        assert_ne!(a, b);
    }

    #[test]
    fn the_skill_and_help_describe_the_contract() {
        for doc in [HELP, SKILL] {
            assert!(doc.contains("agent-api.json"), "discovery file");
            assert!(doc.contains("ask_user"));
            assert!(doc.contains("/v1/transfers"));
        }
        assert!(SKILL.starts_with("---\nname: easyssh\n"));
    }
}
