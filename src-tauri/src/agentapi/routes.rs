//! The agent API's endpoints. Each calls the same function the window's
//! button does; see `help.md` for the reference agents read.

use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager};

use super::guard;
use super::http::{Request, Response};
use super::Activity;
use crate::commands;
use crate::model::{AuthMethod, Profile, Tunnel};
use crate::state::AppState;
use crate::transfer;
use crate::transfers;

/// A refusal or failure, as the agent sees it.
#[derive(Debug)]
pub struct ApiError {
    status: u16,
    code: &'static str,
    message: String,
    ask_user: Option<String>,
    details: Option<Value>,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            ask_user: None,
            details: None,
        }
    }

    fn bad(message: impl Into<String>) -> Self {
        Self::new(400, "bad_request", message)
    }

    /// Something only the user may do, from the window.
    fn ask(code: &'static str, message: impl Into<String>, ask_user: impl Into<String>) -> Self {
        Self {
            ask_user: Some(ask_user.into()),
            ..Self::new(403, code, message)
        }
    }

    fn conflict(code: &'static str, message: impl Into<String>) -> Self {
        Self::new(409, code, message)
    }

    fn with_ask(mut self, ask_user: impl Into<String>) -> Self {
        self.ask_user = Some(ask_user.into());
        self
    }

    fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    fn body(&self) -> Value {
        let mut v = json!({ "error": self.code, "message": self.message });
        if let Some(a) = &self.ask_user {
            v["ask_user"] = json!(a);
        }
        if let Some(d) = &self.details {
            v["details"] = d.clone();
        }
        v
    }
}

/// A command's own error sentence, passed through.
impl From<String> for ApiError {
    fn from(message: String) -> Self {
        Self::new(422, "failed", message)
    }
}

enum Reply {
    Json(u16, Value),
    Text(&'static str),
    Empty,
}

type Result<T> = std::result::Result<T, ApiError>;

/// What one request is doing, for the activity log.
struct Ctx<'a> {
    app: &'a AppHandle,
    req: &'a Request,
    agent: String,
    note: String,
    notify: bool,
}

impl Ctx<'_> {
    fn state(&self) -> tauri::State<'_, AppState> {
        self.app.state::<AppState>()
    }

    fn body<T: DeserializeOwned>(&self) -> Result<T> {
        let raw: &[u8] = if self.req.body.is_empty() {
            b"{}"
        } else {
            &self.req.body
        };
        serde_json::from_slice(raw).map_err(|e| ApiError::bad(format!("bad JSON body: {e}")))
    }

    fn say(&mut self, note: impl Into<String>, notify: bool) {
        self.note = note.into();
        self.notify = notify;
    }
}

pub async fn dispatch(app: AppHandle, req: Request) -> Response {
    let segs: Vec<String> = req
        .path
        .trim_matches('/')
        .split('/')
        .map(crate::publish::percent_decode)
        .collect();
    let mut ctx = Ctx {
        app: &app,
        req: &req,
        agent: guard::agent_label(req.header("x-agent-name")),
        note: String::new(),
        notify: false,
    };
    let seg: Vec<&str> = segs.iter().map(String::as_str).collect();
    let result = route(&mut ctx, &seg).await;

    let (status, response) = match result {
        Ok(Reply::Json(s, v)) => (s, Response::json(s, &v)),
        Ok(Reply::Text(t)) => (200, Response::text(200, "text/markdown; charset=utf-8", t)),
        Ok(Reply::Empty) => (204, Response::text(204, "text/plain", "")),
        Err(e) => (e.status, Response::json(e.status, &e.body())),
    };
    let refused = status == 403 || (status == 409 && response_has_ask(&response));
    if req.method != "GET" || refused || ctx.notify {
        let summary = if ctx.note.is_empty() {
            format!("{} {}", req.method, req.path)
        } else {
            ctx.note.clone()
        };
        super::record(
            &app,
            Activity {
                at: crate::store::now(),
                agent: ctx.agent.clone(),
                method: req.method.clone(),
                path: req.path.clone(),
                status,
                ok: status < 400,
                summary: if status >= 400 {
                    format!("{summary} — refused ({status})")
                } else {
                    summary
                },
                notify: ctx.notify || refused,
                first_from_agent: false,
            },
        );
    }
    response
}

fn response_has_ask(r: &Response) -> bool {
    r.body.windows(10).any(|w| w == b"\"ask_user\"")
}

async fn route(ctx: &mut Ctx<'_>, seg: &[&str]) -> Result<Reply> {
    let method = ctx.req.method.clone();
    let m = method.as_str();
    match seg {
        ["v1", "help"] if m == "GET" => Ok(Reply::Text(super::HELP)),
        ["v1", "skill"] if m == "GET" => Ok(Reply::Text(super::SKILL)),
        ["v1", "status"] if m == "GET" => status(ctx).await,

        ["v1", "connections"] => match m {
            "GET" => list_connections(ctx).await,
            "POST" => create_connection(ctx).await,
            _ => Err(not_allowed()),
        },
        ["v1", "connections", c] => {
            let p = resolve(ctx, c).await?;
            match m {
                "GET" => Ok(Reply::Json(200, connection_view(ctx.app, &p).await)),
                "PATCH" => patch_connection(ctx, p).await,
                "DELETE" => delete_connection(ctx, p).await,
                _ => Err(not_allowed()),
            }
        }
        ["v1", "connections", c, action] => {
            let p = resolve(ctx, c).await?;
            match (m, *action) {
                ("POST", "connect") => connect(ctx, p).await,
                ("POST", "disconnect") => disconnect(ctx, p).await,
                ("GET", "ssh-command") => ssh_command(ctx, p).await,
                ("POST", "run") => run(ctx, p).await,
                ("GET", "ls") => ls(ctx, p).await,
                ("GET", "tunnels") => Ok(Reply::Json(
                    200,
                    connection_view(ctx.app, &p).await["tunnels"].clone(),
                )),
                ("POST", "tunnels") => create_tunnel(ctx, p).await,
                ("POST", "send") => send(ctx, p).await,
                ("POST", "fetch") => fetch(ctx, p).await,
                ("GET", "share") => share_status(ctx, p).await,
                ("POST", "share") => share(ctx, p).await,
                (_, "accept-host-key") => Err(ApiError::ask(
                    "forbidden_for_agents",
                    "agents never decide to trust a server's key",
                    format!(
                        "Open easySSH, select \"{}\" and click Review… on the host-key warning to check and trust the new key.",
                        p.name
                    ),
                )),
                (_, "setup-key") => Err(ApiError::ask(
                    "forbidden_for_agents",
                    "setting up passwordless login needs the user's password",
                    format!(
                        "Open easySSH, select \"{}\", open Authentication and click Set Up… — it asks for your password once.",
                        p.name
                    ),
                )),
                (_, "add-to-ssh-config") => Err(ApiError::ask(
                    "forbidden_for_agents",
                    "agents do not edit your own ssh config file",
                    format!(
                        "Open easySSH, select \"{}\" and use Add to Config… in the SSH configuration card.",
                        p.name
                    ),
                )),
                _ => Err(not_found()),
            }
        }
        ["v1", "connections", c, "tunnels", t] if m == "DELETE" => {
            let p = resolve(ctx, c).await?;
            delete_tunnel(ctx, p, t).await
        }
        ["v1", "connections", c, "tunnels", t, action] if m == "POST" => {
            let p = resolve(ctx, c).await?;
            tunnel_switch(ctx, p, t, action).await
        }
        ["v1", "connections", c, "share", action] if m == "POST" => {
            let p = resolve(ctx, c).await?;
            share_action(ctx, p, action).await
        }

        ["v1", "transfers"] if m == "GET" => Ok(Reply::Json(
            200,
            json!(ctx.state().transfers.list()),
        )),
        ["v1", "transfers", id] if m == "GET" => transfer_status(ctx, id).await,
        ["v1", "transfers", id, "stop"] if m == "POST" => {
            let v = ctx.state().transfers.stop(id).map_err(|e| {
                if e.contains("can't be stopped") {
                    ApiError::conflict("not_cancellable", e)
                } else {
                    ApiError::new(404, "not_found", e)
                }
            })?;
            let _ = ctx.app.emit("transfer-progress", &v);
            ctx.say(format!("stopped transferring {}", v.name), true);
            Ok(Reply::Json(200, json!(v)))
        }

        ["v1", "keys"] => match m {
            "GET" => Ok(Reply::Json(
                200,
                json!(commands::list_keys(ctx.state()).await?),
            )),
            "POST" => generate_key(ctx).await,
            _ => Err(key_deletion()),
        },
        ["v1", "keys", "public"] if m == "GET" => public_key(ctx).await,
        ["v1", "keys", ..] => Err(key_deletion()),

        ["v1", "known-hosts"] if m == "GET" => Ok(Reply::Json(
            200,
            json!(commands::list_known_hosts(ctx.state()).await?),
        )),
        ["v1", "known-hosts", ..] => Err(ApiError::ask(
            "forbidden_for_agents",
            "agents do not change which server keys are trusted",
            "Open easySSH and use Known hosts (the shield button at the bottom of the sidebar).",
        )),

        ["v1", "settings"] => match m {
            "GET" => settings(ctx).await,
            "PATCH" => patch_settings(ctx).await,
            _ => Err(not_allowed()),
        },
        ["v1", "ssh-locations", ..] => Err(ApiError::ask(
            "forbidden_for_agents",
            "agents do not switch or add .ssh locations — they decide which keys and known_hosts easySSH trusts",
            "Use the SSH configuration picker at the bottom of easySSH's sidebar.",
        )),

        _ => Err(not_found()),
    }
}

fn not_found() -> ApiError {
    ApiError::new(
        404,
        "not_found",
        "no such endpoint — GET /v1/help lists them all",
    )
}

fn not_allowed() -> ApiError {
    ApiError::new(
        405,
        "method_not_allowed",
        "that method is not used on this endpoint — see GET /v1/help",
    )
}

fn key_deletion() -> ApiError {
    ApiError::ask(
        "forbidden_for_agents",
        "easySSH never deletes or replaces SSH keys for an agent",
        "If you want a key removed, open easySSH, click the key button at the bottom of the sidebar, \
         use Show in folder on that key, and delete its two files (the key and its .pub) there yourself.",
    )
}

// ------------------------------------------------------------ connections

/// Find a connection by id, or by its exact name (ignoring case). Only the
/// ones the sidebar shows.
async fn resolve(ctx: &Ctx<'_>, raw: &str) -> Result<Profile> {
    let state = ctx.state();
    let inner = state.inner.lock().await;
    let shown: Vec<Profile> = inner
        .listed_profiles()
        .into_iter()
        .filter(|p| inner.is_shown(p))
        .collect();
    if let Some(p) = shown.iter().find(|p| p.id == raw) {
        return Ok(p.clone());
    }
    let named: Vec<&Profile> = shown
        .iter()
        .filter(|p| p.name.eq_ignore_ascii_case(raw))
        .collect();
    match named.as_slice() {
        [one] => Ok((*one).clone()),
        [] => Err(ApiError::new(
            404,
            "not_found",
            format!(
                "no connection is called or has the id {raw:?} — GET /v1/connections lists them"
            ),
        )),
        many => Err(ApiError::conflict(
            "ambiguous",
            format!(
                "{} connections are called {raw:?}; use the id instead",
                many.len()
            ),
        )
        .with_details(json!(many
            .iter()
            .map(|p| json!({"id": p.id, "host": p.host, "username": p.username}))
            .collect::<Vec<_>>()))),
    }
}

/// A connection as the agent sees it: settings, live state, tunnels, share
/// and transfers in one object. No secrets — there are none to show.
async fn connection_view(app: &AppHandle, p: &Profile) -> Value {
    let state = app.state::<AppState>();
    let inner = state.inner.lock().await;
    let live = inner.sessions.get(&p.id);
    let status = match live {
        Some(l) => Some(l.status(p).await),
        None => None,
    };
    let probe = inner.probes.get(&p.id).map(|r| r.status.clone());
    let share = live
        .and_then(|l| l.publication.as_ref())
        .map(|pb| pb.status(&p.id));
    let tunnels: Vec<Value> = p
        .tunnels
        .iter()
        .map(|t| {
            let st = status
                .as_ref()
                .and_then(|s| s.tunnels.iter().find(|x| x.id == t.id));
            json!({
                "id": t.id,
                "name": t.name,
                "local_port": t.local_port,
                "remote_host": t.remote_host,
                "remote_port": t.remote_port,
                "scheme": t.scheme,
                "auto_start": t.auto_start,
                "url": t.local_url(),
                "running": st.map(|s| s.running).unwrap_or(false),
                "error": st.and_then(|s| s.error.clone()),
                "created_by_agent": state.agent.created_tunnel(&t.id),
            })
        })
        .collect();
    json!({
        "id": p.id,
        "href": format!("/v1/connections/{}", crate::publish::encode_segment(&p.id)),
        "name": p.name,
        "host": p.host,
        "port": p.port,
        "username": p.username,
        "auth": p.auth,
        "key_path": p.key_path,
        "group": p.group,
        "source": if p.from_config { "ssh_config" } else { "easyssh" },
        "alias": p.config_alias,
        "key_installed": p.key_installed,
        "created_by_agent": state.agent.created_profile(&p.id),
        "added_by": p.added_by,
        "connected": status.as_ref().map(|s| s.connected).unwrap_or(false),
        "degraded": status.as_ref().map(|s| s.degraded).unwrap_or(false),
        "opened_by": live.map(|l| l.opened_by.clone().unwrap_or_else(|| "user".into())),
        "reachable": probe.as_ref().and_then(|p| p.reachable),
        "key_login": probe.as_ref().and_then(|p| p.key_auth),
        "host_key_changed": inner.host_key_changes.contains_key(&p.id),
        "tunnels": tunnels,
        "share": share,
        "transfers": state.transfers.running_for(&p.id),
    })
}

async fn status(ctx: &Ctx<'_>) -> Result<Reply> {
    let state = ctx.state();
    let (connections, connected, ssh_dir) = {
        let inner = state.inner.lock().await;
        (
            inner.profiles.iter().filter(|p| inner.is_shown(p)).count(),
            inner.sessions.len(),
            inner.ssh_dir().display().to_string(),
        )
    };
    let running = state
        .transfers
        .list()
        .iter()
        .filter(|t| t.state == transfers::TransferState::Running)
        .count();
    Ok(Reply::Json(
        200,
        json!({
            "app": "easySSH",
            "version": env!("CARGO_PKG_VERSION"),
            "api": super::API_VERSION,
            "ssh_dir": ssh_dir,
            "connections": connections,
            "connected": connected,
            "transfers_running": running,
            "help": "/v1/help",
        }),
    ))
}

async fn list_connections(ctx: &Ctx<'_>) -> Result<Reply> {
    let only_connected = ctx.req.query("connected") == Some("true");
    let profiles: Vec<Profile> = {
        let state = ctx.state();
        let inner = state.inner.lock().await;
        inner
            .listed_profiles()
            .into_iter()
            .filter(|p| inner.is_shown(p))
            .filter(|p| !only_connected || inner.sessions.contains_key(&p.id))
            .collect()
    };
    let mut out = Vec::with_capacity(profiles.len());
    for p in &profiles {
        out.push(connection_view(ctx.app, p).await);
    }
    Ok(Reply::Json(200, Value::Array(out)))
}

/// The key paths an agent may point a connection at: the user's listed keys.
/// Anything else is refused, so an agent cannot make easySSH tighten the
/// permissions on (or present to a server) an arbitrary file.
async fn require_listed_key(ctx: &Ctx<'_>, path: &str) -> Result<String> {
    let keys = commands::list_keys(ctx.state()).await?;
    let wanted = guard::local_path(path).map_err(ApiError::bad)?;
    keys.iter()
        .find(|k| std::path::Path::new(&k.path) == wanted)
        .map(|k| k.path.clone())
        .ok_or_else(|| {
            ApiError::bad(format!(
                "{path} is not one of the keys easySSH lists. Use one of: {}",
                keys.iter().map(|k| k.path.as_str()).collect::<Vec<_>>().join(", ")
            ))
            .with_ask("To use a key file from somewhere else, pick it with Browse… in the connection's Authentication card in easySSH.")
        })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewConnection {
    host: String,
    username: String,
    name: Option<String>,
    port: Option<u16>,
    auth: Option<AuthMethod>,
    key_path: Option<String>,
    group: Option<String>,
    color: Option<String>,
    #[serde(default)]
    allow_duplicate: bool,
}

async fn create_connection(ctx: &mut Ctx<'_>) -> Result<Reply> {
    let body: NewConnection = ctx.body()?;
    let auth = body.auth.unwrap_or(if body.key_path.is_some() {
        AuthMethod::Key
    } else {
        AuthMethod::Password
    });
    let key_path =
        match (&auth, body.key_path.as_deref()) {
            (AuthMethod::Key, Some(k)) => Some(require_listed_key(ctx, k).await?),
            (AuthMethod::Key, None) => return Err(ApiError::bad(
                "key login needs a key_path from GET /v1/keys (or generate one with POST /v1/keys)",
            )),
            (AuthMethod::Password, _) => None,
        };
    let name = body.name.clone().unwrap_or_else(|| body.host.clone());
    // Never one the user's own config, or another easySSH connection, uses:
    // a `config_alias` equal to a user alias is how adopted hosts keep theirs,
    // so a clash here would take it over.
    let alias = {
        let dir = ctx.state().inner.lock().await.ssh_dir();
        let taken = crate::ezconfig::aliases(&dir);
        let base = guard::agent_alias(&name);
        let mut alias = base.clone();
        let mut n = 2;
        while crate::sshconfig::has_host(&dir, &alias)
            || taken.iter().any(|t| t.eq_ignore_ascii_case(&alias))
        {
            alias = format!("{base}-{n}");
            n += 1;
        }
        alias
    };
    let port = body.port.unwrap_or(22);
    if !body.allow_duplicate {
        let state = ctx.state();
        let inner = state.inner.lock().await;
        if let Some(dup) = inner.profiles.iter().find(|p| {
            p.host.eq_ignore_ascii_case(body.host.trim())
                && p.port == port
                && p.username == body.username.trim()
        }) {
            return Err(ApiError::conflict(
                "duplicate",
                format!(
                    "\"{}\" already connects to {}@{}:{port}; use it, or pass allow_duplicate",
                    dup.name, dup.username, dup.host
                ),
            )
            .with_details(json!({ "id": dup.id })));
        }
    }
    let profile = Profile {
        id: String::new(),
        name,
        host: body.host,
        port,
        username: body.username,
        auth,
        key_path,
        tunnels: Vec::new(),
        last_connected: None,
        color: body.color,
        key_installed: false,
        from_config: false,
        // A fixed `agent-…` alias, so the connection can never take over
        // `ssh <some real host>` for the whole machine (see `agent_alias`).
        config_alias: Some(alias),
        customized: true,
        group: body.group,
        added_by: Some(ctx.agent.clone()),
    };
    let saved = commands::save_profile(ctx.state(), profile).await?;
    ctx.state().agent.note_created_profile(&saved.id);
    let _ = ctx.app.emit("profiles-changed", ());
    ctx.say(format!("added the connection \"{}\"", saved.name), true);
    Ok(Reply::Json(201, connection_view(ctx.app, &saved).await))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchConnection {
    name: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    auth: Option<AuthMethod>,
    key_path: Option<String>,
    group: Option<Option<String>>,
    color: Option<Option<String>>,
}

async fn patch_connection(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: PatchConnection = ctx.body()?;
    let mine = ctx.state().agent.created_profile(&p.id);
    // Changing where a connection the user made points would send their
    // password (or key) to another server on their next Connect.
    if !mine && (body.host.is_some() || body.port.is_some() || body.username.is_some()) {
        return Err(ApiError::ask(
            "forbidden_for_agents",
            "agents may only change the host, port or user of connections they created",
            format!(
                "Open easySSH, select \"{}\" and click Edit to change where it connects.",
                p.name
            ),
        ));
    }
    let mut next = p.clone();
    if let Some(v) = body.host {
        next.host = v;
    }
    if let Some(v) = body.port {
        next.port = v;
    }
    if let Some(v) = body.username {
        next.username = v;
    }
    if let Some(v) = body.auth {
        next.auth = v;
    }
    if let Some(k) = body.key_path {
        next.key_path = Some(require_listed_key(ctx, &k).await?);
    }
    if let Some(v) = body.group {
        next.group = v;
    }
    if let Some(v) = body.color {
        next.color = v;
    }
    if let Some(v) = body.name {
        // Renaming would otherwise rename the ssh alias too, which could then
        // shadow a host the user reaches through a wildcard or DNS. Keep the
        // one it answers to now.
        if next.config_alias.is_none() && v != p.name {
            let dir = ctx.state().inner.lock().await.ssh_dir();
            next.config_alias = crate::ezconfig::alias_of(&dir, &p.id);
        }
        next.name = v;
    }
    // A host from the ssh config keeps answering to its alias, as with any
    // edit from the window.
    if next.from_config && next.config_alias.is_none() {
        next.config_alias = Some(p.name.clone());
    }
    let saved = commands::save_profile(ctx.state(), next).await?;
    let _ = ctx.app.emit("profiles-changed", ());
    ctx.say(format!("changed the connection \"{}\"", saved.name), true);
    let mut view = connection_view(ctx.app, &saved).await;
    if p.from_config {
        view["adopted_from_ssh_config"] = json!(true);
    }
    Ok(Reply::Json(200, view))
}

async fn delete_connection(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    if !ctx.state().agent.created_profile(&p.id) {
        return Err(ApiError::ask(
            "forbidden_for_agents",
            "agents may only delete connections they created themselves",
            format!(
                "If you want \"{}\" removed, open easySSH, select it and use Delete… in the Danger zone.",
                p.name
            ),
        ));
    }
    commands::delete_profile(ctx.app.clone(), ctx.state(), p.id.clone()).await?;
    ctx.state().agent.forget_profile(&p.id);
    let _ = ctx.app.emit("profiles-changed", ());
    ctx.say(
        format!("deleted the connection \"{}\" it had added", p.name),
        true,
    );
    Ok(Reply::Empty)
}

// ------------------------------------------------------------- sessions

async fn connect(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let (known_hosts, already, changed) = {
        let state = ctx.state();
        let inner = state.inner.lock().await;
        (
            crate::knownhosts::path_for(&inner.ssh_dir()),
            inner.sessions.contains_key(&p.id),
            inner.host_key_changes.contains_key(&p.id),
        )
    };
    if already {
        let mut v = connection_view(ctx.app, &p).await;
        v["already"] = json!(true);
        return Ok(Reply::Json(200, v));
    }
    // A connection an agent added could point anywhere: never invite the
    // user to type a password into it without checking where it goes.
    let ask_connect = match &p.added_by {
        Some(by) => format!(
            "\"{}\" was added by {by} and connects to {}@{}:{}. If that is a server you \
             trust, click Connect on it in easySSH and sign in; if not, delete it.",
            p.name, p.username, p.host, p.port
        ),
        None => format!(
            "Click Connect on \"{}\" in easySSH and sign in. Once it is connected, I can use it.",
            p.name
        ),
    };
    if p.auth == AuthMethod::Password {
        return Err(ApiError::ask(
            "needs_secret",
            "this connection logs in with a password, which agents never handle",
            ask_connect,
        ));
    }
    if let Some(info) = p
        .key_path
        .as_deref()
        .and_then(|k| crate::keys::inspect(std::path::Path::new(k)))
    {
        if info.encrypted {
            return Err(ApiError::ask(
                "needs_secret",
                "this connection's key is protected by a passphrase, which agents never handle",
                ask_connect,
            ));
        }
    }
    if changed {
        return Err(ApiError::conflict(
            "host_key_changed",
            "the server's host key has changed since it was last trusted",
        )
        .with_ask(format!(
            "Open easySSH, select \"{}\" and click Review… on the host-key warning.",
            p.name
        )));
    }
    if !crate::hostpin::is_pinned(&known_hosts, &p.host, p.port) {
        return Err(ApiError::conflict(
            "host_unknown",
            format!("{}:{} has never been connected to from this computer", p.host, p.port),
        )
        .with_ask(format!(
            "Click Connect on \"{}\" in easySSH once, so you can check and accept the server's fingerprint.",
            p.name
        )));
    }
    let opened = commands::open_session(
        ctx.app,
        &ctx.state(),
        &p.id,
        None,
        crate::ssh::HostKeyPolicy::RequireKnown,
        Some(ctx.agent.clone()),
    )
    .await;
    if let Err(e) = opened {
        let changed_now = ctx
            .state()
            .inner
            .lock()
            .await
            .host_key_changes
            .contains_key(&p.id);
        return Err(if changed_now {
            ApiError::conflict("host_key_changed", e).with_ask(format!(
                "Open easySSH, select \"{}\" and click Review… on the host-key warning.",
                p.name
            ))
        } else {
            ApiError::from(e)
        });
    }
    ctx.say(format!("connected to \"{}\"", p.name), true);
    Ok(Reply::Json(200, connection_view(ctx.app, &p).await))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Disconnect {
    #[serde(default)]
    force: bool,
}

async fn disconnect(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: Disconnect = ctx.body()?;
    let opened_by = {
        let state = ctx.state();
        let inner = state.inner.lock().await;
        match inner.sessions.get(&p.id) {
            None => return Ok(Reply::Json(200, json!({ "connected": false }))),
            Some(live) => live.opened_by.clone(),
        }
    };
    if opened_by.is_none() && !body.force {
        return Err(ApiError::conflict(
            "user_session",
            "the user opened this session (it may need their password to reopen); \
             only close it if they asked you to, by sending {\"force\": true}",
        ));
    }
    commands::disconnect(ctx.app.clone(), ctx.state(), p.id.clone()).await?;
    ctx.say(format!("disconnected \"{}\"", p.name), true);
    Ok(Reply::Json(200, json!({ "connected": false })))
}

async fn require_connected(ctx: &Ctx<'_>, p: &Profile) -> Result<()> {
    if ctx.state().inner.lock().await.sessions.contains_key(&p.id) {
        Ok(())
    } else {
        Err(ApiError::conflict(
            "not_connected",
            format!(
                "\"{}\" is not connected — POST /v1/connections/<id>/connect first",
                p.name
            ),
        ))
    }
}

async fn ssh_command(ctx: &Ctx<'_>, p: Profile) -> Result<Reply> {
    let command = commands::terminal_preview(ctx.state(), p.id.clone(), false).await?;
    Ok(Reply::Json(200, json!({ "command": command })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Run {
    command: String,
    timeout_secs: Option<u64>,
}

async fn run(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: Run = ctx.body()?;
    require_connected(ctx, &p).await?;
    if let Some(why) = guard::risky_command(&body.command) {
        return Err(ApiError::ask(
            "forbidden_for_agents",
            format!("{why}, which could lock you out of the server"),
            "If you really mean to run it, open a terminal from easySSH (the Terminal button) and run it yourself.",
        ));
    }
    if let Some(t) = body.timeout_secs {
        if !(1..=600).contains(&t) {
            return Err(ApiError::bad("timeout_secs must be between 1 and 600"));
        }
    }
    let short: String = body.command.chars().take(80).collect();
    let out = commands::run_command(
        ctx.app.clone(),
        p.id.clone(),
        body.command,
        body.timeout_secs,
    )
    .await?;
    ctx.say(format!("ran `{short}` on \"{}\"", p.name), false);
    Ok(Reply::Json(200, json!(out)))
}

async fn ls(ctx: &Ctx<'_>, p: Profile) -> Result<Reply> {
    require_connected(ctx, &p).await?;
    let dir = ctx.req.query("path").unwrap_or("~").to_string();
    let mut listing = commands::list_remote_dir(ctx.app.clone(), p.id.clone(), dir).await?;
    const MAX: usize = 10_000;
    let truncated = listing.entries.len() > MAX;
    listing.entries.truncate(MAX);
    Ok(Reply::Json(
        200,
        json!({ "path": listing.path, "entries": listing.entries, "truncated": truncated }),
    ))
}

// -------------------------------------------------------------- tunnels

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewTunnel {
    name: Option<String>,
    local_port: u16,
    remote_port: u16,
    remote_host: Option<String>,
    scheme: Option<String>,
    #[serde(default)]
    auto_start: bool,
    #[serde(default)]
    start: bool,
}

async fn create_tunnel(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: NewTunnel = ctx.body()?;
    let tunnel = Tunnel {
        id: uuid::Uuid::new_v4().to_string(),
        name: body
            .name
            .unwrap_or_else(|| format!("Port {}", body.remote_port)),
        local_port: body.local_port,
        remote_host: body.remote_host.unwrap_or_else(|| "localhost".into()),
        remote_port: body.remote_port,
        auto_start: body.auto_start,
        scheme: body.scheme.unwrap_or_else(|| "http".into()),
    };
    let mut next = p.clone();
    if next.from_config && next.config_alias.is_none() {
        next.config_alias = Some(p.name.clone());
    }
    next.tunnels.push(tunnel.clone());
    let saved = commands::save_profile(ctx.state(), next).await?;
    ctx.state().agent.note_created_tunnel(&tunnel.id);
    let _ = ctx.app.emit("profiles-changed", ());
    ctx.say(
        format!(
            "added the tunnel \"{}\" (port {}) to \"{}\"",
            tunnel.name, tunnel.local_port, saved.name
        ),
        true,
    );
    if body.start {
        require_connected(ctx, &saved).await?;
        commands::start_tunnel(
            ctx.app.clone(),
            ctx.state(),
            saved.id.clone(),
            tunnel.id.clone(),
        )
        .await?;
    }
    let view = connection_view(ctx.app, &saved).await;
    let t = view["tunnels"]
        .as_array()
        .and_then(|a| a.iter().find(|t| t["id"] == json!(tunnel.id)).cloned())
        .unwrap_or(Value::Null);
    Ok(Reply::Json(201, t))
}

fn find_tunnel<'a>(p: &'a Profile, t: &str) -> Result<&'a Tunnel> {
    p.tunnels
        .iter()
        .find(|x| x.id == t || x.name.eq_ignore_ascii_case(t))
        .ok_or_else(|| {
            ApiError::new(
                404,
                "not_found",
                format!("\"{}\" has no tunnel {t:?}", p.name),
            )
        })
}

async fn delete_tunnel(ctx: &mut Ctx<'_>, p: Profile, t: &str) -> Result<Reply> {
    let tunnel = find_tunnel(&p, t)?.clone();
    if !ctx.state().agent.created_tunnel(&tunnel.id) {
        return Err(ApiError::ask(
            "forbidden_for_agents",
            "agents may only remove tunnels they created themselves",
            format!(
                "Open easySSH, select \"{}\" and remove the tunnel \"{}\" from Web tunnels.",
                p.name, tunnel.name
            ),
        ));
    }
    if ctx.state().inner.lock().await.sessions.contains_key(&p.id) {
        let _ = commands::stop_tunnel(
            ctx.app.clone(),
            ctx.state(),
            p.id.clone(),
            tunnel.id.clone(),
        )
        .await;
    }
    let mut next = p.clone();
    next.tunnels.retain(|x| x.id != tunnel.id);
    commands::save_profile(ctx.state(), next).await?;
    ctx.state().agent.forget_tunnel(&tunnel.id);
    let _ = ctx.app.emit("profiles-changed", ());
    ctx.say(
        format!("removed the tunnel \"{}\" it had added", tunnel.name),
        true,
    );
    Ok(Reply::Empty)
}

async fn tunnel_switch(ctx: &mut Ctx<'_>, p: Profile, t: &str, action: &str) -> Result<Reply> {
    let tunnel = find_tunnel(&p, t)?.clone();
    require_connected(ctx, &p).await?;
    match action {
        "start" => {
            commands::start_tunnel(
                ctx.app.clone(),
                ctx.state(),
                p.id.clone(),
                tunnel.id.clone(),
            )
            .await?;
            ctx.say(format!("started the tunnel \"{}\"", tunnel.name), false);
        }
        "stop" => {
            commands::stop_tunnel(
                ctx.app.clone(),
                ctx.state(),
                p.id.clone(),
                tunnel.id.clone(),
            )
            .await?;
            ctx.say(format!("stopped the tunnel \"{}\"", tunnel.name), false);
        }
        _ => return Err(not_found()),
    }
    let view = connection_view(ctx.app, &p).await;
    let t = view["tunnels"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == json!(tunnel.id)).cloned())
        .unwrap_or(Value::Null);
    Ok(Reply::Json(200, t))
}

// ------------------------------------------------------------ transfers

/// Everything an agent may not send, share or write into: the folders from
/// `guard::protected_dirs`, every `.ssh` location the user added, and every
/// key file a connection uses, wherever it lives.
async fn protected(ctx: &Ctx<'_>) -> Vec<PathBuf> {
    let state = ctx.state();
    let inner = state.inner.lock().await;
    let mut out = guard::protected_dirs(&inner.ssh_dir());
    out.extend(inner.settings.extra_ssh_dirs.iter().map(PathBuf::from));
    out.extend(
        inner
            .profiles
            .iter()
            .filter_map(|p| p.key_path.as_deref())
            .map(PathBuf::from),
    );
    out
}

fn ssh_folder_refusal(what: &str) -> ApiError {
    ApiError::ask(
        "forbidden_for_agents",
        format!("{what}: keys and credentials never move through an agent"),
        "If you really mean to move these files, use the Files card in easySSH yourself.",
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Send {
    local_path: String,
    remote_dir: Option<String>,
    compress: Option<transfer::ArchiveFormat>,
    #[serde(default)]
    overwrite: bool,
}

async fn send(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: Send = ctx.body()?;
    require_connected(ctx, &p).await?;
    let local = guard::local_path(&body.local_path).map_err(ApiError::bad)?;
    let local = guard::readable(&local, &protected(ctx).await)
        .and_then(|l| guard::scan_tree(&l).map(|_| l))
        .map_err(|e| ssh_folder_refusal(&e))?;
    let remote_dir = body.remote_dir.unwrap_or_else(|| "~".into());
    if guard::remote_touches_ssh(&remote_dir) {
        return Err(ssh_folder_refusal("that destination is a .ssh folder"));
    }
    if guard::remote_climbs(&remote_dir) {
        return Err(ApiError::bad(
            "give the destination without '..' — e.g. ~/deploy or /srv/app",
        ));
    }
    let req = transfers::SendRequest {
        local_path: local.clone(),
        remote_dir: remote_dir.clone(),
        opts: transfer::SendOptions {
            compress: body.compress,
            refuse_ssh_dir: true,
            replace_archive: body.overwrite,
        },
    };
    let view = transfers::start_send(ctx.app, &p.id, req, Some(ctx.agent.clone()))
        .await
        .map_err(|e| {
            if e.contains("already running") {
                ApiError::conflict("busy", e)
            } else {
                ApiError::from(e)
            }
        })?;
    ctx.say(
        format!(
            "started sending {} to {remote_dir} on \"{}\"",
            view.name, p.name
        ),
        false,
    );
    Ok(Reply::Json(202, json!(view)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fetch {
    remote_path: String,
    local_dir: Option<String>,
}

async fn fetch(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: Fetch = ctx.body()?;
    require_connected(ctx, &p).await?;
    if transfer::expected_name(&body.remote_path).is_none() {
        return Err(ApiError::bad(
            "name a specific file or folder to fetch (not ~, ., .. or /) — e.g. ~/logs or /var/log/app.log",
        ));
    }
    if guard::remote_touches_ssh(&body.remote_path) {
        return Err(ssh_folder_refusal("that is a .ssh folder on the server"));
    }
    if guard::remote_climbs(&body.remote_path) {
        return Err(ApiError::bad("give the path without '..'"));
    }
    let dir = match body.local_dir.as_deref() {
        Some(d) => guard::local_path(d).map_err(ApiError::bad)?,
        None => commands::receive_dir()
            .ok_or_else(|| ApiError::bad("there is no Downloads folder; give local_dir"))?,
    };
    let dir = guard::writable(&dir, &protected(ctx).await).map_err(|e| ssh_folder_refusal(&e))?;
    let req = transfers::FetchRequest {
        remote_path: body.remote_path.clone(),
        local_dir: dir.clone(),
        // Agents never replace something already on the user's disk.
        opts: transfer::FetchOptions {
            replace_existing: false,
        },
    };
    let view = transfers::start_fetch(ctx.app, &p.id, req, Some(ctx.agent.clone()))
        .await
        .map_err(|e| {
            if e.contains("already running") {
                ApiError::conflict("busy", e)
            } else {
                ApiError::from(e)
            }
        })?;
    ctx.say(
        format!(
            "started fetching {} from \"{}\" into {}",
            body.remote_path,
            p.name,
            dir.display()
        ),
        false,
    );
    Ok(Reply::Json(202, json!(view)))
}

async fn transfer_status(ctx: &Ctx<'_>, id: &str) -> Result<Reply> {
    let wait = match ctx.req.query("wait") {
        Some(w) => w
            .parse::<u64>()
            .ok()
            .filter(|w| *w <= 60)
            .ok_or_else(|| ApiError::bad("wait is a number of seconds from 0 to 60"))?,
        None => 0,
    };
    let registry = &ctx.state().transfers;
    let view = if wait > 0 {
        registry
            .wait(id, std::time::Duration::from_secs(wait))
            .await
    } else {
        registry.get(id)
    };
    view.map(|v| Reply::Json(200, json!(v)))
        .ok_or_else(|| ApiError::new(404, "not_found", "no transfer has that id"))
}

// ---------------------------------------------------------------- share

async fn share_status(ctx: &Ctx<'_>, p: Profile) -> Result<Reply> {
    Ok(Reply::Json(
        200,
        json!(commands::publish_status(ctx.state(), p.id.clone()).await?),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    local_path: String,
}

async fn share(ctx: &mut Ctx<'_>, p: Profile) -> Result<Reply> {
    let body: Share = ctx.body()?;
    require_connected(ctx, &p).await?;
    let local = guard::local_path(&body.local_path).map_err(ApiError::bad)?;
    let local = guard::readable(&local, &protected(ctx).await)
        .and_then(|l| guard::scan_tree(&l).map(|_| l))
        .map_err(|e| ssh_folder_refusal(&e))?;
    let status = commands::publish_choose(
        ctx.app.clone(),
        ctx.state(),
        p.id.clone(),
        local.display().to_string(),
    )
    .await?;
    ctx.say(
        format!("shared {} with \"{}\" by link", status.name, p.name),
        true,
    );
    Ok(Reply::Json(200, json!(status)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Serving {
    on: bool,
}

async fn share_action(ctx: &mut Ctx<'_>, p: Profile, action: &str) -> Result<Reply> {
    require_connected(ctx, &p).await?;
    match action {
        "serving" => {
            let body: Serving = ctx.body()?;
            let s = commands::publish_serving(ctx.app.clone(), ctx.state(), p.id.clone(), body.on)
                .await?;
            ctx.say(
                format!(
                    "switched the link for \"{}\" {}",
                    p.name,
                    if body.on { "on" } else { "off" }
                ),
                false,
            );
            Ok(Reply::Json(200, json!(s)))
        }
        "new-link" => {
            let s = commands::publish_new_link(ctx.app.clone(), ctx.state(), p.id.clone()).await?;
            ctx.say(format!("issued a new link for \"{}\"", p.name), false);
            Ok(Reply::Json(200, json!(s)))
        }
        "stop" => {
            commands::publish_clear(ctx.app.clone(), ctx.state(), p.id.clone()).await?;
            ctx.say(format!("stopped sharing on \"{}\"", p.name), true);
            Ok(Reply::Empty)
        }
        _ => Err(not_found()),
    }
}

// ----------------------------------------------------------------- keys

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewKey {
    name: String,
    algorithm: Option<String>,
    comment: Option<String>,
    passphrase: Option<Value>,
}

async fn generate_key(ctx: &mut Ctx<'_>) -> Result<Reply> {
    let body: NewKey = ctx.body()?;
    if body.passphrase.is_some() {
        return Err(ApiError::bad(
            "agents make keys without a passphrase — a passphrase is the user's to choose and keep",
        )
        .with_ask("To protect a key with a passphrase, generate it yourself: easySSH → the key button at the bottom of the sidebar → Generate…"));
    }
    let comment = body
        .comment
        .unwrap_or_else(|| format!("{}@easySSH", crate::ezconfig::local_user()));
    let key = commands::generate_key(
        ctx.state(),
        body.name,
        body.algorithm.unwrap_or_else(|| "ed25519".into()),
        comment,
        None,
    )
    .await
    .map_err(|e| {
        if e.contains("already exists") {
            ApiError::ask(
                "forbidden_for_agents",
                format!("{e}; easySSH never replaces a key for an agent"),
                "Pick another name for the new key, or remove the old one yourself (easySSH → SSH keys → Show in folder).",
            )
        } else {
            ApiError::from(e)
        }
    })?;
    let _ = ctx.app.emit("keys-changed", ());
    ctx.say(format!("generated the key {}", key.name), true);
    Ok(Reply::Json(201, json!(key)))
}

async fn public_key(ctx: &Ctx<'_>) -> Result<Reply> {
    let path = ctx
        .req
        .query("path")
        .ok_or_else(|| ApiError::bad("give ?path= with a path from GET /v1/keys"))?;
    let path = require_listed_key(ctx, path).await?;
    let text = commands::public_key_text(path).await?;
    Ok(Reply::Json(200, json!({ "public_key": text })))
}

// ------------------------------------------------------------- settings

async fn settings(ctx: &Ctx<'_>) -> Result<Reply> {
    let state = ctx.state();
    let inner = state.inner.lock().await;
    Ok(Reply::Json(
        200,
        json!({
            "show_config_hosts": inner.settings.show_config_hosts,
            "auto_restore_tunnels": inner.settings.auto_restore_tunnels,
            "terminal": inner.settings.terminal,
            "ssh_dir": inner.ssh_dir().display().to_string(),
        }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PatchSettings {
    show_config_hosts: Option<bool>,
    auto_restore_tunnels: Option<bool>,
}

async fn patch_settings(ctx: &mut Ctx<'_>) -> Result<Reply> {
    let body: PatchSettings = ctx.body()?;
    let mut changed = Vec::new();
    if let Some(v) = body.show_config_hosts {
        commands::set_show_config_hosts(ctx.app.clone(), ctx.state(), v).await?;
        changed.push(format!(
            "show config hosts {}",
            if v { "on" } else { "off" }
        ));
    }
    if let Some(v) = body.auto_restore_tunnels {
        commands::set_auto_restore_tunnels(ctx.state(), v).await?;
        changed.push(format!(
            "rebuild tunnels automatically {}",
            if v { "on" } else { "off" }
        ));
    }
    let _ = ctx.app.emit("settings-changed", ());
    ctx.say(format!("changed settings: {}", changed.join(", ")), true);
    settings(ctx).await
}
