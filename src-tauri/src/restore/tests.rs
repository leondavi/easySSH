//! Tests for session and tunnel restoring, driven through Tauri's mock
//! runtime against the in-process test server.

use super::*;
use crate::model::{AuthMethod, Profile, RestoreState};
use crate::state::LiveSession;
use crate::testserver as harness;
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime};
use tokio::io::AsyncReadExt;

/// A connection whose session runs through a proxy the test can blackhole,
/// while the profile itself points straight at the server — so once the
/// proxied route is dead, a reconnect has somewhere real to go.
struct Rig {
    app: tauri::App<MockRuntime>,
    net: harness::Cuttable,
    local: u16,
}

const PID: &str = "p1";
const TID: &str = "t1";

async fn rig(tag: &str) -> Rig {
    let net = harness::start_cuttable().await;
    let dir = std::env::temp_dir().join(format!("easyssh-restore-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let kh = knownhosts::path_for(&dir);

    // Record the server under the address the profile uses, as the user's
    // own first connect would have. The unattended reconnect refuses
    // anything it does not already know.
    let first = ssh::connect_password(
        "127.0.0.1",
        net.upstream,
        "someone",
        harness::password(),
        &kh,
    )
    .await
    .expect("learn the host key");
    ssh::disconnect(&first.handle).await;

    let local = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let tunnel = Tunnel {
        id: TID.into(),
        name: "Web".into(),
        local_port: local,
        remote_host: "10.0.0.9".into(),
        remote_port: 8443,
        auto_start: true,
        scheme: "http".into(),
    };
    let profile = Profile {
        id: PID.into(),
        name: "Box".into(),
        host: "127.0.0.1".into(),
        port: net.upstream,
        username: "someone".into(),
        auth: AuthMethod::Password,
        key_path: None,
        tunnels: vec![tunnel.clone()],
        last_connected: None,
        color: None,
        key_installed: false,
        from_config: false,
        config_alias: None,
        customized: true,
        group: None,
        added_by: None,
    };

    // The live session goes through the proxy.
    let session = ssh::connect_password("127.0.0.1", net.port, "someone", harness::password(), &kh)
        .await
        .expect("connect through the proxy");

    let app = mock_builder()
        .manage(AppState::default())
        .build(mock_context(noop_assets()))
        .expect("mock app");
    let handle = app.handle().clone();

    let mut live = LiveSession::new(session, "test".into(), Some(harness::password().into()));
    let running = spawn(
        &handle,
        live.session.handle.clone(),
        live.tunnel_errors.clone(),
        tunnel,
        None,
    )
    .await
    .expect("start the forward");
    live.tunnels.insert(TID.into(), running);
    live.desired.insert(TID.into());

    {
        let state = handle.state::<AppState>();
        let mut inner = state.inner.lock().await;
        inner.settings.ssh_dir = Some(dir.display().to_string());
        inner.profiles.push(profile);
        inner.sessions.insert(PID.into(), live);
    }

    Rig { app, net, local }
}

/// Read the first line a connection through the forward gets back, or
/// `None` if nothing arrives — a forward that is silently dead.
async fn through(local: u16) -> Option<String> {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", local))
        .await
        .ok()?;
    let mut buf = vec![0u8; 64];
    match tokio::time::timeout(Duration::from_millis(1500), c.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => Some(String::from_utf8_lossy(&buf[..n]).trim().to_string()),
        _ => None,
    }
}

async fn restore_of(app: &tauri::App<MockRuntime>) -> (RestoreState, u32, bool) {
    let state = app.state::<AppState>();
    let inner = state.inner.lock().await;
    let live = inner.sessions.get(PID).expect("session");
    let r = live.restores.get(TID).cloned().unwrap_or_default();
    (r.state(), r.count, live.degraded)
}

/// The whole fix, end to end: a forward whose session silently died is
/// noticed, the session is rebuilt, and the same local port carries traffic
/// again — with the restore lamp turned yellow to say so.
#[tokio::test]
async fn a_silently_dead_forward_is_rebuilt_and_works_again() {
    let rig = rig("rebuild").await;
    assert_eq!(
        through(rig.local).await.as_deref(),
        Some("target=10.0.0.9:8443")
    );
    assert_eq!(
        restore_of(&rig.app).await.0,
        RestoreState::Never,
        "green to begin with"
    );

    rig.net.blackhole();
    assert_eq!(
        through(rig.local).await,
        None,
        "the forward should be dead now"
    );

    let swept = sweep_now(rig.app.handle(), PID).await;
    assert_eq!(swept.sessions_rebuilt, 1, "{swept:?}");

    assert_eq!(
        through(rig.local).await.as_deref(),
        Some("target=10.0.0.9:8443"),
        "the rebuilt forward does not carry traffic"
    );
    let (state, count, degraded) = restore_of(&rig.app).await;
    assert_eq!(state, RestoreState::Restored, "the lamp should be yellow");
    assert_eq!(count, 1);
    assert!(!degraded);
}

/// A published link is part of the connection, so it has to survive the
/// connection being rebuilt: the file is still fetchable afterwards.
#[tokio::test]
async fn a_published_link_survives_the_session_being_rebuilt() {
    use tokio::io::AsyncWriteExt;

    let rig = rig("publish").await;
    let file = std::env::temp_dir().join(format!("easyssh-pub-{}.txt", std::process::id()));
    std::fs::write(&file, "still here").unwrap();
    let shared = Arc::new(crate::publish::Shared::new(&file).unwrap());
    let old_url = shared.url_path();
    let old_port = {
        let state = rig.app.state::<AppState>();
        let mut inner = state.inner.lock().await;
        let live = inner.sessions.get_mut(PID).unwrap();
        *live.session.publish.write().unwrap() = Some(shared.clone());
        let port = live
            .session
            .handle
            .tcpip_forward("127.0.0.1", 0)
            .await
            .unwrap();
        live.publication = Some(crate::publish::Publication {
            shared: shared.clone(),
            remote_port: Some(port),
            rotator: None,
        });
        port
    };

    rig.net.blackhole();
    let swept = sweep_now(rig.app.handle(), PID).await;
    assert_eq!(swept.sessions_rebuilt, 1, "{swept:?}");

    let port = {
        let state = rig.app.state::<AppState>();
        let inner = state.inner.lock().await;
        inner.sessions[PID]
            .publication
            .as_ref()
            .and_then(|p| p.remote_port)
            .expect("the link should be served again after the rebuild")
    };
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
        .await
        .unwrap();
    c.write_all(format!("GET {} HTTP/1.1\r\n\r\n", shared.url_path()).as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
        .await
        .expect("no answer")
        .unwrap();
    assert!(String::from_utf8_lossy(&out).ends_with("still here"));

    // Found in review: on a new port the old URL must stop working, since
    // whoever takes the old port next could collect it. On the same port
    // nothing changed and links already handed out keep working.
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
        .await
        .unwrap();
    c.write_all(format!("GET {old_url} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out))
        .await
        .expect("no answer")
        .unwrap();
    let old_answer = String::from_utf8_lossy(&out);
    if port != old_port {
        assert!(old_answer.starts_with("HTTP/1.1 404"), "{old_answer}");
    } else {
        assert!(old_answer.ends_with("still here"), "{old_answer}");
    }
}

/// Reviewer finding: a rebuild that failed during a network blip left the
/// session "dropped" and every tunnel red for good, even after the original
/// session turned out to have survived. A healthy probe must clear that.
#[tokio::test]
async fn marks_left_by_a_failed_rebuild_clear_once_the_session_answers() {
    let rig = rig("recover").await;
    {
        let state = rig.app.state::<AppState>();
        let mut inner = state.inner.lock().await;
        let live = inner.sessions.get_mut(PID).unwrap();
        live.degraded = true;
        live.restore_failures = 3;
        live.next_restore = Some(Instant::now() + Duration::from_secs(600));
        live.record_restore_failed(TID, "the connection dropped and could not be rebuilt");
    }
    assert_eq!(restore_of(&rig.app).await.0, RestoreState::Failed);

    sweep_now(rig.app.handle(), PID).await;

    let (state, _, degraded) = restore_of(&rig.app).await;
    assert_eq!(
        state,
        RestoreState::Never,
        "a forward that never needed rebuilding is green"
    );
    assert!(
        !degraded,
        "the session is fine and must not read as dropped"
    );
    let state = rig.app.state::<AppState>();
    let inner = state.inner.lock().await;
    let live = inner.sessions.get(PID).unwrap();
    assert_eq!(live.restore_failures, 0, "the backoff was not reset");
    assert!(live.next_restore.is_none());
}

/// A forward the user switched off is not the supervisor's to bring back.
#[tokio::test]
async fn a_forward_the_user_switched_off_stays_off() {
    let rig = rig("off").await;
    {
        let state = rig.app.state::<AppState>();
        let mut inner = state.inner.lock().await;
        let live = inner.sessions.get_mut(PID).unwrap();
        live.tunnels.remove(TID).unwrap().stop();
        live.desired.remove(TID);
    }
    rig.net.blackhole();
    sweep_now(rig.app.handle(), PID).await;

    assert_eq!(
        through(rig.local).await,
        None,
        "the forward came back on its own"
    );
    let state = rig.app.state::<AppState>();
    let inner = state.inner.lock().await;
    assert!(!inner.sessions.get(PID).unwrap().tunnels.contains_key(TID));
}

/// Reviewer finding: an unattended reconnect must not learn a host key,
/// and so must not hand the stored password to a host nobody has seen.
#[tokio::test]
async fn an_unattended_reconnect_refuses_an_unknown_host() {
    let rig = rig("unknown").await;
    {
        // Forget the host, as a rotated or edited known_hosts would.
        let state = rig.app.state::<AppState>();
        let inner = state.inner.lock().await;
        std::fs::write(knownhosts::path_for(&inner.ssh_dir()), "").unwrap();
    }
    rig.net.blackhole();
    sweep_now(rig.app.handle(), PID).await;

    let (state, _, degraded) = restore_of(&rig.app).await;
    assert_eq!(state, RestoreState::Failed, "the lamp should be red");
    assert!(degraded);
    let state = rig.app.state::<AppState>();
    let inner = state.inner.lock().await;
    let kh = std::fs::read_to_string(knownhosts::path_for(&inner.ssh_dir())).unwrap();
    assert!(
        kh.trim().is_empty(),
        "the reconnect recorded a host key nobody approved"
    );
}

#[test]
fn backoff_grows_and_is_capped() {
    assert!(backoff(2) > backoff(1));
    assert!(backoff(3) > backoff(2));
    // Capped, so a host that comes back is picked up within minutes rather
    // than never.
    assert_eq!(backoff(9), backoff(4));
    assert!(backoff(9) <= Duration::from_secs(600));
}
/// The bug behind "Channel send error" in the file browser: the session
/// died, nothing had noticed, and the transfer was handed the dead handle.
/// A file action must reopen the session and then work — even for a
/// connection with no forwards, which the sweep never looks at.
#[tokio::test]
async fn a_file_action_reopens_a_dead_session() {
    let rig = rig("files").await;
    {
        let state = rig.app.state::<AppState>();
        let mut inner = state.inner.lock().await;
        let live = inner.sessions.get_mut(PID).unwrap();
        live.desired.clear();
        // A failed timer rebuild must not make the user wait out its backoff.
        live.next_restore = Some(Instant::now() + Duration::from_secs(300));
    }
    let before = usable_handle(rig.app.handle(), PID).await.expect("alive");

    // Past the window in which the last check vouches for the session,
    // as it is when the user comes back to a laptop that slept.
    expire_proof(&rig).await;
    rig.net.cut();
    let after = usable_handle(rig.app.handle(), PID)
        .await
        .expect("the session should have been reopened");
    assert!(!Arc::ptr_eq(&before, &after), "the dead handle came back");
    let out = ssh::exec(&after, "echo hi").await.expect("a channel opens");
    assert!(out.stdout.contains("echo hi"), "{}", out.stdout);
}

/// Backdate the session's last health check past `PROVEN_FOR`.
async fn expire_proof(rig: &Rig) {
    let state = rig.app.state::<AppState>();
    let inner = state.inner.lock().await;
    let live = inner.sessions.get(PID).unwrap();
    *live.session.proven_at.lock().unwrap() = Instant::now() - PROVEN_FOR * 2;
}

/// A burst of file actions shares one health check: inside `PROVEN_FOR`
/// the handle is handed straight back, without a channel round trip.
#[tokio::test]
async fn a_recent_check_vouches_for_the_next_file_action() {
    let rig = rig("vouch").await;
    usable_handle(rig.app.handle(), PID).await.expect("alive");
    // Silent but not closed: a fresh check would now wait out its full
    // timeout, so returning at once proves no check ran.
    rig.net.blackhole();
    let started = Instant::now();
    usable_handle(rig.app.handle(), PID)
        .await
        .expect("vouched for");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_file_action_without_a_session_asks_to_connect() {
    let app = mock_builder()
        .manage(AppState::default())
        .build(mock_context(noop_assets()))
        .expect("mock app");
    let Err(err) = usable_handle(app.handle(), "nobody").await else {
        panic!("there is no session to use");
    };
    assert_eq!(err, "connect to the host first");
}
