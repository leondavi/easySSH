//! The transfers in flight, shared by the window and the agent API.
//!
//! `transfer` does the work of one send or fetch; this module keeps track of
//! them: what each one is doing, how fast and how long it has left, and the
//! [`Control`] that stops it. Both the UI and an agent start transfers through
//! [`start_send`] and [`start_fetch`], which return at once — a long transfer
//! never holds an IPC call or an HTTP request open — and report through the
//! `transfer-progress` and `transfer-finished` events, so a transfer an agent
//! started shows in the Files card exactly like one the user started.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tokio::sync::Notify;

use crate::state::AppState;
use crate::transfer::{self, ArchiveFormat, Control, Outcome, Progress};

/// How many finished transfers are remembered, for the API's listing and for
/// the window to catch up on after it reloads.
const HISTORY: usize = 20;

/// Most progress events per transfer per second. A large folder moves in
/// thousands of chunks, and an event per chunk would only flood the page with
/// repaints nobody can see.
const EMIT_EVERY: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Send,
    Receive,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TransferState {
    Running,
    Finished,
    Failed,
    Cancelled,
}

/// Everything the window and the API show about one transfer.
#[derive(Clone, Debug, Serialize)]
pub struct TransferView {
    pub id: String,
    pub profile_id: String,
    pub direction: Direction,
    /// The agent that started it, as it named itself; `None` for the user.
    pub agent: Option<String>,
    /// The item's name.
    pub name: String,
    pub from: String,
    pub to: String,
    pub compress: Option<ArchiveFormat>,
    pub state: TransferState,
    /// `starting`, `packing`, `sending`, `finishing`, `receiving`, `unpacking`.
    pub phase: &'static str,
    pub done: u64,
    pub total: Option<u64>,
    pub estimated: bool,
    /// Bytes a second over the current phase.
    pub rate: Option<f64>,
    /// Seconds left in the current phase, when that can be told.
    pub eta_secs: Option<u64>,
    /// False once it has committed: from then on it finishes regardless.
    pub cancellable: bool,
    /// A stop has been asked for and is being carried out.
    pub stopping: bool,
    pub started_at: u64,
    pub finished_at: Option<u64>,
    pub outcome: Option<Outcome>,
    pub error: Option<String>,
}

/// A smoothed transfer rate for one phase.
///
/// Seeded with the phase's average so far at the first sample — an
/// exponential average started from zero reads far too slow for its first
/// few seconds, and the time left far too long — then smoothed over about
/// three seconds so a burst or a stall does not swing the estimate wildly.
#[derive(Debug, Default)]
struct RateMeter {
    phase: &'static str,
    started: Option<(Instant, u64)>,
    last: Option<(Instant, u64)>,
    rate: Option<f64>,
}

impl RateMeter {
    const TAU: f64 = 3.0;
    /// How long a phase runs before the time left is worth showing.
    const SETTLE: Duration = Duration::from_millis(1500);

    fn sample(&mut self, phase: &'static str, done: u64, now: Instant) {
        if self.phase != phase || self.started.is_none() {
            *self = Self {
                phase,
                started: Some((now, done)),
                last: Some((now, done)),
                rate: None,
            };
            return;
        }
        let Some((t0, d0)) = self.last else { return };
        let dt = now.saturating_duration_since(t0).as_secs_f64();
        if dt < 0.05 {
            return;
        }
        let inst = done.saturating_sub(d0) as f64 / dt;
        self.rate = Some(match self.rate {
            None => {
                let (ts, ds) = self.started.unwrap_or((t0, d0));
                let elapsed = now.saturating_duration_since(ts).as_secs_f64().max(dt);
                done.saturating_sub(ds) as f64 / elapsed
            }
            Some(r) => r + (1.0 - (-dt / Self::TAU).exp()) * (inst - r),
        });
        self.last = Some((now, done));
    }

    fn eta(&self, done: u64, total: Option<u64>, now: Instant) -> Option<u64> {
        let (started, _) = self.started?;
        if now.saturating_duration_since(started) < Self::SETTLE {
            return None;
        }
        let rate = self.rate.filter(|r| *r > 0.0)?;
        let left = total?.saturating_sub(done) as f64;
        Some((left / rate).ceil() as u64)
    }
}

struct Entry {
    view: TransferView,
    control: Arc<Control>,
    meter: RateMeter,
    last_emit: Option<Instant>,
}

#[derive(Default)]
struct Reg {
    live: HashMap<String, Entry>,
    history: VecDeque<TransferView>,
}

/// The transfers in flight and the last few finished. A std mutex, never held
/// across an `.await`.
#[derive(Default)]
pub struct Registry {
    inner: Mutex<Reg>,
    finished: Notify,
}

impl Registry {
    fn lock(&self) -> std::sync::MutexGuard<'_, Reg> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Claim the slot for a transfer, refusing a second send (or fetch) on a
    /// connection that already has one running. A send and a fetch may run
    /// side by side: they use separate channels.
    #[allow(clippy::too_many_arguments)]
    fn reserve(
        &self,
        profile_id: &str,
        direction: Direction,
        agent: Option<String>,
        name: String,
        from: String,
        to: String,
        compress: Option<ArchiveFormat>,
    ) -> Result<(TransferView, Arc<Control>), String> {
        let mut reg = self.lock();
        if let Some(busy) = reg
            .live
            .values()
            .find(|e| e.view.profile_id == profile_id && e.view.direction == direction)
        {
            return Err(format!(
                "{} {} is already running on this connection; wait for it or stop it first",
                match direction {
                    Direction::Send => "sending",
                    Direction::Receive => "fetching",
                },
                busy.view.name
            ));
        }
        let view = TransferView {
            id: uuid::Uuid::new_v4().simple().to_string(),
            profile_id: profile_id.to_string(),
            direction,
            agent,
            name,
            from,
            to,
            compress,
            state: TransferState::Running,
            phase: "starting",
            done: 0,
            total: None,
            estimated: false,
            rate: None,
            eta_secs: None,
            cancellable: true,
            stopping: false,
            started_at: crate::store::now(),
            finished_at: None,
            outcome: None,
            error: None,
        };
        let control = Control::new();
        reg.live.insert(
            view.id.clone(),
            Entry {
                view: view.clone(),
                control: control.clone(),
                meter: RateMeter::default(),
                last_emit: None,
            },
        );
        Ok((view, control))
    }

    /// Record progress. Returns the view when it is time to tell the window:
    /// at most ten times a second, and always on a change of phase.
    fn update(&self, id: &str, p: &Progress) -> Option<TransferView> {
        let now = Instant::now();
        let mut reg = self.lock();
        let entry = reg.live.get_mut(id)?;
        let phase_changed = entry.view.phase != p.phase;
        entry.meter.sample(p.phase, p.done, now);
        let v = &mut entry.view;
        v.phase = p.phase;
        v.done = p.done;
        v.total = p.total;
        v.estimated = p.estimated;
        v.rate = entry.meter.rate;
        // An estimate that has been overtaken is clamped below 100%; the rate
        // measured against it means nothing, so stop promising a time.
        let overtaken = p.estimated
            && p.total
                .is_some_and(|t| p.done.saturating_mul(100) >= t.saturating_mul(99));
        v.eta_secs = if overtaken {
            None
        } else {
            entry.meter.eta(p.done, p.total, now)
        };
        v.cancellable = !entry.control.is_committed();
        let due = phase_changed || entry.last_emit.is_none_or(|t| now - t >= EMIT_EVERY);
        if !due {
            return None;
        }
        entry.last_emit = Some(now);
        Some(entry.view.clone())
    }

    /// Close a transfer's record with its result.
    fn finish(&self, id: &str, result: Result<Outcome, anyhow::Error>) -> Option<TransferView> {
        let view = {
            let mut reg = self.lock();
            let mut entry = reg.live.remove(id)?;
            let v = &mut entry.view;
            v.finished_at = Some(crate::store::now());
            v.cancellable = false;
            v.stopping = false;
            v.eta_secs = None;
            match result {
                Ok(outcome) => {
                    v.state = TransferState::Finished;
                    v.outcome = Some(outcome);
                }
                Err(e) if transfer::is_cancelled(&e) => v.state = TransferState::Cancelled,
                Err(e) => {
                    v.state = TransferState::Failed;
                    v.error = Some(format!("{e:#}"));
                }
            }
            let view = entry.view;
            reg.history.push_front(view.clone());
            reg.history.truncate(HISTORY);
            view
        };
        self.finished.notify_waiters();
        Some(view)
    }

    /// Ask a transfer to stop. Refused once it has committed.
    pub fn stop(&self, id: &str) -> Result<TransferView, String> {
        let mut reg = self.lock();
        let Some(entry) = reg.live.get_mut(id) else {
            return Err(if reg.history.iter().any(|v| v.id == id) {
                "that transfer has already finished".into()
            } else {
                "no transfer has that id".into()
            });
        };
        if !entry.control.request_stop() {
            return Err(
                "it is finishing on the far side and can't be stopped now; it will be done in a moment"
                    .into(),
            );
        }
        entry.view.stopping = true;
        Ok(entry.view.clone())
    }

    /// Stop every transfer on a connection that is being closed. Returns the
    /// ones now stopping, for the window.
    pub fn cancel_profile(&self, profile_id: &str) -> Vec<TransferView> {
        let mut out = Vec::new();
        for e in self
            .lock()
            .live
            .values_mut()
            .filter(|e| e.view.profile_id == profile_id)
        {
            if e.control.request_stop() {
                e.view.stopping = true;
                out.push(e.view.clone());
            }
        }
        out
    }

    /// Running transfers first, then the finished ones, newest first.
    pub fn list(&self) -> Vec<TransferView> {
        let reg = self.lock();
        let mut live: Vec<TransferView> = reg.live.values().map(|e| e.view.clone()).collect();
        live.sort_by_key(|v| std::cmp::Reverse(v.started_at));
        live.extend(reg.history.iter().cloned());
        live
    }

    pub fn get(&self, id: &str) -> Option<TransferView> {
        let reg = self.lock();
        reg.live
            .get(id)
            .map(|e| e.view.clone())
            .or_else(|| reg.history.iter().find(|v| v.id == id).cloned())
    }

    /// The transfers running on one connection.
    pub fn running_for(&self, profile_id: &str) -> Vec<TransferView> {
        self.lock()
            .live
            .values()
            .filter(|e| e.view.profile_id == profile_id)
            .map(|e| e.view.clone())
            .collect()
    }

    /// Wait until a transfer is no longer running, or `timeout` passes, and
    /// return how it stands. For the API's long poll.
    pub async fn wait(&self, id: &str, timeout: Duration) -> Option<TransferView> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            // Registered before looking, so a finish in between is not missed.
            let notified = self.finished.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let view = self.get(id)?;
            if view.state != TransferState::Running {
                return Some(view);
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return self.get(id);
            }
        }
    }
}

/// A send to start.
pub struct SendRequest {
    pub local_path: PathBuf,
    pub remote_dir: String,
    pub opts: transfer::SendOptions,
}

/// A fetch to start.
pub struct FetchRequest {
    pub remote_path: String,
    pub local_dir: PathBuf,
    pub opts: transfer::FetchOptions,
}

async fn require_session<R: Runtime>(app: &AppHandle<R>, profile_id: &str) -> Result<(), String> {
    let state = app.state::<AppState>();
    let inner = state.inner.lock().await;
    if inner.profile(profile_id).is_none() {
        return Err("that connection no longer exists".into());
    }
    if !inner.sessions.contains_key(profile_id) {
        return Err("connect to the host first".into());
    }
    Ok(())
}

fn emit_view<R: Runtime>(app: &AppHandle<R>, event: &str, view: &TransferView) {
    let _ = app.emit(event, view);
}

/// Start sending a local file or folder. Returns as soon as it has started.
pub async fn start_send<R: Runtime>(
    app: &AppHandle<R>,
    profile_id: &str,
    req: SendRequest,
    agent: Option<String>,
) -> Result<TransferView, String> {
    let meta = std::fs::metadata(&req.local_path)
        .map_err(|e| format!("{}: {e}", req.local_path.display()))?;
    if !meta.is_file() && !meta.is_dir() {
        return Err(format!(
            "{} is neither a file nor a folder",
            req.local_path.display()
        ));
    }
    let name = transfer::leaf_name(&req.local_path).map_err(|e| e.to_string())?;
    let remote_dir = match req.remote_dir.trim() {
        "" => "~".to_string(),
        d => d.to_string(),
    };
    require_session(app, profile_id).await?;

    let state = app.state::<AppState>();
    let (view, control) = state.transfers.reserve(
        profile_id,
        Direction::Send,
        agent,
        name,
        req.local_path.display().to_string(),
        remote_dir.clone(),
        req.opts.compress,
    )?;
    emit_view(app, "transfer-progress", &view);

    let (app2, id, profile_id) = (app.clone(), view.id.clone(), profile_id.to_string());
    tauri::async_runtime::spawn(async move {
        let progress = |p: Progress| {
            if let Some(v) = app2.state::<AppState>().transfers.update(&id, &p) {
                emit_view(&app2, "transfer-progress", &v);
            }
        };
        let result = async {
            let handle = crate::restore::usable_handle(&app2, &profile_id)
                .await
                .map_err(anyhow::Error::msg)?;
            transfer::send(
                &handle,
                &req.local_path,
                &remote_dir,
                &req.opts,
                progress,
                &control,
            )
            .await
        }
        .await;
        if let Some(v) = app2.state::<AppState>().transfers.finish(&id, result) {
            emit_view(&app2, "transfer-finished", &v);
        }
    });
    Ok(view)
}

/// Start fetching a remote file or folder. Returns as soon as it has started.
pub async fn start_fetch<R: Runtime>(
    app: &AppHandle<R>,
    profile_id: &str,
    req: FetchRequest,
    agent: Option<String>,
) -> Result<TransferView, String> {
    let remote = req.remote_path.trim().to_string();
    if remote.is_empty() {
        return Err("say which file or folder on the server to fetch".into());
    }
    if req.local_dir.as_os_str().is_empty() {
        return Err("choose a folder on this computer to save into".into());
    }
    if req.local_dir.exists() && !req.local_dir.is_dir() {
        return Err(format!("{} is not a folder", req.local_dir.display()));
    }
    let name = transfer::expected_name(&remote).unwrap_or_else(|| remote.clone());
    require_session(app, profile_id).await?;

    let state = app.state::<AppState>();
    let (view, control) = state.transfers.reserve(
        profile_id,
        Direction::Receive,
        agent,
        name,
        remote.clone(),
        req.local_dir.display().to_string(),
        None,
    )?;
    emit_view(app, "transfer-progress", &view);

    let (app2, id, profile_id) = (app.clone(), view.id.clone(), profile_id.to_string());
    tauri::async_runtime::spawn(async move {
        let progress = |p: Progress| {
            if let Some(v) = app2.state::<AppState>().transfers.update(&id, &p) {
                emit_view(&app2, "transfer-progress", &v);
            }
        };
        let result = async {
            let handle = crate::restore::usable_handle(&app2, &profile_id)
                .await
                .map_err(anyhow::Error::msg)?;
            transfer::receive(
                &handle,
                &remote,
                &req.local_dir,
                &req.opts,
                progress,
                &control,
            )
            .await
        }
        .await;
        if let Some(v) = app2.state::<AppState>().transfers.finish(&id, result) {
            emit_view(&app2, "transfer-finished", &v);
        }
    });
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn progress(phase: &'static str, done: u64, total: Option<u64>) -> Progress {
        Progress {
            phase,
            done,
            total,
            estimated: false,
        }
    }

    #[test]
    fn one_send_and_one_fetch_per_connection() {
        let reg = Registry::default();
        let r = |d| reg.reserve("p", d, None, "x".into(), "a".into(), "b".into(), None);
        assert!(r(Direction::Send).is_ok());
        assert!(
            r(Direction::Receive).is_ok(),
            "a fetch may run beside a send"
        );
        let err = r(Direction::Send).unwrap_err();
        assert!(err.contains("already running"), "{err}");
        // Another connection is unaffected.
        assert!(reg
            .reserve(
                "q",
                Direction::Send,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None
            )
            .is_ok());
    }

    #[test]
    fn a_stop_wins_or_loses_against_the_commit_cleanly() {
        let reg = Registry::default();
        let (v, control) = reg
            .reserve(
                "p",
                Direction::Send,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None,
            )
            .unwrap();
        assert!(reg.stop(&v.id).unwrap().stopping);
        assert!(!control.commit(), "a stopped transfer cannot commit");

        let (v, control) = reg
            .reserve(
                "p",
                Direction::Receive,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None,
            )
            .unwrap();
        assert!(control.commit());
        assert!(reg.stop(&v.id).is_err(), "a committed transfer cannot stop");
    }

    #[test]
    fn finishing_maps_results_and_keeps_history() {
        let reg = Registry::default();
        let mut ids = Vec::new();
        for i in 0..(HISTORY + 3) {
            let (v, _) = reg
                .reserve(
                    &format!("p{i}"),
                    Direction::Send,
                    None,
                    "x".into(),
                    "a".into(),
                    "b".into(),
                    None,
                )
                .unwrap();
            ids.push(v.id);
        }
        let done = reg
            .finish(
                &ids[0],
                Ok(Outcome {
                    destination: "/d".into(),
                    names: vec!["x".into()],
                    bytes: 1,
                    archive: None,
                    note: None,
                }),
            )
            .unwrap();
        assert_eq!(done.state, TransferState::Finished);
        let stopped = reg
            .finish(&ids[1], Err(anyhow::Error::new(transfer::Cancelled)))
            .unwrap();
        assert_eq!(stopped.state, TransferState::Cancelled);
        let failed = reg.finish(&ids[2], Err(anyhow::anyhow!("boom"))).unwrap();
        assert_eq!(failed.state, TransferState::Failed);
        assert_eq!(failed.error.as_deref(), Some("boom"));
        for id in &ids[3..] {
            reg.finish(id, Err(anyhow::anyhow!("x")));
        }
        assert_eq!(reg.list().len(), HISTORY);
        assert!(reg
            .stop(ids.last().unwrap())
            .unwrap_err()
            .contains("already finished"));
        assert!(
            reg.stop(&ids[0]).unwrap_err().contains("no transfer"),
            "aged out of the history"
        );
    }

    #[test]
    fn progress_is_throttled_but_phase_changes_always_get_through() {
        let reg = Registry::default();
        let (v, _) = reg
            .reserve(
                "p",
                Direction::Send,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None,
            )
            .unwrap();
        assert!(reg
            .update(&v.id, &progress("sending", 1, Some(10)))
            .is_some());
        assert!(reg
            .update(&v.id, &progress("sending", 2, Some(10)))
            .is_none());
        assert!(reg
            .update(&v.id, &progress("finishing", 3, Some(10)))
            .is_some());
    }

    #[test]
    fn the_rate_starts_from_the_average_not_from_zero() {
        let t0 = Instant::now();
        let mut m = RateMeter::default();
        m.sample("sending", 0, t0);
        // 1 MB/s, steadily.
        for i in 1..=20u64 {
            m.sample("sending", i * 100_000, t0 + Duration::from_millis(i * 100));
        }
        let rate = m.rate.unwrap();
        assert!((rate - 1_000_000.0).abs() < 50_000.0, "rate {rate}");
        let eta = m
            .eta(2_000_000, Some(12_000_000), t0 + Duration::from_secs(2))
            .unwrap();
        assert!((9..=11).contains(&eta), "eta {eta}");
        // Nothing is promised before the phase has settled.
        let mut early = RateMeter::default();
        early.sample("sending", 0, t0);
        early.sample("sending", 100, t0 + Duration::from_millis(500));
        assert!(early
            .eta(100, Some(1000), t0 + Duration::from_millis(500))
            .is_none());
    }

    #[tokio::test]
    async fn waiting_returns_when_the_transfer_ends() {
        let reg = Arc::new(Registry::default());
        let (v, _) = reg
            .reserve(
                "p",
                Direction::Send,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None,
            )
            .unwrap();
        let r2 = reg.clone();
        let id = v.id.clone();
        let waiter = tokio::spawn(async move { r2.wait(&id, Duration::from_secs(5)).await });
        tokio::task::yield_now().await;
        reg.finish(&v.id, Err(anyhow::anyhow!("x")));
        let got = waiter.await.unwrap().unwrap();
        assert_eq!(got.state, TransferState::Failed);
        // And a wait on a running one times out with it still running.
        let (v, _) = reg
            .reserve(
                "q",
                Direction::Send,
                None,
                "x".into(),
                "a".into(),
                "b".into(),
                None,
            )
            .unwrap();
        let got = reg.wait(&v.id, Duration::from_millis(50)).await.unwrap();
        assert_eq!(got.state, TransferState::Running);
    }
}
