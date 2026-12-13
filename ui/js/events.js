/* events.js — loaded last. Reacts to events pushed by the Rust backend,
   keeps connection counters fresh while a session is open, and boots the UI. */

/* backend push */

listen("session-status", (e) => {
  state.statuses.set(e.payload.profile_id, e.payload);
  if (!e.payload.connected) state.publish.delete(e.payload.profile_id);
  renderSidebar();
  renderDetail();
});

listen("probe-status", (e) => {
  for (const pr of e.payload) state.probes.set(pr.profile_id, pr);
  renderSidebar();
  renderDetail();
});

listen("tunnel-error", (e) => fail(e.payload.error));

/* The background check found a key that already logs in, and switched the
   connection to it. Said out loud because its login method changed without
   the user doing anything. */
listen("passwordless-found", (e) => {
  toast(`${e.payload.name}: passwordless login already works — switched to key login`, "success", 7000);
});

/* A connection dropped and easySSH put it back. Worth saying out loud: the
   user may well be looking at a page that failed a moment ago and needs to
   know it is worth reloading. */
listen("tunnels-restored", async (e) => {
  await reloadStatuses();
  const { name, restored, total } = e.payload;
  toast(restored === total
    ? `${name}: the connection dropped and its tunnels were restored`
    : `${name}: the connection dropped — ${restored} of ${total} tunnels restored`,
    restored === total ? "success" : "error", 7000);
});

listen("tunnels-restore-failed", async (e) => {
  await reloadStatuses();
  fail(`The connection dropped and could not be rebuilt: ${e.payload.error}`);
});

/* easySSH tightened — or could not tighten — a key on the way to using it.
   Said out loud because it is a change to a file the user owns. */
listen("key-notice", async (e) => {
  await reloadKeys();
  renderDetail();
  toast(e.payload.message, e.payload.fixed ? "success" : "error", 9000);
});
listen("keys-changed", () => reloadKeys());
listen("profiles-changed", () => reloadProfiles());
listen("ssh-location-changed", async () => { await reloadConfigHosts(); renderDetail(); });

/* The ssh config was edited outside easySSH; the backend has already re-read
   it, so refresh what the sidebar and detail pane are showing. */
listen("ssh-config-changed", async () => {
  const before = state.profiles.filter((p) => p.from_config).length;
  await reloadProfiles();
  await reloadConfigHosts();
  await reloadLocations();
  renderDetail();

  const after = state.profiles.filter((p) => p.from_config).length;
  const delta = after - before;
  toast(delta === 0
    ? "ssh config changed — connections refreshed"
    : delta > 0
      ? `ssh config changed — ${delta} connection${delta === 1 ? "" : "s"} added`
      : `ssh config changed — ${-delta} connection${delta === -1 ? "" : "s"} removed`);
});

/* Keep connection counters fresh while a session is open. Skipped while the
   window is hidden or minimised: nobody can see the counters then, and an app
   left connected for days would otherwise keep waking the backend and the
   renderer every 2.5s for nothing. Catch up the moment it is shown again. */
const anyConnected = () => [...state.statuses.values()].some((s) => s.connected);
setInterval(() => {
  if (!document.hidden && anyConnected()) reloadStatuses();
}, 2500);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && anyConnected()) reloadStatuses();
});

/* ── boot ─────────────────────────────────────────────────────────────── */

/** Stamp the build's version beside the wordmark. Best-effort: a missing
 *  version is a blank label, never a failed start. */
async function showVersion() {
  try {
    $("app-version").textContent = await invoke("app_version");
  } catch { /* the wordmark reads fine on its own */ }
}

(async function boot() {
  await showVersion();
  await reloadSettings();
  await reloadLocations();
  await reloadKeys();
  await reloadProfiles();
  await reloadConfigHosts();
  await reloadStatuses();
  await reloadProbes();
  if (!state.selectedId && state.profiles.length) select(state.profiles[0].id);
  renderDetail();
})().catch(fail);
