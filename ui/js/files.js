/* files.js — the Files card: send, fetch, the remote folder browser, share
   by link, transfer progress, and the wiring for its controls. */

/* ── files: send, fetch, share by link ──────────────────────────────────── */

/** What the Files card has chosen for one connection. Kept per connection,
 *  so switching servers does not carry a destination over to the wrong one.
 *  Transfers themselves live in the backend (`state.transfers`), which is
 *  what lets one an agent started show here too. */
function filesOf(id) {
  if (!state.files.has(id)) {
    state.files.set(id, {
      sendPath: null, sendKind: null, sendRemote: "~",
      sendCompress: false, sendFormat: loadPref("sendFormat", "zip"),
      recvRemote: "", recvLocal: null,
      // Whether the outcome of the last transfer each way has been looked
      // at; its lamp stays lit until it has.
      seen: { send: true, receive: true },
    });
  }
  return state.files.get(id);
}

const xferKey = (id, dir) => `${id}:${dir}`;
/** The running transfer each way, or else the last one that finished. */
const transferOf = (id, dir) => state.transfers.get(xferKey(id, dir));
const isRunning = (t) => t?.state === "running";

const ICON_DIR = '<svg viewBox="0 0 16 16"><path d="M1.5 4A1.5 1.5 0 0 1 3 2.5h3.1l1.6 1.6H13A1.5 1.5 0 0 1 14.5 5.6v6.9A1.5 1.5 0 0 1 13 14H3a1.5 1.5 0 0 1-1.5-1.5V4Z"/></svg>';
const ICON_FILE = '<svg viewBox="0 0 16 16"><path d="M4.5 1.5h4.6L13 5.4v8.1a1.5 1.5 0 0 1-1.5 1.5h-7A1.5 1.5 0 0 1 3 13.5v-10.5A1.5 1.5 0 0 1 4.5 1.5Z"/></svg>';

function fmtBytes(n) {
  if (n == null) return "";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

/** Show a chosen local path. The end of a path is the part that identifies
 *  it, so it is the part kept in view when space runs out. */
function setChip(el, path, kind, emptyText) {
  el.classList.toggle("empty", !path);
  el.title = path || "";
  if (!path) { el.replaceChildren(emptyText); return; }
  el.replaceChildren(
    h("span", { class: "kind", text: kind === "folder" ? "DIR" : "FILE" }),
    // LRM marks keep leading and trailing slashes in place inside the
    // right-to-left box that does the start-side truncation.
    h("span", { class: "path-text", text: `‎${path}‎` }));
}

/** Set an input's value unless the user is typing in it. */
function syncInput(el, value) {
  if (document.activeElement !== el) el.value = value;
}

function renderFiles(p, st) {
  const f = filesOf(p.id);
  const pub = state.publish.get(p.id);
  const live = !!st.connected;

  $("files-toggle").setAttribute("aria-expanded", String(state.filesOpen));
  $("files-badge").hidden = !pub?.serving;

  $("files-offline").hidden = live;
  $("files-tabs").hidden = !live;
  for (const b of $("files-tabs").children) {
    b.setAttribute("aria-selected", String(b.dataset.tab === state.filesTab));
  }
  for (const pane of document.querySelectorAll(".files-pane")) {
    pane.hidden = !live || pane.dataset.pane !== state.filesTab;
  }
  renderFilesLive(p);
  if (!live) return;

  // Send.
  setChip($("send-local"), f.sendPath, f.sendKind, "Choose or drop a file or folder from this computer");
  syncInput($("send-remote"), f.sendRemote);
  $("send-compress").checked = f.sendCompress;
  $("send-format").hidden = !f.sendCompress;
  for (const b of $("send-format").children) {
    const on = b.dataset.format === f.sendFormat;
    b.setAttribute("aria-selected", String(on));
    b.setAttribute("aria-checked", String(on));
  }
  const leaf = f.sendPath ? f.sendPath.split(/[\\/]/).filter(Boolean).pop() : "the item";
  $("send-hint").textContent = f.sendCompress
    ? `Arrives as ${leaf}.${f.sendFormat} in that folder, left packed. A file with that name there is replaced.`
    : "Folders are compressed for the trip and unpacked on arrival. Files with the same names there are overwritten; nothing else is removed.";

  // Fetch.
  syncInput($("recv-remote"), f.recvRemote);
  setChip($("recv-local"), f.recvLocal || state.receiveDir, "folder", "Choose a folder");

  // Share by link.
  setChip($("share-local"), pub?.path, pub?.is_dir ? "folder" : "file",
          "Choose or drop a file or folder to share");
  $("share-live").hidden = !pub;
  if (pub) {
    $("share-switch").setAttribute("aria-checked", String(pub.serving));
    $("share-state").textContent = pub.serving ? "Link on" : "Link off";
    $("share-links").hidden = !pub.serving;
    $("share-url").textContent = pub.url || "";
    $("share-cmd").textContent = pub.fetch_command || "";
    $("share-new-link").disabled = !pub.serving;
  }
  tickShare();
}

/** The parts of the Files card that move while a transfer runs: lamps,
 *  progress, the summary and the Send/Fetch buttons. Cheap enough to run on
 *  every progress event, and it leaves the inputs alone. */
function renderFilesLive(p) {
  const f = filesOf(p.id);
  const pub = state.publish.get(p.id);
  const send = transferOf(p.id, "send");
  const recv = transferOf(p.id, "receive");

  const lamps = [transferLamp(send, f.seen.send, "send"), transferLamp(recv, f.seen.receive, "receive")];
  setLamp($("send-led"), lamps[0]);
  setLamp($("recv-led"), lamps[1]);
  setLamp($("share-led"), shareLamp(pub));
  // The collapsed card still says a transfer is running, or failed unseen.
  const head = lamps.find((l) => l?.cls.startsWith("amber"))
    || lamps.find((l) => l?.cls === "red blink") || null;
  setLamp($("files-led"), state.filesOpen ? null : head);

  const moving = [send, recv].find(isRunning);
  $("files-summary").textContent = state.filesOpen ? ""
    : moving ? `${moving.direction === "send" ? "Sending" : "Fetching"} ${moving.name}${pct(moving) != null ? ` · ${pct(moving)}%` : ""}`
    : pub?.serving ? `Sharing ${pub.name}` : "Send, fetch, or share by link";

  $("send-go").disabled = !f.sendPath || isRunning(send);
  $("recv-go").disabled = !f.recvRemote.trim() || isRunning(recv);
  showProgress("send", send);
  showProgress("recv", recv);
}

/** Light a lamp, or hide it when there is nothing to say. */
function setLamp(el, lamp) {
  el.hidden = !lamp;
  el.className = `led tab-led${lamp ? ` ${lamp.cls}` : ""}`;
  const label = lamp ? [lamp.label, lamp.note].filter(Boolean).join(" — ") : "";
  el.title = label;
  if (label) el.setAttribute("aria-label", label); else el.removeAttribute("aria-label");
}

/** A transfer's lamp: amber and blinking while it runs, as the session lamp
 *  does while work is under way; green or grey when it ended, until the tab
 *  has been looked at; red if it failed, blinking until seen. */
function transferLamp(t, seen, dir) {
  if (!t) return null;
  const who = t.agent ? ` (${t.agent})` : "";
  switch (t.state) {
    case "running":
      return { cls: "amber blink", label: t.stopping ? "Stopping…"
        : `${dir === "send" ? "Sending" : "Fetching"} ${t.name}${who}` };
    case "finished":
      return seen ? null : { cls: "green", label: `${dir === "send" ? "Sent" : "Fetched"} ${t.name}${who}` };
    case "failed":
      return { cls: seen ? "red" : "red blink", label: `${dir === "send" ? "Sending" : "Fetching"} ${t.name} failed`,
               note: t.error || "" };
    case "cancelled":
      return seen ? null : { cls: "unknown", label: `Stopped ${dir === "send" ? "sending" : "fetching"} ${t.name}` };
  }
  return null;
}

/** The share tab's lamp: green while the link answers, grey while it is
 *  switched off, absent when nothing is shared. */
function shareLamp(pub) {
  if (!pub) return null;
  return pub.serving
    ? { cls: "green", label: `Link live — sharing ${pub.name}` }
    : { cls: "unknown", label: `Link off — ${pub.name} is chosen but not served` };
}

/** Note that the user has looked at a tab, so a finished transfer's lamp can
 *  go out. A failure stays lit (steady) until the next transfer. */
function markSeen(id, tab) {
  const dir = tab === "send" ? "send" : tab === "receive" ? "receive" : null;
  if (!dir) return;
  const t = transferOf(id, dir);
  if (t && !isRunning(t)) filesOf(id).seen[dir] = true;
}

/** Percent done, when there is an honest total. */
function pct(t) {
  if (!(t.total > 0) || !["packing", "sending", "receiving"].includes(t.phase)) return null;
  return Math.min(99, Math.floor((t.done / t.total) * 100));
}

/** "About 2 min left", rounded so it does not flicker. */
function fmtEta(s) {
  if (s == null) return "";
  if (s < 10) return "a few seconds left";
  if (s < 60) return `${Math.ceil(s / 5) * 5} s left`;
  if (s < 3600) return `about ${Math.round(s / 60)} min left`;
  const h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60);
  return `about ${h} h${m ? ` ${m} min` : ""} left`;
}

function showProgress(prefix, t) {
  const box = $(`${prefix}-progress`);
  if (!isRunning(t)) { box.hidden = true; return; }
  box.hidden = false;
  const send = t.direction === "send";
  const verb = send ? "sending" : "fetching";
  const where = send ? `${t.name} → ${t.to}` : `${t.from} → ${t.to}`;
  $(`${prefix}-what`).textContent = t.agent
    ? `${t.agent} is ${verb} ${where}`
    : `${send ? "Sending" : "Fetching"} ${where}`;
  $(`${prefix}-what`).title = $(`${prefix}-what`).textContent;

  const p = pct(t);
  box.querySelector(".progress").classList.toggle("indeterminate", p == null);
  box.querySelector(".progress-fill").style.width = p == null ? "" : `${((t.done / t.total) * 100).toFixed(1)}%`;

  const eta = t.eta_secs != null ? ` · ${fmtEta(t.eta_secs)}` : "";
  const rate = t.rate ? ` · ${fmtBytes(t.rate)}/s` : "";
  const est = t.estimated ? "~" : "";
  const label =
      t.stopping              ? "Stopping…"
    : t.phase === "starting"  ? "Starting…"
    : t.phase === "packing"   ? `Compressing…${p != null ? ` ${p}%` : ""}${eta}`
    : t.phase === "sending"   ? `${fmtBytes(t.done)} of ${fmtBytes(t.total)}${rate}${eta}`
    : t.phase === "finishing" ? (t.compress ? "Saving on the server…" : "Unpacking on the server…")
    : t.phase === "receiving" ? (t.total ? `${est}${fmtBytes(t.done)} of ${est}${fmtBytes(t.total)}${eta}`
                                 : t.done ? `Received ${fmtBytes(t.done)}${rate}` : "Packing on the server…")
    : t.phase === "unpacking" ? "Unpacking…"
    : t.phase;
  box.querySelector(".progress-label").textContent = label;

  const stop = $(`${prefix}-stop`);
  stop.disabled = !t.cancellable || t.stopping;
  stop.title = t.cancellable ? `Stop ${verb} — nothing is left half-done`
    : "Finishing — it can't be stopped now";
}

/** Keep the link's countdown current. Runs every second, touching only the
 *  one line of text, so the rest of the page is left alone. */
function tickShare() {
  const pub = state.publish.get(state.selectedId);
  const el = $("share-expiry");
  if (!pub?.serving) { el.textContent = ""; return; }
  const left = Math.max(0, pub.expires_at - Math.floor(Date.now() / 1000));
  const m = Math.floor(left / 60), s = String(left % 60).padStart(2, "0");
  el.textContent = left ? `New link in ${m}:${s}` : "Renewing…";
}
// Nothing to update while the window is hidden; the next tick after it is
// shown again catches up, at most a second later.
setInterval(() => { if (!document.hidden) tickShare(); }, 1000);

async function pickLocal(kind, title, startIn) {
  return invoke("pick_local_path", { kind, title, startIn: startIn || null });
}

async function runTransfer(p, direction) {
  const f = filesOf(p.id);
  if (isRunning(transferOf(p.id, direction))) return;
  try {
    const view = direction === "send"
      ? await invoke("start_send", {
          profileId: p.id, localPath: f.sendPath, remoteDir: f.sendRemote.trim() || "~",
          compress: f.sendCompress ? f.sendFormat : null,
        })
      : await invoke("start_fetch", {
          profileId: p.id, remotePath: f.recvRemote.trim(), localDir: f.recvLocal || state.receiveDir || "",
        });
    noteTransfer(view);
  } catch (e) {
    fail(e);
  }
}

/** Store a transfer's latest state and redraw what shows it. A view saying
 *  "running" never replaces the same transfer's final state: the reply to
 *  Start or Stop can arrive after the event saying it already ended. */
function noteTransfer(view) {
  const key = xferKey(view.profile_id, view.direction);
  const known = state.transfers.get(key);
  if (known && known.id === view.id && !isRunning(known) && isRunning(view)) return;
  state.transfers.set(key, view);
  const p = selected();
  if (p && p.id === view.profile_id) renderFilesLive(p);
}

async function stopTransfer(p, direction) {
  const t = transferOf(p.id, direction);
  if (!isRunning(t)) return;
  try { noteTransfer(await invoke("stop_transfer", { transferId: t.id })); }
  catch (e) { fail(e); }
}

/** Catch up on transfers after the window (re)loads: the running ones, and
 *  the last outcome each way, which counts as already seen. */
async function reloadTransfers() {
  try {
    const list = await invoke("list_transfers");
    const fresh = new Map();
    for (const t of list) {
      const k = xferKey(t.profile_id, t.direction);
      if (!fresh.has(k)) fresh.set(k, t);
    }
    for (const [k, t] of fresh) {
      const known = state.transfers.get(k);
      if (!known || known.id !== t.id || isRunning(known)) state.transfers.set(k, t);
    }
    renderDetail();
  } catch { /* nothing to catch up on */ }
}

/** Browse the server's folders. `mode` is `folder` to choose a destination,
 *  or `any` to choose something to fetch — a file, or the folder on show. */
function remoteBrowser(p, { mode, start, title, onChoose }) {
  sheet((host, close) => {
    let current = start || "~";
    let entries = [];
    let picked = null;
    let showHidden = loadPref("showHidden", false);

    const pathInput = h("input", { type: "text", spellcheck: "false", autocomplete: "off" });
    const list = h("div", { class: "remote-list" });
    const err = h("div", { class: "sheet-error", hidden: true });
    const choose = h("button", { class: "btn btn-primary" });
    const up = h("button", { class: "btn btn-small", text: "Up", title: "Parent folder",
                             onclick: () => go(parentOf(current)) });
    const hiddenBox = h("input", { type: "checkbox", checked: showHidden, onchange: (e) => {
      showHidden = e.target.checked; savePref("showHidden", showHidden); draw();
    } });

    const join = (dir, name) => (dir.endsWith("/") ? dir + name : `${dir}/${name}`);

    let goSeq = 0;
    async function go(dir) {
      const seq = ++goSeq;
      err.hidden = true;
      list.replaceChildren(h("div", { class: "remote-empty" }, h("span", { class: "spinner" })));
      try {
        const listing = await invoke("list_remote_dir", { profileId: p.id, dir });
        if (seq !== goSeq) return;   // a newer folder was clicked meanwhile
        current = listing.path;
        entries = listing.entries;
        picked = null;
        pathInput.value = current;
        draw();
      } catch (e) {
        if (seq !== goSeq) return;   // a late error must not cover a newer listing
        err.textContent = typeof e === "string" ? e : e?.message ?? String(e);
        err.hidden = false;
        list.replaceChildren(h("div", { class: "remote-empty", text: "Nothing to show." }));
      }
    }

    function draw() {
      const shown = entries
        .filter((e) => showHidden || !e.name.startsWith("."))
        .filter((e) => mode === "any" || e.is_dir);
      list.replaceChildren(...(shown.length ? shown.map((e) => h("div", {
          class: `remote-entry ${e.is_dir ? "dir" : "file"}${e.name.startsWith(".") ? " hidden-file" : ""}${picked === e.name ? " picked" : ""}`,
          title: e.is_dir ? "Open" : "Select",
          onclick: () => {
            if (e.is_dir) { go(join(current, e.name)); return; }
            picked = picked === e.name ? null : e.name;
            draw();
          },
        }, h("span", { html: e.is_dir ? ICON_DIR : ICON_FILE }),
           h("span", { class: "name", text: e.name })))
        : [h("div", { class: "remote-empty",
                      text: mode === "any" ? "This folder is empty." : "No folders here." })]));
      up.disabled = current === "/";
      choose.textContent = mode === "folder" ? "Send Here"
        : picked ? `Fetch ${picked}` : "Fetch This Folder";
    }

    choose.addEventListener("click", () => {
      onChoose(picked ? join(current, picked) : current);
      close();
    });
    pathInput.addEventListener("keydown", (e) => { if (e.key === "Enter") go(pathInput.value); });

    mount(host,
      h("h2", { text: title }),
      h("p", { class: "sheet-sub", text: `${p.username}@${p.host}` }),
      h("div", { class: "remote-path" }, up, pathInput,
        h("button", { class: "btn btn-small", text: "Go", onclick: () => go(pathInput.value) })),
      list,
      h("div", { class: "sheet-toolbar" },
        h("label", { class: "checkbox", style: "margin-top:0" }, hiddenBox, h("span", { text: "Show hidden files" })),
        h("span")),
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), choose));
    go(current);
  });
}

function parentOf(path) {
  const trimmed = path.replace(/\/+$/, "");
  if (!trimmed || trimmed === "~") return "/";
  const up = trimmed.replace(/\/[^/]*$/, "");
  return up || "/";
}

async function loadPublish(id) {
  try {
    setPublish(id, await invoke("publish_status", { profileId: id }));
  } catch { /* not connected; nothing is shared */ }
}

function setPublish(id, status) {
  if (status) state.publish.set(id, status); else state.publish.delete(id);
  if (id === state.selectedId) renderDetail();
}

/* wiring */

$("files-toggle").addEventListener("click", () => {
  state.filesOpen = !state.filesOpen;
  savePref("filesOpen", state.filesOpen);
  if (state.filesOpen && state.selectedId) markSeen(state.selectedId, state.filesTab);
  renderDetail();
});
for (const b of $("files-tabs").children) {
  b.addEventListener("click", () => {
    state.filesTab = b.dataset.tab;
    savePref("filesTab", state.filesTab);
    if (state.selectedId) markSeen(state.selectedId, state.filesTab);
    renderDetail();
  });
}

const withSelected = (fn) => async () => { const p = selected(); if (p) await fn(p, filesOf(p.id)); };

/** Make a local file or folder the thing to send, from a dialog or a drop. */
function setSendPath(f, path, kind) {
  f.sendPath = path; f.sendKind = kind;
  renderDetail();
}
$("send-pick-file").addEventListener("click", withSelected(async (p, f) => {
  const path = await pickLocal("file", "Choose a file to send").catch(fail);
  if (path) setSendPath(f, path, "file");
}));
$("send-pick-folder").addEventListener("click", withSelected(async (p, f) => {
  const path = await pickLocal("folder", "Choose a folder to send").catch(fail);
  if (path) setSendPath(f, path, "folder");
}));
$("send-remote").addEventListener("input", (e) => {
  const p = selected(); if (p) filesOf(p.id).sendRemote = e.target.value;
});
$("send-browse").addEventListener("click", withSelected((p, f) => remoteBrowser(p, {
  mode: "folder", start: f.sendRemote || "~", title: "Send to which folder?",
  onChoose: (path) => { f.sendRemote = path; renderDetail(); },
})));
$("send-go").addEventListener("click", withSelected((p) => runTransfer(p, "send")));
$("send-stop").addEventListener("click", withSelected((p) => stopTransfer(p, "send")));
$("send-compress").addEventListener("change", withSelected((p, f) => {
  f.sendCompress = $("send-compress").checked;
  renderDetail();
}));
for (const b of $("send-format").children) {
  b.addEventListener("click", withSelected((p, f) => {
    f.sendFormat = b.dataset.format;
    savePref("sendFormat", f.sendFormat);
    renderDetail();
  }));
}

$("recv-remote").addEventListener("input", (e) => {
  const p = selected(); if (!p) return;
  filesOf(p.id).recvRemote = e.target.value;
  $("recv-go").disabled = !e.target.value.trim() || isRunning(transferOf(p.id, "receive"));
});
$("recv-browse").addEventListener("click", withSelected((p, f) => remoteBrowser(p, {
  mode: "any", start: f.recvRemote ? parentOf(f.recvRemote) : "~", title: "Fetch what?",
  onChoose: (path) => { f.recvRemote = path; renderDetail(); },
})));
$("recv-pick").addEventListener("click", withSelected(async (p, f) => {
  const path = await pickLocal("folder", "Save fetched files in…", f.recvLocal || state.receiveDir).catch(fail);
  if (path) { f.recvLocal = path; renderDetail(); }
}));
$("recv-go").addEventListener("click", withSelected((p) => runTransfer(p, "receive")));
$("recv-stop").addEventListener("click", withSelected((p) => stopTransfer(p, "receive")));

async function shareChoose(p, kind) {
  const path = await pickLocal(kind, kind === "folder" ? "Choose a folder to share" : "Choose a file to share")
    .catch(fail);
  if (path) await sharePath(p, path);
}
/** Share a local file or folder by link, from a dialog or a drop. */
async function sharePath(p, path) {
  try {
    const status = await invoke("publish_choose", { profileId: p.id, path });
    setPublish(p.id, status);
    toast(`Sharing ${status.name} — the link is ready to copy`, "success");
  } catch (e) { fail(e); }
}
$("share-pick-file").addEventListener("click", withSelected((p) => shareChoose(p, "file")));
$("share-pick-folder").addEventListener("click", withSelected((p) => shareChoose(p, "folder")));
$("share-switch").addEventListener("click", withSelected(async (p) => {
  const pub = state.publish.get(p.id);
  if (!pub) return;
  try {
    setPublish(p.id, await invoke("publish_serving", { profileId: p.id, on: !pub.serving }));
  } catch (e) { fail(e); }
}));
$("share-new-link").addEventListener("click", withSelected(async (p) => {
  try {
    setPublish(p.id, await invoke("publish_new_link", { profileId: p.id }));
    toast("New link issued — the previous one no longer works");
  } catch (e) { fail(e); }
}));
$("share-stop").addEventListener("click", withSelected(async (p) => {
  try {
    await invoke("publish_clear", { profileId: p.id });
    setPublish(p.id, null);
  } catch (e) { fail(e); }
}));
for (const btn of document.querySelectorAll("[data-copy]")) {
  btn.addEventListener("click", async () => {
    const text = $(btn.dataset.copy).textContent;
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "Copied";
      setTimeout(() => { btn.textContent = "Copy"; }, 1400);
    } catch (e) { fail(e); }
  });
}

invoke("default_receive_dir").then((d) => { state.receiveDir = d; renderDetail(); }).catch(() => {});

listen("transfer-progress", (e) => noteTransfer(e.payload));

listen("transfer-finished", (e) => {
  const t = e.payload;
  const f = filesOf(t.profile_id);
  const dir = t.direction;
  const p = state.profiles.find((q) => q.id === t.profile_id);
  const tab = dir === "send" ? "send" : "receive";
  const visible = state.selectedId === t.profile_id && state.filesOpen && state.filesTab === tab
    && !document.hidden;
  f.seen[dir] = false;
  // On show already: the outcome is seen, but the lamp lingers a moment so
  // the change is noticed.
  if (visible) setTimeout(() => {
    if (transferOf(t.profile_id, dir)?.id === t.id) {
      f.seen[dir] = true;
      const sel = selected();
      if (sel?.id === t.profile_id) renderFilesLive(sel);
    }
  }, 6000);
  noteTransfer(t);

  const who = t.agent ? `${t.agent}: ` : "";
  const on = p ? ` on ${p.name}` : "";
  if (t.state === "finished") {
    const what = t.outcome?.names?.join(", ") || t.name;
    toast(dir === "send"
      ? `${who}Sent ${what} to ${t.outcome?.destination ?? t.to}${on}`
      : `${who}Fetched ${what} into ${t.outcome?.destination ?? t.to}`, "success", 7000,
      t.outcome?.note || "");
  } else if (t.state === "cancelled") {
    toast(dir === "send"
      ? `${who}Stopped sending ${t.name} — nothing was changed on the server`
      : `${who}Stopped fetching ${t.name} — nothing was saved`);
  } else if (t.state === "failed") {
    fail(`${who}${t.error || "the transfer failed"}`);
  }
});

reloadTransfers();
document.addEventListener("visibilitychange", () => { if (!document.hidden) reloadTransfers(); });

listen("publish-changed", (e) => loadPublish(e.payload.profile_id));
