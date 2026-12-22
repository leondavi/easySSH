/* core.js — loaded first. The Tauri bridge (`invoke`, `listen`), the tiny DOM
   helpers, the shared `state` object and UI preferences, the LED indicator
   model, toasts, and the sheet (modal dialog) host every other file builds on. */

/* easySSH — front end.
   Talks to the Rust side through Tauri's `invoke`; every backend error arrives
   as a plain sentence and is shown verbatim rather than paraphrased. */

const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

/* ── tiny DOM helpers ─────────────────────────────────────────────────── */

const $ = (id) => document.getElementById(id);

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "html") el.innerHTML = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
}

/** Append children to a node, skipping absent ones. Raw DOM `append(null)`
 *  renders the literal text "null", which is never what a conditional child
 *  is meant to produce. */
function mount(parent, ...children) {
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    parent.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
}

/* ── app state ────────────────────────────────────────────────────────── */

const state = {
  profiles: [],
  keys: [],
  statuses: new Map(),   // profileId -> SessionStatus
  probes: new Map(),     // profileId -> ProbeStatus
  authOpen: false,       // Authentication card expanded by the user
  descriptions: new Map(),
  selectedId: null,
  filter: "",
  connecting: new Set(),
  locations: [],        // every .ssh directory found on this machine
  location: null,       // the one in focus
  configHosts: [],      // Host blocks parsed from the focused config
  showConfigHosts: true, // list hosts read from the ssh config alongside our own
  autoRestore: true,    // watch live forwards and rebuild the ones that die
  terminal: "",         // the terminal app the button opens; "" lets easySSH pick
  terminals: [],        // the terminal apps installed here
  files: new Map(),     // profileId -> what the Files card has chosen so far
  transfers: new Map(), // "profileId:send|receive" -> running or last transfer (backend view)
  publish: new Map(),   // profileId -> what it is sharing by link, if anything
  filesOpen: loadPref("filesOpen", false),  // Files card expanded
  filesTab: loadPref("filesTab", "send"),
  receiveDir: "",       // default folder for fetched files
  order: [],            // profile ids in the order the user arranged; [] = automatic
  sort: "custom",       // how the sidebar sorts: custom, name, host or recent
  picked: new Set(),    // connections chosen together (two or more), or empty
  anchorId: null,       // where a ⇧-click range starts
  runBusy: false,       // a quick command is running; renders must not re-enable Run
  checkBusy: false,     // Check Now is running; renders must not re-enable it
  renaming: null,       // profile id whose name is being edited in the sidebar
  dragging: false,      // a sidebar row is being dragged
  menuFor: null,        // profile id the sidebar's context menu is open for
  // Sidebar groups folded shut, by name. A view preference, so it is kept in
  // this machine's local storage rather than in ez_config.
  collapsed: new Set(loadPref("collapsedGroups", [])),
};

/** A remembered UI preference. Storage can be unavailable; the UI must work
 *  the same without it. */
function loadPref(key, fallback) {
  try {
    const v = localStorage.getItem(`easyssh.${key}`);
    return v === null ? fallback : JSON.parse(v);
  } catch { return fallback; }
}
function savePref(key, value) {
  try { localStorage.setItem(`easyssh.${key}`, JSON.stringify(value)); } catch { /* not persisted */ }
}

const selected = () => state.profiles.find((p) => p.id === state.selectedId) || null;
const statusOf = (id) => state.statuses.get(id) || { connected: false, tunnels: [] };
const probeOf = (id) => state.probes.get(id) || {};

/* ── indicator model ──────────────────────────────────────────────────────
   Five lamps per connection. Each resolves to a colour class plus the words
   shown beside it in the detail pane and in the sidebar tooltip. */

function leds(p) {
  const st = statusOf(p.id);
  const pr = probeOf(p.id);

  // 1. Session — green only while a connection is actually open, and amber
  //    while it is open in name but no longer carrying traffic. Without that
  //    middle state a dropped transport looks identical to a healthy one.
  const connected = !st.connected
    ? { cls: "unknown", label: "Not connected", note: "" }
    : st.degraded
      ? { cls: "amber blink", label: "Connection dropped", note: "rebuilding" }
      : { cls: "green", label: "Connected", note: "" };

  // 2. Reachability — blue when the SSH port answers, red when it does not.
  const reachable =
    pr.reachable === true  ? { cls: "blue",    label: "Reachable", note: "" }
  : pr.reachable === false ? { cls: "red",     label: "Unreachable", note: `port ${p.port} did not answer` }
  :                          { cls: "unknown", label: "Reachability unknown", note: "not checked yet" };

  // 3. Key login. An open session already proves it, so trust that over a
  //    stale probe result.
  const provenBySession = st.connected && p.auth === "key";
  const keyAuth =
    p.auth !== "key"        ? { cls: "unknown", label: "Password login", note: "no key configured" }
  : provenBySession         ? { cls: "green",   label: "Key login works", note: "in use now" }
  : pr.key_auth === true    ? { cls: "green",   label: "Key login works", note: "" }
  : pr.key_auth === false   ? { cls: "red",     label: "Key login refused", note: pr.key_auth_note || "" }
  :                           { cls: "unknown", label: "Key login unknown", note: pr.key_auth_note || "not checked yet" };

  // 4. Tunnels — green if any are up, blinking red if one reported an error,
  //    red if they are all down. Absent when the connection defines none.
  let tunnel = null;
  if (p.tunnels.length) {
    const rows = st.tunnels || [];
    const failed = rows.find((t) => t.error);
    const running = rows.filter((t) => t.running).length;
    tunnel = failed
      ? { cls: "red blink", label: "Tunnel error", note: failed.error }
      : running
        ? { cls: "green", label: `${running} of ${p.tunnels.length} tunnel${p.tunnels.length === 1 ? "" : "s"} active`, note: "" }
        : { cls: "red", label: "Tunnels inactive", note: st.connected ? "" : "connect to start them" };
  }

  // 5. Restore — has easySSH had to put a forward back under the user?
  //    Green: never. Yellow: yes, and it is working. Red: it tried and could
  //    not. Only shown once there is a live session to say it about; before
  //    that the answer would be about the last session, not this one.
  let restore = null;
  if (p.tunnels.length && st.connected) {
    const rows = st.tunnels || [];
    const broken = rows.find((t) => t.restore === "failed");
    const rebuilt = rows.filter((t) => t.restore === "restored");
    const times = rows.reduce((n, t) => n + (t.restores || 0), 0);
    restore = broken
      ? { cls: "red blink", label: "Tunnel not restored",
          note: broken.restore_note || "easySSH could not rebuild this forward" }
      : rebuilt.length
        ? { cls: "yellow", label: `Tunnel restored ${plural(times, "time")}`,
            note: rebuilt[0].restore_note || "" }
        : { cls: "green", label: "Never dropped", note: "" };
  }

  return { connected, reachable, keyAuth, tunnel, restore };
}

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** Something the user should look at on the Authentication card. */
function authHasIssue(p) {
  const pr = probeOf(p.id);
  if (p.auth === "key" && !p.key_path) return true;
  if (p.auth === "key" && pr.key_auth === false) return true;
  if (p.auth === "key" && !p.key_installed && pr.key_auth !== true) return true;
  return false;
}

/* ── toasts ───────────────────────────────────────────────────────────── */

/** At most this many toasts on screen; a new one pushes out the oldest, so
 *  a burst of actions never stacks a column of messages. */
const MAX_TOASTS = 3;

/** A short message at the bottom of the window. `detail`, when given, is
 *  shown under it in monospace: the exact text something produced, such as
 *  the command that was just copied. A click dismisses it. Returns a handle
 *  whose `dismiss()` takes it away early, for messages that announce work
 *  in progress and are replaced by the result. */
function toast(message, kind = "", ms = 4200, detail = "") {
  const mark = kind === "success" ? "✓" : kind === "error" ? "!" : null;
  const el = h("div", {
    class: `toast ${kind}`.trim(),
    role: kind === "error" ? "alert" : "status",
    title: "Click to dismiss",
  },
    mark ? h("span", { class: "toast-mark", "aria-hidden": "true", text: mark }) : null,
    h("div", { class: "toast-body" },
      h("span", { class: "toast-msg", text: message }),
      detail ? h("span", { class: "toast-detail mono", text: detail }) : null));
  const host = $("toasts");
  host.append(el);
  while (host.children.length > MAX_TOASTS) host.firstElementChild.remove();

  let gone = false;
  const dismiss = () => {
    if (gone) return;
    gone = true;
    el.style.transition = "opacity 200ms, transform 200ms";
    el.style.opacity = "0";
    el.style.transform = "translateY(6px)";
    setTimeout(() => el.remove(), 220);
  };
  el.addEventListener("click", dismiss);
  setTimeout(dismiss, ms);
  return { dismiss };
}

const fail = (e) => toast(typeof e === "string" ? e : e?.message ?? String(e), "error", 7000);

/* ── clipboard ────────────────────────────────────────────────────────── */

/** Copy `text` and confirm it with `message`, showing what was copied.
 *  WebKit can refuse clipboard access (no recent user gesture, or a denied
 *  permission); the copy then goes through a hidden textarea and the old
 *  `execCommand`, and only if that fails too is the text put in front of the
 *  user to copy by hand. */
async function copyText(text, message) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text);
    ok = true;
  } catch {
    const area = h("textarea", { readonly: true, style: "position:fixed;opacity:0;pointer-events:none" });
    area.value = text;
    document.body.append(area);
    area.select();
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    area.remove();
  }
  if (ok) { toast(message, "success", 3200, text); return true; }
  // Toasts ignore the pointer, so the fallback is a sheet with the text
  // already selected, one keystroke from copied.
  sheet((host, close) => {
    const box = h("textarea", { class: "key-text", readonly: true, spellcheck: "false" });
    box.value = text;
    mount(host,
      h("h2", { text: "Copy" }),
      h("p", { class: "sheet-sub", text: "The clipboard could not be reached. Press ⌘C / Ctrl+C to copy the selected text." }),
      box,
      h("div", { class: "sheet-actions" }, h("button", { class: "btn btn-primary", text: "Done", onclick: close })));
    setTimeout(() => { box.focus(); box.select(); }, 40);
  });
  return false;
}

/** `user@host`, as typed after `ssh`. The port is left off on purpose: this
 *  is the part people paste into scp, rsync or a chat message, and the full
 *  command (port included) has its own copy button. */
const sshTarget = (p) => `${p.username}@${p.host}`;

/** Copy the exact command the Terminal button runs for `p`. */
async function copySshCommand(p) {
  try {
    const cmd = await invoke("terminal_preview", {
      profileId: p.id,
      includeTunnels: $("term-tunnels").checked,
    });
    await copyText(cmd, "SSH command copied to clipboard");
  } catch (e) { fail(e); }
}

/* ── sheets ───────────────────────────────────────────────────────────── */

let closeSheet = null;
let currentSheet = null;      // { onKey, nodes, className } of the visible sheet
const sheetStack = [];        // sheets covered by a stacked one, innermost last

/** Open a sheet. By default it replaces whatever sheet is showing; with
 *  `stack` it covers it instead, and closing it brings the covered sheet back
 *  exactly as it was (typed input included). */
function sheet(build, { stack = false } = {}) {
  const backdrop = $("sheet-backdrop");
  const host = $("sheet");

  if (currentSheet) {
    document.removeEventListener("keydown", currentSheet.onKey);
    if (stack) {
      currentSheet.nodes = [...host.childNodes];
      currentSheet.className = host.className;
      sheetStack.push(currentSheet);
    } else {
      // Replaced, not covered: it and anything under it are gone for good,
      // so their close() must not tear down the sheet that took their place.
      currentSheet.open = false;
      for (const s of sheetStack) s.open = false;
      sheetStack.length = 0;
    }
  }
  host.replaceChildren();
  host.className = "sheet";

  const me = { open: true };
  const close = () => {
    if (!me.open || currentSheet !== me) return;
    me.open = false;
    document.removeEventListener("keydown", me.onKey);
    const parent = sheetStack.pop();
    if (parent) {
      host.replaceChildren(...parent.nodes);
      host.className = parent.className;
      document.addEventListener("keydown", parent.onKey);
      currentSheet = parent;
      closeSheet = parent.close;
    } else {
      backdrop.hidden = true;
      host.replaceChildren();
      host.className = "sheet";
      currentSheet = null;
      closeSheet = null;
    }
  };
  me.close = close;
  me.onKey = (e) => {
    if (e.key === "Escape") { e.preventDefault(); close(); }
  };
  currentSheet = me;
  closeSheet = close;

  build(host, close);
  backdrop.hidden = false;
  document.addEventListener("keydown", me.onKey);

  const first = host.querySelector("input, select, button.btn-primary");
  if (first) setTimeout(() => first.focus(), 30);
  return close;
}

$("sheet-backdrop").addEventListener("mousedown", (e) => {
  if (e.target === $("sheet-backdrop") && closeSheet) closeSheet();
});

/** A labelled row inside a sheet, optionally followed by a hint line.
 *  Returns only the nodes that exist — these get spread into `append()`, and
 *  DOM `append(null)` would render the literal text "null". */
function field(label, control, hint) {
  const rows = [h("div", { class: "sheet-field" }, h("label", { text: label }), control)];
  if (hint) rows.push(h("p", { class: "sheet-hint", text: hint }));
  return rows;
}

/** Run an async action with the button showing a spinner and errors inline. */
function bindSubmit(button, errorBox, action) {
  button.addEventListener("click", async () => {
    errorBox.hidden = true;
    const label = button.textContent;
    button.disabled = true;
    button.replaceChildren(h("span", { class: "spinner" }));
    try {
      await action();
    } catch (e) {
      errorBox.textContent = typeof e === "string" ? e : e?.message ?? String(e);
      errorBox.hidden = false;
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  });
}
