/* detail.js — the detail pane for the selected connection (key picker,
   tunnels list, terminal preview), small formatting helpers, and the basic
   actions that select a connection and reload profiles and keys. */

/* ── rendering: detail ────────────────────────────────────────────────── */

function renderDetail() {
  const p = selected();
  $("empty-state").hidden = !!p;
  $("detail").hidden = !p;
  $("connect-btn").hidden = !p;
  $("terminal-more-wrap").hidden = !p;
  $("copy-ssh-btn").hidden = !p;
  $("copy-target-btn").hidden = !p;
  renderSelection();
  if (!p) setTerminalMenu(false);

  if (!p) {
    $("title").textContent = "easySSH";
    $("subtitle-text").textContent = "";
    return;
  }

  const st = statusOf(p.id);
  const busy = state.connecting.has(p.id);

  $("title").textContent = p.name;
  $("subtitle-text").textContent =
    `${sshTarget(p)}${p.port !== 22 ? `:${p.port}` : ""}`;
  $("copy-target-btn").title = `Copy ${sshTarget(p)}`;

  // ── header buttons
  const connectBtn = $("connect-btn");
  connectBtn.textContent = busy ? "Connecting…" : st.connected ? "Disconnect" : "Connect";
  connectBtn.disabled = busy;
  connectBtn.classList.toggle("btn-primary", !st.connected);
  connectBtn.classList.toggle("btn-plain", st.connected);

  // ── status card
  $("status-dot").className = `dot ${busy ? "busy" : st.connected ? "connected" : ""}`;
  $("status-title").textContent = busy
    ? "Connecting…"
    : st.connected ? "Connected" : "Not connected";
  // Only a live session has details worth printing; when disconnected the
  // heading already says everything there is to say.
  $("status-detail").textContent = st.connected
    ? (state.descriptions.get(p.id) || `${p.username}@${p.host}`)
    : "";

  // A connection an agent added: say so, and where it really goes, before
  // anyone types a password into it.
  $("agent-added-note").hidden = !p.added_by;
  $("agent-added-note").textContent = p.added_by
    ? `Added by ${p.added_by}. It connects to ${p.username}@${p.host}:${p.port} — check that is a server you trust before signing in.`
    : "";

  const lamp = leds(p);
  $("led-strip").replaceChildren(
    ...[lamp.connected, lamp.reachable, lamp.keyAuth, lamp.tunnel, lamp.restore]
      .filter(Boolean)
      .map((l) => h("div", { class: "led-item", title: l.note || l.label },
        h("span", { class: `led ${l.cls}` }),
        h("span", { class: "led-label", text: l.label }),
        l.note ? h("span", { class: "led-note", text: `· ${l.note}` }) : null)));

  // Say plainly what a dropped-but-open connection means, because the symptom
  // the user sees is a page that will not load, not a lamp.
  const degraded = $("degraded-note");
  degraded.hidden = !st.degraded;
  degraded.textContent = st.degraded
    ? "This connection has stopped carrying traffic. easySSH is rebuilding it — " +
      "tunnels will come back on their own."
    : "";

  // Usually first met in a terminal as OpenSSH's "REMOTE HOST IDENTIFICATION
  // HAS CHANGED" wall of text; here it comes with the way out.
  $("hostkey-note").hidden = !probeOf(p.id).host_key_changed;

  $("check-tunnels").disabled = !st.connected || state.checkBusy;

  const fpRow = $("fingerprint-row");
  fpRow.hidden = !st.server_fingerprint;
  if (st.server_fingerprint) {
    $("fingerprint").textContent = `Host key ${st.server_fingerprint}` +
      (st.first_contact ? "  ·  newly added to known_hosts" : "");
  }

  // ── auth card
  for (const b of $("auth-seg").children) {
    b.setAttribute("aria-selected", String(b.dataset.auth === p.auth));
  }
  $("key-row").hidden = p.auth !== "key";
  $("key-hint").hidden = p.auth !== "key";

  const badge = $("auth-badge");
  badge.textContent = p.auth === "key" ? "Key" : "Password";
  badge.classList.toggle("ok", p.auth === "key" && p.key_installed);
  if (p.auth === "key" && p.key_installed) badge.textContent = "Key installed";

  // Collapsed by default — the details only matter when you are changing them.
  // An unresolved problem forces it open so the user can see what is wrong
  // without having to know to look here.
  const issue = authHasIssue(p);
  const open = state.authOpen || issue;
  $("auth-toggle").setAttribute("aria-expanded", String(open));
  $("auth-summary").textContent = open
    ? ""
    : p.auth === "key"
      ? [basename(p.key_path || ""), lamp.keyAuth.label].filter(Boolean).join("  ·  ")
      : "Password";

  // For an entry that came from the ssh config, say whether it is set up to log
  // in without a password, and on what basis.
  const configEntry = p.config_alias
    ? state.configHosts.find((x) => x.alias === p.config_alias)
    : null;
  const authLine = $("config-auth");
  authLine.hidden = !configEntry;
  if (configEntry) {
    // auth_note already reads as a full explanation; do not restate it.
    const note = configEntry.auth_note;
    authLine.textContent = configEntry.auto_auth
      ? `Passwordless login ready — ${note}.`
      : `${note.charAt(0).toUpperCase()}${note.slice(1)}.`;
    authLine.classList.toggle("ok", configEntry.auto_auth);
  }

  renderKeyPicker(p);

  const callout = $("setup-callout");
  callout.classList.toggle("done", !!p.key_installed);
  callout.querySelector("strong").textContent = p.key_installed
    ? "Passwordless login is set up"
    : "Set up passwordless login";
  callout.querySelector("p").innerHTML = p.key_installed
    ? `The selected public key is in <span class="mono">~/.ssh/authorized_keys</span> on ${escapeHtml(p.host)}. Run it again to install a different key.`
    : `Sign in with your password once. easySSH appends the selected public key to <span class="mono">~/.ssh/authorized_keys</span> on the server and verifies it works.`;
  $("setup-btn").textContent = p.key_installed ? "Run Again…" : "Set Up…";

  // Is this server already reachable as `ssh <alias>`?
  const inConfig = state.configHosts.find(
    (x) => x.hostname.toLowerCase() === p.host.toLowerCase() && x.port === p.port);
  $("config-state").textContent = inConfig
    ? `In your ssh config as "${inConfig.alias}"`
    : "Not in your ssh config";
  $("config-path").textContent = state.location?.config_path ?? "";
  $("add-config-btn").textContent = inConfig ? "Add Another Alias…" : "Add to Config…";

  // A config host is on loan until it is imported; only then is it ours to
  // give tunnels and a key to.
  $("import-row").hidden = !p.from_config;

  // Entries that only exist in the config cannot be deleted from here.
  $("delete-btn").disabled = !!p.from_config;
  $("delete-btn").title = p.from_config
    ? "This connection comes from your ssh config file"
    : "";

  $("run-input").disabled = !st.connected;
  $("run-btn").disabled = !st.connected || state.runBusy;
  $("run-input").placeholder = st.connected
    ? "Run a command on the server…"
    : "Connect to run a command";

  renderTunnels(p, st);
  renderFiles(p, st);
  refreshTerminalPreview(p);
}

/** How a key reads in a picker: `ec2.pem — RSA · PEM (passphrase)`.
 *  The format is named only when it is not the OpenSSH one, so the common
 *  case stays quiet and a `.pem` from AWS is recognisable at a glance.
 *  A key whose permissions the system `ssh` would refuse is marked, because
 *  that failure otherwise only shows up later, in the terminal. */
function keyLabel(k) {
  const detail = [k.algorithm, k.format && k.format !== "OpenSSH" ? k.format : null]
    .filter(Boolean).join(" · ");
  return `${k.name}${detail ? ` — ${detail}` : ""}${k.encrypted ? " (passphrase)" : ""}` +
         `${k.permissions_open ? "  ⚠ permissions too open" : ""}`;
}

/** Tighten a key to 0600 and refresh everything showing it. Used by the two
 *  places that warn about one, so the user never has to reach for chmod. */
async function fixKeyPermissions(path) {
  const key = await invoke("fix_key_permissions", { path });
  await reloadKeys();
  toast(`${key.name} is now 0600 — the terminal will accept it.`, "success");
  return key;
}

/** EC2 instances get names like ec2-13-51-2-3.eu-north-1.compute.amazonaws.com. */
const AWS_HOST = /(^|\.)compute(-\d+)?\.amazonaws\.com$/i;

/** Ask for a key file and let the Rust side work out what it is: either half
 *  of an OpenSSH pair, a .pem straight from the AWS console, or a PuTTY .ppk.
 *  Permissions are fixed and a .pub derived as needed; `note` says what was
 *  done. Returns null if the user cancelled the dialog. */
async function chooseKeyFile() {
  const path = await invoke("pick_key_file", { title: "Choose a private key" });
  if (!path) return null;
  const chosen = await invoke("use_key_file", { path });
  await reloadKeys();
  if (chosen.note) toast(chosen.note, "success", 6000);
  return chosen.key;
}

function renderKeyPicker(p) {
  const sel = $("key-select");
  // Rebuilding the options closes an open dropdown under the user's cursor.
  if (document.activeElement === sel && sel.dataset.profile === p.id) return;
  sel.dataset.profile = p.id;
  const options = [...state.keys];

  // A key chosen from outside ~/.ssh still needs to appear in the list.
  if (p.key_path && !options.some((k) => k.path === p.key_path)) {
    options.push({ path: p.key_path, name: basename(p.key_path), algorithm: "", fingerprint: "", encrypted: false, format: "" });
  }

  sel.replaceChildren(
    ...(options.length ? [] : [h("option", { value: "", text: `No keys found in ${state.location?.dir ?? "~/.ssh"}` })]),
    ...options.map((k) => h("option", {
      value: k.path,
      selected: k.path === p.key_path,
      text: k.algorithm ? keyLabel(k) : k.name,
    })));
  sel.value = p.key_path || "";

  const key = options.find((k) => k.path === sel.value);
  const hint = $("key-hint");
  if (key?.permissions_open) {
    // easySSH connects through its own SSH client, which does not care about
    // mode bits; the terminal shells out to the system ssh, which refuses the
    // key outright. Say which one is about to break, and fix it from here.
    hint.replaceChildren(
      h("span", { class: "warn", text:
        `${key.name} is readable by other users. easySSH can still connect, but the ` +
        `terminal's ssh will refuse it.` }),
      " ",
      h("button", { class: "btn btn-plain btn-small", text: "Fix permissions",
        onclick: async () => {
          try { await fixKeyPermissions(key.path); renderDetail(); } catch (e) { fail(e); }
        } }));
    return;
  }
  hint.textContent = key
    ? [key.path, key.fingerprint].filter(Boolean).join("  ·  ")
    : "Choose a key, browse to one, or generate a new pair.";
}

function renderTunnels(p, st) {
  const list = $("tunnel-list");
  $("tunnel-empty").hidden = p.tunnels.length > 0;

  list.replaceChildren(...p.tunnels.map((t) => {
    const ts = (st.tunnels || []).find((x) => x.id === t.id) || { running: false, connections: 0 };
    const canToggle = st.connected;

    const sw = h("div", {
      class: "switch",
      role: "switch",
      "aria-checked": String(!!ts.running),
      "aria-disabled": String(!canToggle),
      title: canToggle ? "" : "Connect first",
      onclick: () => canToggle && toggleTunnel(p, t, !!ts.running),
    });

    // The restore lamp, per forward: green never dropped, yellow put back,
    // red could not be. Only meaningful while the session is open.
    const restore = !st.connected ? null
      : ts.restore === "failed" ? { cls: "red blink", text: "could not be restored" }
      : ts.restore === "restored" ? { cls: "yellow", text: `restored ${plural(ts.restores || 1, "time")}` }
      : { cls: "green", text: "" };

    return h("li", {}, h("div", { class: "tunnel-row" },
      sw,
      h("div", { class: "tunnel-main" },
        h("div", { class: "tunnel-name-row" },
          h("span", { class: "tunnel-name", text: t.name || `Port ${t.local_port}` }),
          restore ? h("span", {
            class: `led ${restore.cls}`,
            title: ts.restore_note || "This forward has not dropped since the connection opened",
          }) : null,
          restore && restore.text
            ? h("span", {
                class: `tunnel-restored${ts.restore === "failed" ? " failed" : ""}`,
                title: ts.restore_note || "",
                text: restore.text,
              })
            : null),
        h("span", { class: "tunnel-path",
          text: `127.0.0.1:${t.local_port} → ${t.remote_host}:${t.remote_port}` +
                (ts.running ? `  ·  ${ts.connections} connection${ts.connections === 1 ? "" : "s"}` : "") }),
        ts.error ? h("span", { class: "tunnel-error", text: ts.error }) : null),
      h("div", { class: "tunnel-actions" },
        h("button", {
          class: "btn btn-plain btn-small",
          disabled: !ts.running,
          onclick: () => invoke("open_url", { url: `${t.scheme}://127.0.0.1:${t.local_port}` }).catch(fail),
          text: "Open",
        }),
        h("button", { class: "btn btn-plain btn-small", text: "Edit",
                      onclick: () => tunnelSheet(p, t) }))));
  }));
}

async function refreshTerminalPreview(p) {
  try {
    const cmd = await invoke("terminal_preview", {
      profileId: p.id,
      includeTunnels: $("term-tunnels").checked,
    });
    $("terminal-preview").textContent = cmd;
  } catch { /* preview only — never block the UI on it */ }
}

/* ── formatting ───────────────────────────────────────────────────────── */

const basename = (p) => p.split(/[\\/]/).pop();
const escapeHtml = (s) => s.replace(/[&<>"]/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

/* ── actions ──────────────────────────────────────────────────────────── */

function select(id) {
  if (id !== state.selectedId) {
    state.authOpen = false;
    $("run-output").hidden = true;
    $("run-output").textContent = "";
    $("run-input").value = "";
  }
  state.selectedId = id;
  renderSidebar();
  renderDetail();
  if (id) loadPublish(id);
  if (id) invoke("remote_description", { profileId: id })
    .then((d) => { if (d) { state.descriptions.set(id, d); renderDetail(); } })
    .catch(() => {});
}

async function reloadProfiles() {
  try {
    state.profiles = await invoke("list_profiles");
  } catch (e) { fail(e); return; }
  // The arrangement belongs to the .ssh location, so it can change with it.
  await reloadLayout();
  if (state.selectedId && !state.profiles.some((p) => p.id === state.selectedId)) {
    // Through select(), so the next connection does not inherit the last
    // one's command output, and its share-by-link state is fetched.
    const next = state.profiles[0]?.id ?? null;
    state.selectedId = null;
    select(next);
    return;
  }
  renderSidebar();
  renderDetail();
}

async function reloadKeys() {
  try {
    state.keys = await invoke("list_keys");
  } catch (e) {
    state.keys = [];
    fail(e);
  }
}
