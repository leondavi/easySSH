/* connection.js — ssh config locations, settings and the terminal picker,
   status/probe reloads, connect and disconnect, first-run key install, and
   the public-key viewer and key-generation sheets. */

/* ── ssh config locations ─────────────────────────────────────────────── */

async function reloadLocations() {
  try {
    state.locations = await invoke("list_ssh_locations");
    state.location = await invoke("active_ssh_location");
  } catch (e) {
    state.locations = [];
    state.location = null;
    fail(e);
  }
  renderLocationPicker();
}

async function reloadSettings() {
  try {
    const s = await invoke("app_settings");
    state.showConfigHosts = s.show_config_hosts !== false;
    state.autoRestore = s.auto_restore_tunnels !== false;
    state.terminal = s.terminal ?? "";
  } catch { /* keep the current value */ }
  try {
    state.terminals = await invoke("list_terminals");
  } catch { state.terminals = []; }
  $("show-config-hosts").checked = state.showConfigHosts;
  $("auto-restore").checked = state.autoRestore;
  renderTerminalPicker();
}

function renderTerminalPicker() {
  // A choice that has since been uninstalled is opened as Automatic, so say so.
  const current = state.terminals.some((t) => t.id === state.terminal) ? state.terminal : "";
  const item = (id, name) => h("button", {
    class: "menu-item", role: "menuitemradio", "aria-checked": String(id === current),
    onclick: () => chooseTerminal(id),
  }, h("span", { class: "menu-check", "aria-hidden": "true",
       html: '<svg viewBox="0 0 16 16"><path d="M3.5 8.5 6.5 11.5 12.5 4.5"/></svg>' }),
     h("span", { class: "menu-text", text: name }));
  $("terminal-menu-items").replaceChildren(
    item("", "Automatic"),
    ...state.terminals.map((t) => item(t.id, t.name)));
}

function setTerminalMenu(open, focusItem = false) {
  $("terminal-menu").hidden = !open;
  $("terminal-more").setAttribute("aria-expanded", String(open));
  if (open && focusItem) $("terminal-menu").querySelector('[aria-checked="true"]')?.focus();
}

async function chooseTerminal(id) {
  setTerminalMenu(false);
  const previous = state.terminal;
  state.terminal = id;
  renderTerminalPicker();
  try {
    await invoke("set_terminal", { id: id || null });
    const name = state.terminals.find((t) => t.id === id)?.name;
    toast(name ? `Terminal opens in ${name}` : "easySSH picks the terminal");
  } catch (err) {
    state.terminal = previous;
    renderTerminalPicker();
    fail(err);
  }
}

async function reloadConfigHosts() {
  try {
    state.configHosts = await invoke("list_ssh_hosts");
  } catch {
    state.configHosts = [];
  }
  renderLocationPicker();
}

function renderLocationPicker() {
  const sel = $("ssh-location");
  const active = state.location?.dir ?? "";

  sel.replaceChildren(...state.locations.map((l) => h("option", {
    value: l.dir,
    selected: l.dir === active,
    // Missing directories stay listed so the user can see what was looked for.
    // Only the name fits the narrow picker; the counts are in the summary
    // line under it and in the tooltip.
    text: `${l.label}${l.dir_exists ? "" : " — not found"}`,
    title: l.dir_exists
      ? `${l.dir}\n${plural(l.key_count, "key")}, ${plural(l.host_count, "host")}`
      : `${l.dir} does not exist`,
  })));
  if (active) sel.value = active;
  $("remove-location-btn").hidden = !state.location?.added;

  // Always say what the current selection produced — including when it
  // produced nothing, so an empty list reads as an answer rather than a
  // failure to update.
  const fromConfig = state.showConfigHosts
    ? state.profiles.filter((p) => p.from_config).length
    : 0;
  const loc = state.location;
  const n = state.configHosts.length;
  const summary = $("location-summary");

  if (!loc) {
    summary.textContent = "";
  } else if (!loc.dir_exists) {
    summary.textContent = "This directory does not exist.";
  } else if (!loc.config_exists) {
    summary.textContent = "No config file in this directory.";
  } else if (n === 0) {
    summary.textContent = "No hosts defined in this config.";
  } else {
    const keys = state.locations.find((l) => l.dir === loc.dir)?.key_count;
    summary.textContent =
      (keys != null ? `${plural(keys, "key")}  ·  ` : "") +
      `${n} host${n === 1 ? "" : "s"} in config  ·  ` +
      (state.showConfigHosts
        ? (fromConfig ? `${fromConfig} shown below` : "all already saved")
        : "hidden");
  }
}

/** Add a folder holding an ssh config to the picker, and switch to it. */
async function addLocation() {
  try {
    const picked = await invoke("pick_local_path", {
      kind: "folder",
      title: "Choose a folder that holds an ssh config",
      startIn: state.location?.dir ?? null,
    });
    if (!picked) return;
    const loc = await invoke("add_ssh_location", { dir: picked });
    await reloadLocations();
    if (loc.dir !== state.location?.dir) await switchLocation(loc.dir);
  } catch (e) { fail(e); }
}

/** Take the added folder in focus out of the picker, going back to the
 *  default location first. Nothing on disk changes. */
async function removeLocation() {
  const loc = state.location;
  if (!loc?.added) return;
  try {
    // A refused switch (connections still open) has already said why; going
    // on to remove the location would only add a second, confusing error.
    if (!await switchLocation(null)) return;
    await invoke("remove_ssh_location", { dir: loc.dir });
    await reloadLocations();
    toast(`Removed ${loc.dir} from the list. Its files are untouched.`);
  } catch (e) { fail(e); }
}

async function switchLocation(dir) {
  try {
    state.location = await invoke("set_ssh_location", { dir: dir || null });
    await reloadLocations();      // key and host counts change with the selection
    await reloadKeys();
    await reloadProfiles();       // the config's hosts appear as connections
    await reloadConfigHosts();

    const shown = state.profiles.filter((p) => p.from_config).length;
    toast(shown
      ? `${state.location.dir} — ${shown} connection${shown === 1 ? "" : "s"} from this config`
      : `${state.location.dir} — no connections defined in this config`);
    return true;
  } catch (e) {
    fail(e);
    // Put the picker back on the location actually in use.
    renderLocationPicker();
    return false;
  }
}

async function reloadProbes() {
  try {
    for (const pr of await invoke("probe_statuses")) state.probes.set(pr.profile_id, pr);
    renderSidebar();
    renderDetail();
  } catch { /* probes are advisory; never let them break the UI */ }
}

async function reloadStatuses() {
  try {
    const list = await invoke("session_statuses");
    // Polled every 2.5s while connected: rebuilding the detail pane when
    // nothing moved only costs work and steals focus from its controls.
    const same = list.every((s) =>
      JSON.stringify(state.statuses.get(s.profile_id)) === JSON.stringify(s));
    if (same) return;
    for (const s of list) state.statuses.set(s.profile_id, s);
    renderSidebar();
    renderDetail();
  } catch { /* transient */ }
}

async function saveProfile(profile) {
  const saved = await invoke("save_profile", { profile });
  await reloadProfiles();
  state.selectedId = saved.id;
  renderSidebar();
  renderDetail();
  return saved;
}

/* connect / disconnect */

async function toggleConnection() {
  const p = selected();
  if (!p) return;

  if (statusOf(p.id).connected) {
    try {
      await invoke("disconnect", { profileId: p.id });
      state.descriptions.delete(p.id);
      toast(`Disconnected from ${p.name}`);
    } catch (e) { fail(e); }
    return;
  }

  // Password auth, and passphrase-protected keys, need a secret from the user.
  const key = state.keys.find((k) => k.path === p.key_path);
  const needsSecret = p.auth === "password" || (p.auth === "key" && key?.encrypted);
  if (needsSecret) {
    secretSheet(p, key?.encrypted && p.auth === "key");
  } else {
    try { await doConnect(p, null); } catch (e) { fail(e); }
  }
}

/** Connect, returning false when the attempt was handed over to the
 *  changed-host-key sheet instead of failing. */
async function doConnect(p, secret) {
  state.connecting.add(p.id);
  renderDetail();
  try {
    let status;
    try {
      status = await invoke("connect", { profileId: p.id, secret });
    } catch (e) {
      if (await offerHostKeyFix(p, () => doConnect(p, secret))) return false;
      throw e;
    }
    state.statuses.set(p.id, status);
    const desc = await invoke("remote_description", { profileId: p.id });
    if (desc) state.descriptions.set(p.id, desc);
    await reloadProfiles();
    if (status.first_contact) {
      // Trust-on-first-use: say so plainly rather than trusting silently.
      toast(`Connected to ${p.name}. First time seeing this host — its key ` +
            `${status.server_fingerprint} was added to known_hosts.`, "success", 9000);
    } else {
      toast(`Connected to ${p.name}`, "success");
    }
    return true;
  } finally {
    state.connecting.delete(p.id);
    renderSidebar();
    renderDetail();
  }
}

/** For a connection an agent added, a plain warning above a password field:
 *  the agent chose where it points. */
function agentWarning(p) {
  return p.added_by
    ? h("p", { class: "agent-warn",
               text: `${p.added_by} added this connection. Your password will go to ${p.host} — only continue if you trust that server.` })
    : null;
}

function secretSheet(p, isPassphrase) {
  sheet((host, close) => {
    const input = h("input", { type: "password", autocomplete: "off",
                               placeholder: isPassphrase ? "Key passphrase" : "Password" });
    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Connect" });

    bindSubmit(go, err, async () => {
      // On false the changed-host-key sheet has replaced this one.
      if (await doConnect(p, input.value)) close();
    });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });

    mount(host,
      h("h2", { text: isPassphrase ? "Unlock private key" : `Sign in to ${p.name}` }),
      h("p", { class: "sheet-sub",
               text: isPassphrase
                 ? `${basename(p.key_path || "")} is protected by a passphrase.`
                 : `${p.username}@${p.host} — the password is used for this session only and is never saved.` }),
      agentWarning(p),
      ...field(isPassphrase ? "Passphrase" : "Password", input),
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  });
}

/* first-run key install */

/** Set Up, unless the server already lets a key on this machine in.
 *  Asking for a password to install a key the server already trusts would be
 *  a pointless round-trip, so look first. Running it again on a connection
 *  that is already set up goes straight to the sheet: that is how a
 *  different key gets installed. */
async function setupPasswordless(p) {
  if (!p.key_installed) {
    const btn = $("setup-btn");
    const was = btn.textContent;
    btn.disabled = true;
    btn.textContent = "Checking…";
    let found = null;
    try {
      found = await invoke("detect_passwordless", { profileId: p.id });
    } catch {
      // A changed host key would only stop Set Up too; offer that fix first.
      // Anything else falls through to the sheet, which reports it properly.
      if (await offerHostKeyFix(p, () => setupPasswordless(p))) return;
    }
    finally {
      btn.disabled = false;
      btn.textContent = was;
    }
    if (found) {
      await reloadKeys();
      await reloadProbes();
      await reloadProfiles();
      toast(`Passwordless login already works with ${basename(found)} — nothing to set up`, "success", 7000);
      return;
    }
  }
  setupSheet(p);
}

function setupSheet(p) {
  sheet((host, close) => {
    const pw = h("input", { type: "password", autocomplete: "off", placeholder: "Password" });

    const keySel = h("select", {});
    const rebuildKeys = () => {
      keySel.replaceChildren(...state.keys.map((k) => h("option", {
        value: k.path,
        selected: k.path === p.key_path,
        text: keyLabel(k),
      })));
      if (p.key_path) keySel.value = p.key_path;
    };
    rebuildKeys();

    // Proving the installed key works means logging in with it, which a
    // passphrase-protected key can only do unlocked. Asked for only then.
    const pass = h("input", { type: "password", autocomplete: "off", placeholder: "Key passphrase" });
    const passRows = field("Passphrase", pass, "Unlocks the key to check it logs in. Never written to disk.");
    const chosenEncrypted = () => !!state.keys.find((k) => k.path === keySel.value)?.encrypted;
    const showPass = () => { for (const row of passRows) row.hidden = !chosenEncrypted(); };
    keySel.addEventListener("change", showPass);
    showPass();

    const genBtn = h("button", { class: "btn btn-small", text: "Generate…",
      onclick: () => generateKeySheet(async (info) => {
        await reloadKeys();
        rebuildKeys();
        keySel.value = info.path;
        showPass();
      }, { stack: true }) });

    const err = h("div", { class: "sheet-error", hidden: true });
    const note = h("div", { class: "sheet-note", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Install Key" });

    bindSubmit(go, err, async () => {
      if (!keySel.value) throw "Choose or generate a key first.";
      const encrypted = chosenEncrypted();
      if (encrypted && !pass.value) throw "Enter the key's passphrase.";
      const result = await invoke("setup_key_auth", {
        profileId: p.id,
        password: pw.value,
        keyPath: keySel.value,
        passphrase: encrypted ? pass.value : null,
      });
      await reloadKeys();
      await reloadProfiles();
      note.textContent = result.already_worked
        ? `${p.host} already accepts that key, so nothing was installed and your password was not used.`
        : result.already_present
        ? `That key was already in authorized_keys on ${p.host}. Key login verified.`
        : `Key installed on ${p.host} and verified. Future connections will not ask for a password.`;
      note.hidden = false;
      go.hidden = true;
      cancel.textContent = "Done";
      toast("Passwordless login is set up", "success");
    });
    pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });
    pass.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });

    const cancel = h("button", { class: "btn", text: "Cancel", onclick: close });

    mount(host,
      h("h2", { text: "Set up passwordless login" }),
      h("p", { class: "sheet-sub",
               text: `easySSH signs in to ${p.username}@${p.host} with your password, appends the public key to the server's authorized_keys, then proves the key works by logging in again with it.` }),
      agentWarning(p),
      ...field("Password", pw, "Used once, for this setup only. Never written to disk."),
      ...field("Key", h("div", { class: "grow", style: "display:flex;gap:6px" }, keySel, genBtn)),
      ...passRows,
      note, err,
      h("div", { class: "sheet-actions" }, cancel, go));
  });
}

/* public key viewer */

async function showPublicKeySheet(path) {
  let text;
  try {
    text = await invoke("public_key_text", { path });
  } catch (e) { fail(e); return; }

  sheet((host, close) => {
    const box = h("textarea", { class: "key-text", readonly: true, spellcheck: "false" });
    box.value = text;

    const copy = h("button", { class: "btn btn-primary", text: "Copy" , onclick: async () => {
      try {
        await navigator.clipboard.writeText(text);
        copy.textContent = "Copied";
        setTimeout(() => { copy.textContent = "Copy"; }, 1400);
      } catch {
        // Clipboard can be refused; selecting the text is always available.
        box.select();
        toast("Press ⌘C / Ctrl+C to copy the selected text");
      }
    }});

    mount(host,
      h("h2", { text: "Public key" }),
      h("p", { class: "sheet-sub",
               text: `${basename(path)} — paste this line into ~/.ssh/authorized_keys on any server to allow passwordless login.` }),
      box,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Close", onclick: close }), copy));

    setTimeout(() => box.select(), 40);
  });
}

/* key generation */

function generateKeySheet(onCreated, opts) {
  sheet((host, close) => {
    const name = h("input", { type: "text", value: suggestKeyName(), spellcheck: "false" });
    const algo = h("select", {},
      h("option", { value: "ed25519", text: "Ed25519 — recommended" }),
      h("option", { value: "rsa", text: "RSA 4096 — maximum compatibility" }));
    const comment = h("input", { type: "text", value: `easySSH@${location.hostname || "local"}`, spellcheck: "false" });
    const pass = h("input", { type: "password", autocomplete: "new-password", placeholder: "Optional" });

    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Generate" });

    bindSubmit(go, err, async () => {
      const info = await invoke("generate_key", {
        name: name.value.trim(),
        algorithm: algo.value,
        comment: comment.value,
        passphrase: pass.value || null,
      });
      await reloadKeys();
      toast(`Created ${info.name}`, "success");
      close();
      onCreated?.(info);
    });

    mount(host,
      h("h2", { text: "Generate a new key pair" }),
      h("p", { class: "sheet-sub",
               text: `Written to ${state.location?.dir ?? "~/.ssh"} with the private key set to owner-only permissions.` }),
      ...field("File name", name, "The public half is saved alongside it as <name>.pub."),
      ...field("Type", algo),
      ...field("Comment", comment),
      ...field("Passphrase", pass, "A passphrase means easySSH asks to unlock the key on each connection."),
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  }, opts);
}

function suggestKeyName() {
  const base = "id_easyssh_ed25519";
  if (!state.keys.some((k) => k.name === base)) return base;
  for (let i = 2; i < 100; i++) {
    const n = `${base}_${i}`;
    if (!state.keys.some((k) => k.name === n)) return n;
  }
  return base;
}

async function browseForKey() {
  const p = selected();
  if (!p) return;
  try {
    // Whatever they picked is resolved and made usable before it is saved, so
    // a wrong pick fails here rather than at connect time.
    const info = await chooseKeyFile();
    if (!info) return;
    if (!state.keys.some((k) => k.path === info.path)) state.keys.push(info);
    await saveProfile({ ...p, key_path: info.path, auth: "key" });
    toast(`Using ${info.name}`);
  } catch (e) { fail(e); }
}
