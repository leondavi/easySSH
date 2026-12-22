/* wiring.js — binds the static controls in index.html (toolbar, detail pane
   buttons, Authentication card, terminal menu) to the functions defined in
   the files loaded before it, plus the quick command runner. */

/* ── wiring ───────────────────────────────────────────────────────────── */

$("search").addEventListener("input", (e) => { state.filter = e.target.value; renderSidebar(); });
$("new-profile").addEventListener("click", () => profileSheet(null));
$("empty-new").addEventListener("click", () => profileSheet(null));
$("manage-keys").addEventListener("click", keysSheet);
$("manage-hosts").addEventListener("click", knownHostsSheet);
$("hostkey-btn").addEventListener("click", async () => {
  const p = selected();
  if (p && !(await offerHostKeyFix(p, null))) {
    // Fixed elsewhere in the meantime (e.g. `ssh-keygen -R`).
    await reloadProbes();
    renderDetail();
  }
});
$("connect-btn").addEventListener("click", toggleConnection);
$("edit-btn").addEventListener("click", () => selected() && profileSheet(selected()));

/* Quick command runner — handy for checking what is listening before
   pointing a tunnel at it. */
async function runQuickCommand() {
  const p = selected();
  const command = $("run-input").value.trim();
  if (!p || !command) return;

  const out = $("run-output");
  const btn = $("run-btn");
  // Enter while a command is still running. A flag rather than the button's
  // state: every status poll re-renders the pane, which re-enabled the button.
  if (state.runBusy || btn.disabled) return;
  state.runBusy = true;
  btn.disabled = true;
  out.hidden = false;
  out.className = "run-output mono";
  out.textContent = "Running…";

  try {
    const r = await invoke("run_command", { profileId: p.id, command });
    if (state.selectedId !== p.id) return;   // user moved on; not this pane's output
    const parts = [];
    if (r.stdout.trim()) parts.push(r.stdout.replace(/\s+$/, ""));
    if (r.stderr.trim()) parts.push(r.stderr.replace(/\s+$/, ""));

    if (parts.length) {
      // A non-zero status matters even when there is output to show.
      if (r.code !== 0) parts.push(`\n[exit status ${r.code}]`);
      out.textContent = parts.join("\n");
    } else {
      // Never leave the user staring at a blank box: the exit status is the
      // only clue about why a command printed nothing.
      out.textContent = r.code === 0
        ? "The command ran and exited 0 without printing anything."
        : `The command printed nothing and exited with status ${r.code}.` +
          (r.code === 127 ? " Status 127 usually means the command was not found." : "");
    }
    out.classList.toggle("failed", r.code !== 0);
  } catch (e) {
    out.textContent = typeof e === "string" ? e : String(e);
    out.classList.add("failed");
  } finally {
    state.runBusy = false;
    btn.disabled = !statusOf(p.id).connected;
  }
}

$("run-btn").addEventListener("click", runQuickCommand);
$("run-input").addEventListener("keydown", (e) => { if (e.key === "Enter") runQuickCommand(); });
$("delete-btn").addEventListener("click", () => selected() && confirmDelete(selected()));
$("import-btn").addEventListener("click", () => selected() && importHost(selected()));
$("show-config-hosts").addEventListener("change", async (e) => {
  const show = e.target.checked;
  try {
    await invoke("set_show_config_hosts", { show });
    state.showConfigHosts = show;
  } catch (err) {
    e.target.checked = state.showConfigHosts;   // the setting did not stick
    fail(err);
  }
  renderSidebar();
  renderLocationPicker();
});
$("setup-btn").addEventListener("click", () => selected() && setupPasswordless(selected()));
$("add-tunnel").addEventListener("click", () => selected() && tunnelSheet(selected(), null));

/* Test the connection and rebuild whatever has stopped working, now rather
   than on the supervisor's own unhurried schedule. */
$("check-tunnels").addEventListener("click", async (e) => {
  // The status poll re-renders while this runs; without the flag the button
  // came back to life mid-check, and a second click left "Checking…" behind.
  if (state.checkBusy) return;
  const btn = e.currentTarget;
  state.checkBusy = true;
  btn.disabled = true;
  btn.textContent = "Checking…";
  try {
    await invoke("restore_tunnels", { profileId: state.selectedId });
    await reloadStatuses();
    toast("Tunnels checked");
  } catch (err) {
    fail(err);
  } finally {
    state.checkBusy = false;
    btn.textContent = "Check Now";
    btn.disabled = !statusOf(state.selectedId)?.connected;
  }
});

$("auto-restore").addEventListener("change", async (e) => {
  const enabled = e.target.checked;
  try {
    await invoke("set_auto_restore_tunnels", { enabled });
    state.autoRestore = enabled;
  } catch (err) {
    fail(err);
    e.target.checked = state.autoRestore;   // the setting did not stick
  }
});
$("auth-toggle").addEventListener("click", () => {
  // A forced-open card can still be collapsed; the next render re-opens it
  // while the problem remains, which is the behaviour we want.
  state.authOpen = $("auth-toggle").getAttribute("aria-expanded") !== "true";
  renderDetail();
});

$("browse-key").addEventListener("click", browseForKey);
$("show-key").addEventListener("click", () => {
  const p = selected();
  if (!p?.key_path) { toast("Choose a key first"); return; }
  showPublicKeySheet(p.key_path);
});
$("add-config-btn").addEventListener("click", () => selected() && addToConfigSheet(selected()));
$("ssh-location").addEventListener("change", (e) => switchLocation(e.target.value));
$("add-location-btn").addEventListener("click", addLocation);
$("remove-location-btn").addEventListener("click", removeLocation);
$("generate-key").addEventListener("click", () => generateKeySheet(async (info) => {
  const p = selected();
  if (p) await saveProfile({ ...p, auth: "key", key_path: info.path });
}));

$("key-select").addEventListener("change", async (e) => {
  const p = selected();
  if (!p || !e.target.value) return;
  try { await saveProfile({ ...p, key_path: e.target.value }); } catch (err) { fail(err); }
});

$("auth-seg").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-auth]");
  const p = selected();
  if (!btn || !p || btn.dataset.auth === p.auth) return;
  if (btn.dataset.auth === "key" && !p.key_path && !state.keys.length) {
    generateKeySheet(async (info) => { await saveProfile({ ...p, auth: "key", key_path: info.path }); });
    return;
  }
  try {
    await saveProfile({ ...p, auth: btn.dataset.auth, key_path: p.key_path || state.keys[0]?.path || null });
  } catch (err) { fail(err); }
});

$("terminal-btn").addEventListener("click", () => {
  const p = selected();
  if (!p) return;
  // Several connections chosen: one terminal each.
  const many = pickedIds();
  openTerminals(many.length ? many : [p.id]);
});

$("sort-btn").addEventListener("click", (e) => {
  e.stopPropagation();
  if (rowMenu) { closeRowMenu(); return; }
  openSortMenu();
});

$("copy-ssh-btn").addEventListener("click", () => {
  const p = selected();
  if (!p) return;
  const many = pickedIds();
  if (many.length) copySshCommands(many);
  else copySshCommand(p);
});

$("open-terminals-btn").addEventListener("click", () => openTerminals(pickedIds()));
$("copy-picked-btn").addEventListener("click", () => copySshCommands(pickedIds()));
$("group-picked-btn").addEventListener("click", () => groupSheet(pickedIds()));
$("clear-selection-btn").addEventListener("click", clearPicked);

$("copy-target-btn").addEventListener("click", () => {
  const p = selected();
  if (p) copyText(sshTarget(p), "user@host copied to clipboard");
});

$("terminal-more").addEventListener("click", (e) => {
  e.stopPropagation();
  setTerminalMenu($("terminal-menu").hidden);
});

$("terminal-more").addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") { e.preventDefault(); setTerminalMenu(true, true); }
});

document.addEventListener("click", (e) => {
  if (!$("terminal-menu").hidden && !$("terminal-more-wrap").contains(e.target)) setTerminalMenu(false);
});

$("terminal-menu").addEventListener("keydown", (e) => {
  const items = [...$("terminal-menu").querySelectorAll(".menu-item")];
  const i = items.indexOf(document.activeElement);
  if (e.key === "Escape") { e.preventDefault(); setTerminalMenu(false); $("terminal-more").focus(); }
  else if (e.key === "ArrowDown") { e.preventDefault(); items[(i + 1) % items.length]?.focus(); }
  else if (e.key === "ArrowUp") { e.preventDefault(); items[(i - 1 + items.length) % items.length]?.focus(); }
});

$("term-tunnels").addEventListener("change", () => {
  const p = selected();
  if (p) refreshTerminalPreview(p);
});
