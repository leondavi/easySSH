/* selection.js — choosing several connections at once and acting on all of
   them. ⌘-click (Ctrl-click elsewhere) adds or removes a connection, ⇧-click
   picks the range from the last one chosen, and a plain click goes back to a
   single selection. With several chosen, the Terminal button opens one
   terminal per connection and Copy SSH copies every command.

   `state.selectedId` stays the connection the detail pane shows; the set of
   chosen ones is `state.picked`, which holds two or more ids or none. */

/** The ids chosen, in sidebar order; empty for a single selection. */
function pickedIds() {
  if (state.picked.size < 2) return [];
  const order = flattenUnits(layoutUnits());
  return order.filter((id) => state.picked.has(id));
}

/** A click on a connection row, with the modifier keys deciding what it does. */
function rowClick(e, id) {
  const toggle = MAC ? e.metaKey : e.ctrlKey;
  if (toggle) { togglePick(id); return; }
  if (e.shiftKey && state.selectedId) { pickRange(state.anchorId || state.selectedId, id); return; }
  state.picked.clear();
  state.anchorId = id;
  select(id);
}

function togglePick(id) {
  if (!state.picked.size && state.selectedId) state.picked.add(state.selectedId);
  if (state.picked.has(id)) {
    state.picked.delete(id);
    if (state.picked.size < 2) state.picked.clear();
    // Taking the shown connection out moves the detail pane to another one.
    if (id === state.selectedId) select(pickedIds().at(-1) || [...state.picked][0] || state.selectedId);
    else { renderSidebar(); renderSelection(); }
    return;
  }
  state.picked.add(id);
  state.anchorId = id;
  select(id);
}

/** Choose every row on screen from `from` to `to`. Rows folded inside a
 *  closed group are not on screen, so they are not picked. */
function pickRange(from, to) {
  const ids = [...$("profile-list").querySelectorAll("li[data-id]")]
    .filter((li) => li.offsetParent)
    .map((li) => li.dataset.id);
  let a = ids.indexOf(from), b = ids.indexOf(to);
  if (a < 0 || b < 0) { state.picked.clear(); select(to); return; }
  if (a > b) [a, b] = [b, a];
  state.picked = new Set(ids.slice(a, b + 1));
  if (state.picked.size < 2) state.picked.clear();
  select(to);
}

function clearPicked() {
  if (!state.picked.size) return;
  state.picked.clear();
  renderSidebar();
  renderSelection();
}

/** Bring the selection bar and the header buttons in line with what is
 *  chosen. Connections deleted meanwhile drop out of the choice. */
function renderSelection() {
  for (const id of state.picked) {
    if (!state.profiles.some((p) => p.id === id)) state.picked.delete(id);
  }
  if (state.picked.size < 2) state.picked.clear();
  const n = pickedIds().length;
  $("selection-bar").hidden = n < 2;
  $("selection-count-badge").textContent = String(n);
  $("selection-count").textContent = "connections selected";
  $("open-terminals-label").textContent = `Open ${n} Terminals`;
  $("terminal-label").textContent = n > 1 ? `${n} Terminals` : "Terminal";
  $("terminal-btn").title = n > 1
    ? `Open a terminal for each of the ${n} selected connections`
    : "Open a terminal connected to this server";
  $("copy-ssh-label").textContent = n > 1 ? `Copy ${n}` : "Copy SSH";
  $("copy-ssh-btn").title = n > 1
    ? `Copy the ssh commands of the ${n} selected connections, one per line`
    : "Copy the ssh command to the clipboard";
}

/** Open one terminal per connection, one after another: terminal apps
 *  driven through AppleScript misbehave when asked for several windows at
 *  once. Tunnels are left out, since sessions forwarding the same local
 *  ports would fight over them. */
async function openTerminals(ids) {
  const list = ids.map((id) => state.profiles.find((p) => p.id === id)).filter(Boolean);
  if (!list.length) return;
  if (list.length === 1) {
    try {
      await invoke("open_terminal", { profileId: list[0].id, includeTunnels: $("term-tunnels").checked });
    } catch (e) { fail(e); }
    return;
  }
  const opening = toast(`Opening ${list.length} terminals…`, "", 60000);
  const failed = [];
  for (const p of list) {
    try {
      await invoke("open_terminal", { profileId: p.id, includeTunnels: false });
    } catch (e) {
      failed.push(`${p.name}: ${typeof e === "string" ? e : e?.message ?? e}`);
    }
  }
  opening.dismiss();
  if (failed.length) fail(`${failed.length} of ${list.length} terminals did not open:\n${failed.join("\n")}`);
  else toast(`Opened ${list.length} terminals`, "success");
}

/** Copy the ssh command of every chosen connection, one per line. */
async function copySshCommands(ids) {
  try {
    const lines = [];
    for (const id of ids) {
      lines.push(await invoke("terminal_preview", { profileId: id, includeTunnels: false }));
    }
    await copyText(lines.join("\n"), `${ids.length} ssh commands copied to clipboard`);
  } catch (e) { fail(e); }
}

/** The menu for a right-click on a row that is part of a multiple choice. */
function openPickedMenu(x, y) {
  const ids = pickedIds();
  const names = ids.map((id) => state.profiles.find((p) => p.id === id)?.name).filter(Boolean);
  popupMenu(x, y, null, { name: `${ids.length} connections`, sub: names.slice(0, 3).join(", ") + (names.length > 3 ? "…" : "") }, [
    { label: `Open ${ids.length} Terminals`, glyph: GLYPH.terminal, action: () => openTerminals(ids) },
    { label: `Copy ${ids.length} SSH Commands`, glyph: GLYPH.copy, action: () => copySshCommands(ids) },
    "sep",
    { label: `Add ${ids.length} to Group…`, glyph: GLYPH.group, action: () => groupSheet(ids) },
    "sep",
    { label: "Clear Selection", glyph: GLYPH.none, keys: "Esc", action: clearPicked },
  ]);
}

document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || currentSheet || rowMenu || state.renaming || !state.picked.size) return;
  if (e.target.closest?.("input, textarea, select, [contenteditable]")) return;
  e.preventDefault();
  clearPicked();
});
