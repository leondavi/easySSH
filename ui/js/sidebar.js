/* sidebar.js — the connection list: which connections show and in what
   order, rendering rows (and, through groups.js, group headers), the
   right-click menus, inline rename, and the sidebar's keyboard shortcuts.
   Moving rows lives in reorder.js; groups in groups.js. */

/* ── which connections, in what order ─────────────────────────────────── */

/** Connections the sidebar should list. Hosts that only exist in the ssh
 *  config can be hidden, leaving easySSH's own — but never one that is
 *  connected or selected, which would make it disappear mid-use. */
function listedProfiles() {
  if (state.showConfigHosts) return state.profiles;
  return state.profiles.filter((p) =>
    !p.from_config || statusOf(p.id).connected || p.id === state.selectedId);
}

/** The automatic order: live connections float to the top, then saved
 *  connections before hosts merely listed in the ssh config, then the most
 *  recently used. */
function autoCompare(a, b) {
  const live = Number(statusOf(b.id).connected) - Number(statusOf(a.id).connected);
  if (live) return live;
  // `from_config` is omitted from the wire format when false, so coerce
  // undefined to false rather than letting it become NaN.
  const owned = Number(!!a.from_config) - Number(!!b.from_config);
  if (owned) return owned;
  return (b.last_connected || 0) - (a.last_connected || 0) || a.name.localeCompare(b.name);
}

/** Names and hosts compare as people read them: case-insensitive, and with
 *  numbers by value, so "pool-2" comes before "pool-10". */
const natural = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });

/** The sorts the sidebar offers, by the id saved in ez_config.json. */
const SORTS = {
  custom: { label: "Custom", hint: "Drag to arrange" },
  name: { label: "Name", hint: "A to Z", compare: (a, b) => natural(a.name, b.name) },
  host: { label: "Host", hint: "Then user",
          compare: (a, b) => natural(a.host, b.host) || natural(a.username, b.username) || natural(a.name, b.name) },
  recent: { label: "Recently Used", hint: "Newest first",
            compare: (a, b) => (b.last_connected || 0) - (a.last_connected || 0) || natural(a.name, b.name) },
};

/** Connections in sidebar order. A chosen sort applies as is; the custom
 *  sort is the user's own arrangement once they have made one, the automatic
 *  order until then, and connections the arrangement does not mention yet —
 *  ones added since — follow it, in automatic order. */
function orderedProfiles(list = state.profiles) {
  const sorted = SORTS[state.sort]?.compare;
  if (sorted) return [...list].sort(sorted);
  const rank = new Map(state.order.map((id, i) => [id, i]));
  return [...list].sort((a, b) => {
    const ra = rank.get(a.id), rb = rank.get(b.id);
    if (ra !== undefined && rb !== undefined) return ra - rb;
    if (ra !== undefined) return -1;
    if (rb !== undefined) return 1;
    return autoCompare(a, b);
  });
}

/** The connections the sidebar shows right now, in order. A search matches
 *  the name, host, user and group. */
function shownProfiles() {
  const term = state.filter.trim().toLowerCase();
  return orderedProfiles(listedProfiles().filter((p) =>
    !term ||
    p.name.toLowerCase().includes(term) ||
    p.host.toLowerCase().includes(term) ||
    p.username.toLowerCase().includes(term) ||
    (groupOf(p) || "").toLowerCase().includes(term)));
}

/* ── rendering ────────────────────────────────────────────────────────── */

/** One connection's row. */
function profileRow(p) {
  const live = statusOf(p.id).connected;
  const key = `p:${p.id}`;
  const row = h("div", {
    class: `profile-row${p.id === state.selectedId ? " selected" : ""}` +
      `${state.picked.has(p.id) ? " picked" : ""}${key === state.menuFor ? " menu-target" : ""}`,
    onclick: (e) => {
      if (swallowClick) { swallowClick = false; return; }
      // A double click on the name renames, as in Finder's sidebar.
      if (e.detail === 2 && !e.metaKey && !e.ctrlKey && !e.shiftKey && e.target.closest(".profile-name")) {
        startRename(p.id);
        return;
      }
      rowClick(e, p.id);
    },
    oncontextmenu: (e) => {
      e.preventDefault();
      // A right-click inside a multiple choice acts on all of it.
      if (state.picked.size > 1 && state.picked.has(p.id)) openPickedMenu(e.clientX, e.clientY);
      else openRowMenu(p.id, e.clientX, e.clientY);
    },
    onpointerdown: rowPointerDown,
  },
    // Shown on hover: the row can be picked up and moved.
    h("span", { class: "drag-grip", "aria-hidden": "true", title: "Drag to reorder" }),
    h("span", { class: `profile-swatch${live ? " live" : ""}`,
                style: !live && p.color ? `background:${p.color}` : null }),
    // Long names are cut short in the row; the full name and target show on hover.
    h("div", { class: "profile-text", title: `${p.name}\n${sshTarget(p)}${groupOf(p) ? ` · ${groupOf(p)}` : ""}` },
      h("span", { class: "profile-name", text: p.name }),
      h("span", { class: "profile-sub" },
        // Hosts read from the ssh config say so on their second line, where
        // the tag costs the name nothing.
        p.from_config ? h("span", { class: "row-tag", title: "From your ssh config", text: "cfg" }) : null,
        sshTarget(p))),
    rowLamps(p));
  return h("li", { "data-key": key, "data-id": p.id }, row);
}

function renderSidebar() {
  // A rebuild mid-rename would throw away what is being typed, and one
  // mid-drag would drop the row out from under the pointer. Both re-render
  // when they finish.
  if (state.renaming || state.dragging) return;
  const list = $("profile-list");
  const shown = shownProfiles();
  const searching = !!state.filter.trim();

  const tipFor = lampTipFor;
  hideLampTip();
  list.replaceChildren(...layoutUnits(shown).map((u) => u.group
    ? renderGroup(u, u.members.map(profileRow), searching)
    : profileRow(u.profile)));

  restoreLampTip(tipFor);
  renderSidebarTip();
  $("sort-btn").hidden = state.profiles.length < 2;
  $("sidebar-empty").hidden = shown.length > 0;
  $("sidebar-empty").textContent = searching
    ? "No matches."
    : state.profiles.length
      ? "No saved connections — the hosts from your ssh config are hidden."
      : "No connections yet.";
}

const MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
const keyHint = (shift, arrow) => MAC
  ? `${shift ? "⇧" : ""}⌥${arrow}`
  : `${shift ? "Shift+" : ""}Alt+${arrow}`;
const copyHint = (shift) => MAC ? `${shift ? "⇧" : ""}⌘C` : `${shift ? "Ctrl+Shift+C" : "Ctrl+C"}`;
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Re-render the sidebar, sliding each row and group from where it was to
 *  where it is now, so a move reads as a move rather than a jump. */
function animateSidebar(change) {
  const list = $("profile-list");
  const tops = () => new Map([...list.querySelectorAll("li[data-key]")]
    // A row inside a folded group has no box; there is nothing to slide.
    .filter((li) => li.offsetParent)
    .map((li) => [li.dataset.key, li]));
  const before = new Map([...tops()].map(([k, li]) => [k, li.getBoundingClientRect().top]));
  change();
  if (reducedMotion()) return;
  for (const [k, li] of tops()) {
    const was = before.get(k);
    if (was === undefined) continue;
    const dy = was - li.getBoundingClientRect().top;
    if (Math.abs(dy) < 0.5) continue;
    li.animate([{ transform: `translateY(${dy}px)` }, { transform: "none" }],
      { duration: 260, easing: "cubic-bezier(0.2, 0.8, 0.2, 1)" });
  }
}

/** The element to highlight for a row (`p:<id>`) or a group (`g:<name>`). */
function keyTarget(key) {
  const li = $("profile-list").querySelector(`li[data-key="${CSS.escape(key)}"]`);
  return li?.querySelector(":scope > .profile-row, :scope > .group-head") ?? null;
}

/** A brief glow on a row or group that just moved or was renamed, so the eye
 *  finds it. */
function flashKey(key) {
  if (reducedMotion()) return;
  const el = keyTarget(key);
  el?.classList.add("flash");
  setTimeout(() => el?.classList.remove("flash"), 700);
}
const flashRow = (id) => flashKey(`p:${id}`);

/* ── right-click menus ────────────────────────────────────────────────── */

/** Small 16×16 stroke icons for menu items. */
const GLYPH = {
  rename: "M11.1 2.2a1.6 1.6 0 0 1 2.3 0l.4.4a1.6 1.6 0 0 1 0 2.3L6 12.7 2.5 13.5l.8-3.5 7.8-7.8Z",
  up: "M8 3.5 3.5 8M8 3.5 12.5 8M8 3.5v9",
  down: "M8 12.5 3.5 8M8 12.5 12.5 8M8 12.5v-9",
  top: "M3.5 2.5h9M8 5.5 4.5 9M8 5.5 11.5 9M8 5.5v8",
  bottom: "M3.5 13.5h9M8 10.5 4.5 7M8 10.5 11.5 7M8 10.5v-8",
  auto: "M13 8a5 5 0 1 1-1.5-3.6M13 2.5v2.5h-2.5",
  copy: "M5.5 5.5V3.5a1 1 0 0 1 1-1h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-2M3.5 5.5h6a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-6a1 1 0 0 1-1-1v-6a1 1 0 0 1 1-1Z",
  command: "M3 4.5 6 7.5 3 10.5M7.5 11.5h5",
  terminal: "M2.5 3.5h11v9h-11zM4.5 6.5l2 1.5-2 1.5M8 10h3",
  group: "M2.5 4.5a1 1 0 0 1 1-1h3l1.5 1.5h4.5a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1v-7.5Z",
  ungroup: "M2.5 4.5a1 1 0 0 1 1-1h3l1.5 1.5h4.5a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1h-9a1 1 0 0 1-1-1v-7.5ZM6 9.5h4",
  collapse: "M4 6.5 8 10.5 12 6.5",
  check: "M3.5 8.5 6.5 11.5 12.5 4.5",
  none: "",
  expand: "M6.5 4 10.5 8 6.5 12",
};

let rowMenu = null;

function closeRowMenu() {
  if (!rowMenu) return;
  rowMenu.remove();
  rowMenu = null;
  state.menuFor = null;
  $("profile-list").querySelectorAll(".menu-target")
    .forEach((el) => el.classList.remove("menu-target"));
}

/** Open a menu at the pointer for the row or group `key`. `entries` holds
 *  `{ label, glyph, keys, action, disabled }` items, `"sep"` for a divider,
 *  `{ foot }` for a closing tip, and null for an item left out. */
function popupMenu(x, y, key, head, entries) {
  closeRowMenu();
  if (state.renaming) return;

  const icon = (d) => h("span", { class: "menu-icon", html:
    `<svg viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>` });
  const build = (e) => {
    if (!e) return null;
    if (e === "sep") return h("div", { class: "menu-sep", role: "separator" });
    if (e.foot) return h("div", { class: "menu-foot", text: e.foot });
    return h("button", {
      class: "menu-item", role: "menuitem", disabled: !!e.disabled,
      onclick: () => { closeRowMenu(); e.action(); },
    }, icon(e.glyph), h("span", { class: "menu-text", text: e.label }),
       e.keys ? h("kbd", { class: "menu-keys", text: e.keys }) : null);
  };

  rowMenu = h("div", { class: "menu context-menu", role: "menu", tabindex: "-1" },
    h("div", { class: "menu-head" },
      h("span", { class: "menu-head-name", text: head.name }),
      h("span", { class: "menu-head-sub", text: head.sub })),
    ...entries.map(build));

  rowMenu.addEventListener("keydown", (e) => {
    const items = [...rowMenu.querySelectorAll(".menu-item:not(:disabled)")];
    const at = items.indexOf(document.activeElement);
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeRowMenu(); }
    else if (e.key === "ArrowDown") { e.preventDefault(); items[(at + 1) % items.length]?.focus(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); items[(at - 1 + items.length) % items.length]?.focus(); }
  });

  document.body.append(rowMenu);
  // Open at the pointer, kept inside the window.
  const r = rowMenu.getBoundingClientRect();
  const left = Math.min(x, innerWidth - r.width - 8);
  const top = y + r.height + 8 > innerHeight ? Math.max(8, y - r.height) : y;
  rowMenu.style.left = `${Math.max(8, left)}px`;
  rowMenu.style.top = `${top}px`;
  rowMenu.style.transformOrigin = `${x - left}px ${y > top ? "bottom" : "top"}`;
  rowMenu.focus();

  state.menuFor = key;
  if (key) keyTarget(key)?.classList.add("menu-target");
}

function openRowMenu(id, x, y) {
  const p = state.profiles.find((q) => q.id === id);
  if (!p) return;
  const key = `p:${id}`;
  const { first, last } = placeOf(key);
  const group = groupOf(p);
  popupMenu(x, y, key, { name: p.name, sub: group ? `${sshTarget(p)} · ${group}` : sshTarget(p) }, [
    { label: "Copy user@host", glyph: GLYPH.copy, keys: copyHint(false),
      action: () => copyText(sshTarget(p), "user@host copied to clipboard") },
    { label: "Copy SSH Command", glyph: GLYPH.command, keys: copyHint(true),
      action: () => copySshCommand(p) },
    { label: "Open Terminal", glyph: GLYPH.terminal, action: () => openTerminals([id]) },
    "sep",
    { label: "Rename…", glyph: GLYPH.rename, keys: MAC ? "" : "F2", action: () => startRename(id) },
    { label: group ? "Change Group…" : "Add to Group…", glyph: GLYPH.group, action: () => groupSheet(p) },
    group ? { label: "Remove from Group", glyph: GLYPH.ungroup,
              action: () => fileInGroup(id, null).catch(fail) } : null,
    "sep",
    { label: "Move Up", glyph: GLYPH.up, keys: keyHint(false, "↑"), action: () => moveProfile(id, "up"), disabled: first },
    { label: "Move Down", glyph: GLYPH.down, keys: keyHint(false, "↓"), action: () => moveProfile(id, "down"), disabled: last },
    { label: "Move to Top", glyph: GLYPH.top, keys: keyHint(true, "↑"), action: () => moveProfile(id, "top"), disabled: first },
    { label: "Move to Bottom", glyph: GLYPH.bottom, keys: keyHint(true, "↓"), action: () => moveProfile(id, "bottom"), disabled: last },
    state.sort === "custom" && state.order.length ? "sep" : null,
    state.sort === "custom" && state.order.length
      ? { label: "Use Automatic Order", glyph: GLYPH.auto, action: useAutomaticOrder } : null,
    { foot: `Tip: drag to reorder${group ? " within the group" : ""} · ${MAC ? "⌘" : "Ctrl"}-click to select several` },
  ]);
}

document.addEventListener("pointerdown", (e) => {
  if (rowMenu && !rowMenu.contains(e.target)) closeRowMenu();
}, true);
window.addEventListener("blur", closeRowMenu);
window.addEventListener("resize", closeRowMenu);
document.querySelector(".sidebar-scroll")?.addEventListener("scroll", closeRowMenu);

/* ── inline rename ────────────────────────────────────────────────────── */

function startRename(id) {
  closeRowMenu();
  if (state.renaming) return;
  const p = state.profiles.find((q) => q.id === id);
  if (!p) return;
  // A connection in a folded group has no row to type into; open the group.
  const group = groupOf(p);
  if (group && state.collapsed.has(group)) toggleGroup(group, true);
  renderSidebar();
  const li = $("profile-list").querySelector(`li[data-id="${CSS.escape(id)}"]`);
  if (!li) return;

  state.renaming = id;
  const row = li.querySelector(".profile-row");
  const input = h("input", {
    class: "profile-rename", value: p.name, maxlength: "80",
    spellcheck: "false", autocomplete: "off", "aria-label": "Connection name",
  });
  row.querySelector(".profile-name").replaceWith(input);
  row.classList.add("renaming");
  input.focus();
  input.select();

  let settled = false;
  const finish = async (commit, fromBlur = false) => {
    if (settled) return;
    settled = true;
    const name = input.value.trim();
    if (commit && name && name !== p.name) {
      input.disabled = true;
      try {
        await invoke("rename_profile", { profileId: id, name });
      } catch (e) {
        fail(e);
        if (fromBlur) {
          // Clicking away from a name that cannot be saved gives up on it.
          // Pulling focus back made every click elsewhere retry the same
          // failing name; only Escape got out.
          state.renaming = null;
          renderSidebar();
          return;
        }
        // Keep the field open so the name can be corrected rather than retyped.
        settled = false;
        input.disabled = false;
        input.focus();
        return;
      }
      state.renaming = null;
      await reloadProfiles();
      flashRow(id);
      return;
    }
    state.renaming = null;
    renderSidebar();
  };

  input.addEventListener("keydown", (e) => {
    e.stopPropagation();
    if (e.key === "Enter") { e.preventDefault(); finish(true); }
    else if (e.key === "Escape") { e.preventDefault(); finish(false); }
  });
  input.addEventListener("blur", () => finish(true, true));
  for (const ev of ["click", "pointerdown", "contextmenu"]) {
    input.addEventListener(ev, (e) => e.stopPropagation());
  }
}

/* ── keyboard ─────────────────────────────────────────────────────────────
   For the selected connection, when no field has focus:
   ⌥↑ / ⌥↓ move it, with ⇧ to the ends;  F2 renames it;
   ⌘C copies user@host, and ⇧⌘C the full ssh command (Ctrl on other systems).
   ⌘C only acts when nothing is selected on the page, so copying text the
   user highlighted works as it always did. */

document.addEventListener("keydown", (e) => {
  const inField = !!e.target.closest?.("input, textarea, select, [contenteditable]");
  const free = !currentSheet && !state.renaming && !rowMenu && !inField;
  const p = selected();
  if (!free || !p) return;

  if (e.key === "F2" && !e.altKey && !e.metaKey && !e.ctrlKey) {
    e.preventDefault();
    startRename(p.id);
    return;
  }

  const cmd = MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
  if (cmd && !e.altKey && (e.key || "").toLowerCase() === "c" && !String(getSelection() || "")) {
    e.preventDefault();
    const many = pickedIds();
    if (e.shiftKey) many.length ? copySshCommands(many) : copySshCommand(p);
    else if (many.length) {
      const targets = many.map((id) => sshTarget(state.profiles.find((q) => q.id === id)));
      copyText(targets.join("\n"), `${targets.length} user@host lines copied to clipboard`);
    } else copyText(sshTarget(p), "user@host copied to clipboard");
    return;
  }

  if (!e.altKey || e.metaKey || e.ctrlKey) return;
  if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
  e.preventDefault();
  const up = e.key === "ArrowUp";
  moveProfile(p.id, e.shiftKey ? (up ? "top" : "bottom") : (up ? "up" : "down"));
});

/* ── the one-time tip ─────────────────────────────────────────────────────
   Right-click, dragging and ⌘-click are invisible until someone tries them,
   so the list says so once, under the connections, until dismissed. */

function renderSidebarTip() {
  const show = !loadPref("sidebarTipSeen", false) && state.profiles.length > 1;
  $("sidebar-tip").hidden = !show;
  if (show) {
    $("sidebar-tip-text").textContent =
      `Right-click a connection for more · drag to reorder · ${MAC ? "⌘" : "Ctrl"}-click to select several`;
  }
}

$("dismiss-tip-btn").addEventListener("click", () => {
  savePref("sidebarTipSeen", true);
  renderSidebarTip();
});

/* ── resizing the sidebar ─────────────────────────────────────────────────
   Long connection names were cut short at the fixed width. The edge of the
   sidebar can be dragged (or moved with ←/→ when focused) between the two
   limits below, and the width is remembered; double-click resets it. */

const SIDEBAR_MIN = 220, SIDEBAR_MAX = 440, SIDEBAR_DEFAULT = 272;

function setSidebarWidth(px, save = true) {
  const w = Math.round(Math.min(SIDEBAR_MAX, Math.max(SIDEBAR_MIN, px)));
  document.documentElement.style.setProperty("--sidebar-w", `${w}px`);
  if (save) savePref("sidebarWidth", w);
}
setSidebarWidth(loadPref("sidebarWidth", SIDEBAR_DEFAULT), false);

$("sidebar-resizer").addEventListener("pointerdown", (e) => {
  if (e.button !== 0) return;
  e.preventDefault();
  const handle = e.currentTarget;
  handle.setPointerCapture(e.pointerId);
  document.body.classList.add("is-resizing");
  const move = (ev) => setSidebarWidth(ev.clientX, false);
  const up = (ev) => {
    handle.removeEventListener("pointermove", move);
    handle.removeEventListener("pointerup", up);
    document.body.classList.remove("is-resizing");
    setSidebarWidth(ev.clientX);
  };
  handle.addEventListener("pointermove", move);
  handle.addEventListener("pointerup", up);
});
$("sidebar-resizer").addEventListener("dblclick", () => setSidebarWidth(SIDEBAR_DEFAULT));
$("sidebar-resizer").addEventListener("keydown", (e) => {
  if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
  e.preventDefault();
  const now = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--sidebar-w"), 10) || SIDEBAR_DEFAULT;
  setSidebarWidth(now + (e.key === "ArrowRight" ? 16 : -16));
});
