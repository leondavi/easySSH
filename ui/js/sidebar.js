/* sidebar.js — the connection list: ordering, rendering, the row context
   menu, inline rename, drag-to-reorder and the keyboard move shortcuts. */

/* ── rendering: sidebar ───────────────────────────────────────────────── */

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

/** Connections in sidebar order: the user's own arrangement once they have
 *  made one, the automatic order until then. Connections the arrangement
 *  does not mention yet — ones added since — follow it, in automatic order. */
function orderedProfiles(list = state.profiles) {
  const rank = new Map(state.order.map((id, i) => [id, i]));
  return [...list].sort((a, b) => {
    const ra = rank.get(a.id), rb = rank.get(b.id);
    if (ra !== undefined && rb !== undefined) return ra - rb;
    if (ra !== undefined) return -1;
    if (rb !== undefined) return 1;
    return autoCompare(a, b);
  });
}

/** The rows the sidebar shows right now, in order. */
function shownProfiles() {
  const term = state.filter.trim().toLowerCase();
  return orderedProfiles(listedProfiles().filter((p) =>
    !term ||
    p.name.toLowerCase().includes(term) ||
    p.host.toLowerCase().includes(term) ||
    p.username.toLowerCase().includes(term)));
}

function renderSidebar() {
  // A rebuild mid-rename would throw away what is being typed, and one
  // mid-drag would drop the row out from under the pointer. Both re-render
  // when they finish.
  if (state.renaming || state.dragging) return;
  const list = $("profile-list");
  const shown = shownProfiles();

  list.replaceChildren(...shown.map((p) => {
    const live = statusOf(p.id).connected;
    const row = h("div", {
      class: `profile-row${p.id === state.selectedId ? " selected" : ""}${p.id === state.menuFor ? " menu-target" : ""}`,
      onclick: (e) => {
        if (swallowClick) { swallowClick = false; return; }
        // A double click on the name renames, as in Finder's sidebar.
        if (e.detail === 2 && e.target.closest(".profile-name")) { startRename(p.id); return; }
        select(p.id);
      },
      oncontextmenu: (e) => { e.preventDefault(); openRowMenu(p.id, e.clientX, e.clientY); },
      onpointerdown: (e) => rowPointerDown(e, p.id),
    },
      h("span", { class: `profile-swatch${live ? " live" : ""}`,
                  style: !live && p.color ? `background:${p.color}` : null }),
      h("div", { class: "profile-text" },
        h("span", { class: "profile-name", text: p.name }),
        h("span", { class: "profile-sub", text: `${p.username}@${p.host}` })),
      p.from_config ? h("span", { class: "row-tag", title: "From your ssh config", text: "cfg" }) : null,
      (() => {
        const l = leds(p);
        const shown = [l.connected, l.reachable, l.keyAuth, l.tunnel, l.restore].filter(Boolean);
        return h("span", {
          class: "row-leds",
          title: shown.map((x) => x.label + (x.note ? ` (${x.note})` : "")).join("\n"),
        }, ...shown.map((x) => h("span", { class: `led ${x.cls}` })));
      })());
    return h("li", { "data-id": p.id }, row);
  }));

  $("sidebar-empty").hidden = shown.length > 0;
  $("sidebar-empty").textContent = state.filter.trim()
    ? "No matches."
    : state.profiles.length
      ? "No saved connections — the hosts from your ssh config are hidden."
      : "No connections yet.";
}

/* ── sidebar: rename, reorder ─────────────────────────────────────────── */

const MAC = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
const keyHint = (shift, arrow) => MAC
  ? `${shift ? "⇧" : ""}⌥${arrow}`
  : `${shift ? "Shift+" : ""}Alt+${arrow}`;
const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

/** Set after a drag so the click the browser fires on release does not also
 *  select the row. */
let swallowClick = false;

/** Re-render the sidebar, sliding each row from where it was to where it is
 *  now, so a move reads as a move rather than a jump. */
function animateSidebar(change) {
  const list = $("profile-list");
  const before = new Map([...list.children].map((li) =>
    [li.dataset.id, li.getBoundingClientRect().top]));
  change();
  if (reducedMotion()) return;
  for (const li of list.children) {
    const was = before.get(li.dataset.id);
    if (was === undefined) continue;
    const dy = was - li.getBoundingClientRect().top;
    if (Math.abs(dy) < 0.5) continue;
    li.animate([{ transform: `translateY(${dy}px)` }, { transform: "none" }],
      { duration: 260, easing: "cubic-bezier(0.2, 0.8, 0.2, 1)" });
  }
}

/** A brief glow on a row that just moved or was renamed, so the eye finds it. */
function flashRow(id) {
  if (reducedMotion()) return;
  const row = $("profile-list").querySelector(`li[data-id="${CSS.escape(id)}"] .profile-row`);
  row?.classList.add("flash");
  setTimeout(() => row?.classList.remove("flash"), 700);
}

/** Store a new arrangement. `ids` is every current connection in its new
 *  order; ids from elsewhere (another .ssh location) keep their place after. */
async function applyOrder(ids, movedId) {
  const prev = state.order;
  const present = new Set(ids);
  state.order = [...ids, ...prev.filter((id) => !present.has(id))];
  animateSidebar(renderSidebar);
  if (movedId) flashRow(movedId);
  try {
    await invoke("set_profile_order", { order: state.order });
  } catch (e) {
    state.order = prev;
    animateSidebar(renderSidebar);
    fail(e);
  }
}

/** Move a connection among the rows on screen: `up`, `down`, `top`,
 *  `bottom`, or `{ anchor, after }` to land next to another row. With a
 *  search active, it moves past the neighbours you can see. */
function moveProfile(id, place) {
  const visible = shownProfiles().map((p) => p.id);
  const i = visible.indexOf(id);
  if (i < 0) return;
  let anchor, after;
  if (place === "up") { if (i === 0) return; anchor = visible[i - 1]; after = false; }
  else if (place === "down") { if (i === visible.length - 1) return; anchor = visible[i + 1]; after = true; }
  else if (place === "top") { if (i === 0) return; anchor = visible[0]; after = false; }
  else if (place === "bottom") { if (i === visible.length - 1) return; anchor = visible.at(-1); after = true; }
  else ({ anchor, after } = place);
  if (anchor === id) return;

  const all = orderedProfiles().map((p) => p.id).filter((x) => x !== id);
  all.splice(all.indexOf(anchor) + (after ? 1 : 0), 0, id);
  applyOrder(all, id);
}

async function useAutomaticOrder() {
  const prev = state.order;
  state.order = [];
  animateSidebar(renderSidebar);
  try {
    await invoke("set_profile_order", { order: [] });
    toast("Connections are back in automatic order");
  } catch (e) {
    state.order = prev;
    animateSidebar(renderSidebar);
    fail(e);
  }
}

/* context menu */

let rowMenu = null;

function closeRowMenu() {
  if (!rowMenu) return;
  rowMenu.remove();
  rowMenu = null;
  state.menuFor = null;
  $("profile-list").querySelector(".menu-target")?.classList.remove("menu-target");
}

function openRowMenu(id, x, y) {
  closeRowMenu();
  const p = state.profiles.find((q) => q.id === id);
  if (!p || state.renaming) return;
  const visible = shownProfiles().map((q) => q.id);
  const i = visible.indexOf(id);
  const first = i <= 0, last = i === visible.length - 1;

  const icon = (d) => h("span", { class: "menu-icon", html:
    `<svg viewBox="0 0 16 16" aria-hidden="true"><path d="${d}"/></svg>` });
  const item = (label, glyph, keys, action, disabled = false) =>
    h("button", {
      class: "menu-item", role: "menuitem", disabled,
      onclick: () => { closeRowMenu(); action(); },
    }, icon(glyph), h("span", { class: "menu-text", text: label }),
       keys ? h("kbd", { class: "menu-keys", text: keys }) : null);
  const sep = () => h("div", { class: "menu-sep", role: "separator" });

  rowMenu = h("div", { class: "menu context-menu", role: "menu", tabindex: "-1" },
    h("div", { class: "menu-head" },
      h("span", { class: "menu-head-name", text: p.name }),
      h("span", { class: "menu-head-sub", text: `${p.username}@${p.host}` })),
    item("Rename…", "M11.1 2.2a1.6 1.6 0 0 1 2.3 0l.4.4a1.6 1.6 0 0 1 0 2.3L6 12.7 2.5 13.5l.8-3.5 7.8-7.8Z", MAC ? "" : "F2", () => startRename(id)),
    sep(),
    item("Move Up", "M8 3.5 3.5 8M8 3.5 12.5 8M8 3.5v9", keyHint(false, "↑"), () => moveProfile(id, "up"), first),
    item("Move Down", "M8 12.5 3.5 8M8 12.5 12.5 8M8 12.5v-9", keyHint(false, "↓"), () => moveProfile(id, "down"), last),
    item("Move to Top", "M3.5 2.5h9M8 5.5 4.5 9M8 5.5 11.5 9M8 5.5v8", keyHint(true, "↑"), () => moveProfile(id, "top"), first),
    item("Move to Bottom", "M3.5 13.5h9M8 10.5 4.5 7M8 10.5 11.5 7M8 10.5v-8", keyHint(true, "↓"), () => moveProfile(id, "bottom"), last),
    state.order.length ? [sep(),
      item("Use Automatic Order", "M13 8a5 5 0 1 1-1.5-3.6M13 2.5v2.5h-2.5", "", useAutomaticOrder)] : null,
    h("div", { class: "menu-foot", text: "Tip: drag a connection to reorder it" }));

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

  state.menuFor = id;
  $("profile-list").querySelector(`li[data-id="${CSS.escape(id)}"] .profile-row`)
    ?.classList.add("menu-target");
}

document.addEventListener("pointerdown", (e) => {
  if (rowMenu && !rowMenu.contains(e.target)) closeRowMenu();
}, true);
window.addEventListener("blur", closeRowMenu);
window.addEventListener("resize", closeRowMenu);
document.querySelector(".sidebar-scroll")?.addEventListener("scroll", closeRowMenu);

/* inline rename */

function startRename(id) {
  closeRowMenu();
  if (state.renaming) return;
  const p = state.profiles.find((q) => q.id === id);
  if (!p) return;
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
  const finish = async (commit) => {
    if (settled) return;
    settled = true;
    const name = input.value.trim();
    if (commit && name && name !== p.name) {
      input.disabled = true;
      try {
        await invoke("rename_profile", { profileId: id, name });
      } catch (e) {
        // Keep the field open so the name can be corrected rather than retyped.
        fail(e);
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
  input.addEventListener("blur", () => finish(true));
  for (const ev of ["click", "pointerdown", "contextmenu"]) {
    input.addEventListener(ev, (e) => e.stopPropagation());
  }
}

/* drag to reorder */

function rowPointerDown(e, id) {
  if (e.button !== 0 || state.renaming || e.target.closest("input")) return;
  const li = e.currentTarget.closest("li");
  const startX = e.clientX, startY = e.clientY;
  let drag = null;

  const onMove = (ev) => {
    if (!drag) {
      if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
      drag = beginDrag(li, id, startY);
      if (!drag) { stop(); return; }
    }
    ev.preventDefault();
    drag.move(ev.clientY);
  };
  const onUp = () => {
    stop();
    if (drag) {
      swallowClick = true;
      setTimeout(() => { swallowClick = false; }, 0);
      drag.drop();
    }
  };
  const onCancel = () => { stop(); drag?.drop(true); };
  const stop = () => {
    window.removeEventListener("pointermove", onMove);
    window.removeEventListener("pointerup", onUp);
    window.removeEventListener("pointercancel", onCancel);
  };
  window.addEventListener("pointermove", onMove);
  window.addEventListener("pointerup", onUp);
  window.addEventListener("pointercancel", onCancel);
}

function beginDrag(li, id, startY) {
  const list = $("profile-list");
  const items = [...list.children];
  const from = items.indexOf(li);
  if (items.length < 2 || from < 0) return null;
  closeRowMenu();

  const scroller = list.closest(".sidebar-scroll");
  const box = () => scroller.getBoundingClientRect();
  // Positions in the scroller's content, so scrolling mid-drag is harmless.
  const contentY = (clientY) => clientY - box().top + scroller.scrollTop;
  const slots = items.map((el) => {
    const r = el.getBoundingClientRect();
    return { top: contentY(r.top), height: r.height };
  });
  const step = slots[1].top - slots[0].top;   // row height plus the gap
  const origin = contentY(startY);
  const minDy = slots[0].top - slots[from].top;
  const maxDy = slots.at(-1).top - slots[from].top;

  state.dragging = true;
  document.body.classList.add("is-reordering");
  list.classList.add("reordering");
  li.classList.add("dragging");

  let to = from, lastY = startY, raf = 0;

  const place = () => {
    const dy = Math.min(maxDy, Math.max(minDy, contentY(lastY) - origin));
    li.style.transform = `translateY(${dy}px)`;
    const centre = slots[from].top + slots[from].height / 2 + dy;
    to = from;
    for (let j = 0; j < items.length; j++) {
      const mid = slots[j].top + slots[j].height / 2;
      if (j < from && centre < mid) { to = j; break; }
      if (j > from && centre > mid) to = j;
    }
    items.forEach((el, j) => {
      if (j === from) return;
      const shift = j >= to && j < from ? step : j <= to && j > from ? -step : 0;
      el.style.transform = shift ? `translateY(${shift}px)` : "";
    });
  };

  // Scroll when the pointer nears an edge of a list taller than the window.
  const autoScroll = () => {
    const b = box();
    const edge = 32;
    const v = lastY < b.top + edge ? -(b.top + edge - lastY)
      : lastY > b.bottom - edge ? lastY - (b.bottom - edge) : 0;
    if (v) {
      scroller.scrollTop += Math.max(-14, Math.min(14, v / 2));
      place();
    }
    raf = requestAnimationFrame(autoScroll);
  };
  raf = requestAnimationFrame(autoScroll);

  return {
    move(clientY) { lastY = clientY; place(); },
    drop(cancelled = false) {
      cancelAnimationFrame(raf);
      const target = items[to]?.dataset.id;
      const finish = () => {
        state.dragging = false;
        document.body.classList.remove("is-reordering");
        list.classList.remove("reordering");
      };
      if (cancelled || to === from || !target) {
        // Glide back to where it started.
        li.classList.add("settling");
        for (const el of items) el.style.transform = "";
        setTimeout(() => {
          li.classList.remove("dragging", "settling");
          finish();
          renderSidebar();
        }, reducedMotion() ? 0 : 200);
        return;
      }
      finish();
      moveProfile(id, { anchor: target, after: to > from });
    },
  };
}

/* keyboard: ⌥↑ / ⌥↓ move the selected connection, with ⇧ to the ends;
   F2 renames it */

document.addEventListener("keydown", (e) => {
  if (e.key === "F2" && !e.altKey && !e.metaKey && !e.ctrlKey && !currentSheet && !state.renaming
      && !e.target.closest?.("input, textarea, select, [contenteditable]") && selected()) {
    e.preventDefault();
    startRename(selected().id);
    return;
  }
  if (!e.altKey || e.metaKey || e.ctrlKey) return;
  if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
  if (currentSheet || state.renaming || rowMenu) return;
  if (e.target.closest?.("input, textarea, select, [contenteditable]")) return;
  const p = selected();
  if (!p) return;
  e.preventDefault();
  const up = e.key === "ArrowUp";
  moveProfile(p.id, e.shiftKey ? (up ? "top" : "bottom") : (up ? "up" : "down"));
});
