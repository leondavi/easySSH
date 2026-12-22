/* reorder.js — arranging the sidebar: the stored order, moving a connection
   or a whole group (from the menu, the keyboard or by dragging), and going
   back to the automatic order.

   The order is one list of profile ids (`state.order`), saved with the sort
   in the location's ez_config.json. Groups have no order of their own:
   `arrange()` (groups.js) shows each one where its first member falls. So
   moving a group moves its members as one block, and every move below ends
   the same way, as a new id list handed to `applyOrder`.

   Moves are worked out from what is on screen, so moving a row while sorted
   by name starts the custom order from the sorted one, and switches to it. */

/** Load the sort and custom order of the focused .ssh location. */
async function reloadLayout() {
  try {
    const layout = await invoke("sidebar_layout");
    state.sort = SORTS[layout.sort] ? layout.sort : "custom";
    state.order = Array.isArray(layout.order) ? layout.order : [];
  } catch { /* keep the current arrangement */ }
  renderSortButton();
}

/** Show the current sort on the button beside "Connections". */
function renderSortButton() {
  $("sort-label").textContent = SORTS[state.sort].label;
  $("sort-btn").title = `Sorted: ${SORTS[state.sort].label}. Click to change.`;
}

/** Offer the sorts, the current one ticked. */
function openSortMenu() {
  const b = $("sort-btn").getBoundingClientRect();
  popupMenu(b.left, b.bottom + 4, null, { name: "Sort connections", sub: "Saved in ez_config.json" }, [
    ...Object.entries(SORTS).map(([id, s]) => ({
      label: s.label, keys: s.hint, glyph: id === state.sort ? GLYPH.check : GLYPH.none,
      action: () => setSort(id),
    })),
    { foot: "Groups are listed first in a sorted view. Dragging a connection switches to Custom." },
  ]);
}

async function setSort(sort) {
  if (sort === state.sort) return;
  const prev = state.sort;
  state.sort = sort;
  renderSortButton();
  animateSidebar(renderSidebar);
  try {
    await invoke("set_sort_mode", { sort });
  } catch (e) {
    state.sort = prev;
    renderSortButton();
    animateSidebar(renderSidebar);
    fail(e);
  }
}

/** Store a new arrangement. `ids` is every current connection in its new
 *  order; ids from elsewhere (another .ssh location) keep their place after.
 *  `movedKey` is the row (`p:<id>`) or group (`g:<name>`) to flash. */
async function applyOrder(ids, movedKey) {
  const prev = state.order, prevSort = state.sort;
  const present = new Set(ids);
  state.order = [...ids, ...prev.filter((id) => !present.has(id))];
  // Arranging by hand is the custom order; the backend switches too.
  state.sort = "custom";
  renderSortButton();
  animateSidebar(renderSidebar);
  if (movedKey) flashKey(movedKey);
  if (prevSort !== "custom") toast(`Switched to a custom order, starting from ${SORTS[prevSort].label}`);
  try {
    await invoke("set_profile_order", { order: state.order });
  } catch (e) {
    state.order = prev;
    state.sort = prevSort;
    renderSortButton();
    animateSidebar(renderSidebar);
    fail(e);
  }
}

/** Every connection's id in display order, with each group's members side
 *  by side. Moves start from this rather than the raw stored order: in the
 *  raw order a group's members can be scattered, and moving its first member
 *  down would then carry the whole group past rows in between. */
const arrangedIds = () => flattenUnits(layoutUnits());

/** Move a top-level row (an ungrouped connection, or a whole group) to just
 *  before or after another top-level row. */
function moveUnit(key, anchorKey, after) {
  if (key === anchorKey) return;
  const units = layoutUnits();
  const from = units.findIndex((u) => u.key === key);
  if (from < 0) return;
  const [unit] = units.splice(from, 1);
  const at = units.findIndex((u) => u.key === anchorKey);
  if (at < 0) return;
  units.splice(at + (after ? 1 : 0), 0, unit);
  applyOrder(flattenUnits(units), key);
}

/** Move a connection to just before or after another member of its group. */
function moveMember(id, anchorId, after) {
  if (id === anchorId) return;
  const ids = arrangedIds().filter((x) => x !== id);
  const at = ids.indexOf(anchorId);
  if (at < 0) return;
  ids.splice(at + (after ? 1 : 0), 0, id);
  applyOrder(ids, `p:${id}`);
}

/** Move `key` next to `anchorKey`. `group` names the group both are members
 *  of, or is null when both are top-level rows. */
function moveTo(key, anchorKey, after, group) {
  if (group) moveMember(key.slice(2), anchorKey.slice(2), after);
  else moveUnit(key, anchorKey, after);
}

/** The rows `key` steps between when moved: the top-level rows for an
 *  ungrouped connection or a group, or the other members for a connection in
 *  a group. Only rows on screen count, so with a search active a move steps
 *  past the neighbours you can see. */
function siblingsOf(key) {
  const units = layoutUnits(shownProfiles());
  if (units.some((u) => u.key === key)) return { keys: units.map((u) => u.key), group: null };
  const home = units.find((u) => u.group && u.members.some((p) => `p:${p.id}` === key));
  return home ? { keys: home.members.map((p) => `p:${p.id}`), group: home.group } : null;
}

/** Whether `key` is first and last among its siblings, for greying out the
 *  menu's move items. */
function placeOf(key) {
  const sib = siblingsOf(key);
  const i = sib ? sib.keys.indexOf(key) : -1;
  return { first: i <= 0, last: !sib || i === sib.keys.length - 1 };
}

/** Move a row one step `up` or `down`, or to the `top` or `bottom` of its
 *  siblings. */
function moveKey(key, place) {
  const sib = siblingsOf(key);
  if (!sib) return;
  const { keys } = sib;
  const i = keys.indexOf(key);
  const last = keys.length - 1;
  let anchor, after;
  if (place === "up") { if (i === 0) return; anchor = keys[i - 1]; after = false; }
  else if (place === "down") { if (i === last) return; anchor = keys[i + 1]; after = true; }
  else if (place === "top") { if (i === 0) return; anchor = keys[0]; after = false; }
  else if (place === "bottom") { if (i === last) return; anchor = keys[last]; after = true; }
  else return;
  moveTo(key, anchor, after, sib.group);
}

const moveProfile = (id, place) => moveKey(`p:${id}`, place);

async function useAutomaticOrder() {
  const prev = state.order;
  state.order = [];
  state.sort = "custom";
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

/* ── drag to reorder ──────────────────────────────────────────────────── */

/** Set after a drag so the click the browser fires on release does not also
 *  select the row, or fold the group. */
let swallowClick = false;

/** Start watching a press on a connection row or a group header. It becomes
 *  a drag once the pointer has moved a few pixels; until then it is a click. */
function rowPointerDown(e) {
  if (e.button !== 0 || state.renaming || e.target.closest("input")) return;
  let li = e.currentTarget.closest("li");
  const key = li?.dataset.key;
  const startX = e.clientX, startY = e.clientY;
  let drag = null;

  const onMove = (ev) => {
    if (!drag) {
      if (Math.hypot(ev.clientX - startX, ev.clientY - startY) < 5) return;
      // A status update may have re-rendered the sidebar since the press;
      // drag the row as it is now, not the detached one that was pressed.
      if (!li?.isConnected && key) {
        li = $("profile-list").querySelector(`li[data-key="${CSS.escape(key)}"]`);
      }
      if (!li?.isConnected) { stop(); return; }
      drag = beginDrag(li, startY);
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

/** Drag `li` among its siblings: the top-level list (rows and whole groups),
 *  or the members of one group. A drag never crosses between the two; filing
 *  a connection into a group is done from its menu. */
function beginDrag(li, startY) {
  const list = li.parentElement;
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
  // A group is taller than a row, so neighbours make room for exactly the
  // item being dragged, plus the usual gap between rows.
  const gap = Math.max(0, slots[1].top - (slots[0].top + slots[0].height));
  const room = slots[from].height + gap;
  const origin = contentY(startY);
  const minDy = slots[0].top - slots[from].top;
  const maxDy = slots.at(-1).top + slots.at(-1).height - (slots[from].top + slots[from].height);

  state.dragging = true;
  document.body.classList.add("is-reordering");
  list.classList.add("reordering");
  li.classList.add("dragging");

  let to = from, lastY = startY, raf = 0;

  const place = () => {
    const dy = Math.min(maxDy, Math.max(minDy, contentY(lastY) - origin));
    li.style.transform = `translateY(${dy}px)`;
    // Going up, the dragged item's top edge passing a neighbour's middle
    // swaps them; going down, its bottom edge. With items of different
    // heights that feels the same either way, where using the centre would
    // make a tall group lag behind the pointer.
    const top = slots[from].top + dy;
    const bottom = top + slots[from].height;
    to = from;
    for (let j = 0; j < items.length; j++) {
      const mid = slots[j].top + slots[j].height / 2;
      if (j < from && top < mid) { to = j; break; }
      if (j > from && bottom > mid) to = j;
    }
    items.forEach((el, j) => {
      if (j === from) return;
      const shift = j >= to && j < from ? room : j <= to && j > from ? -room : 0;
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
      const target = items[to]?.dataset.key;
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
      moveTo(li.dataset.key, target, to > from, list.dataset.group || null);
    },
  };
}
