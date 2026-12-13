/* groups.js — sidebar groups: gathering connections under their group
   headers, the header row, its menu, folding a group shut, and the sheets
   that file a connection into a group or rename one.

   A group is a name carried by each member (`Profile.group`, saved in
   ez_config.json beside easySSH's own connections — the user's ssh config
   never sees it). So a group exists while something is in it, has no order
   of its own, and appears where its first member falls in the sidebar order.
   Hosts read from the ssh config are not grouped; filing one makes it an
   easySSH connection first, as renaming it does. */

/** The group a connection is shown under, or null. */
const groupOf = (p) => (p.from_config ? null : p.group) || null;

/** Gather an ordered list of connections into the sidebar's top-level rows:
 *  `{ key: "p:<id>", profile }` for an ungrouped connection, and
 *  `{ key: "g:<name>", group, members }` for a group, placed where its first
 *  member falls and holding all its members in order. */
function arrange(ordered) {
  const units = [];
  const groups = new Map();
  for (const p of ordered) {
    const name = groupOf(p);
    if (!name) { units.push({ key: `p:${p.id}`, profile: p }); continue; }
    let unit = groups.get(name);
    if (!unit) {
      unit = { key: `g:${name}`, group: name, members: [] };
      groups.set(name, unit);
      units.push(unit);
    }
    unit.members.push(p);
  }
  return units;
}

/** The sidebar's top-level rows for `list`, in display order. With a sort
 *  chosen, groups come first, by name, like folders in Finder, and the sort
 *  applies inside each group and among the rest. In the custom order each
 *  group sits where the user put it. */
function layoutUnits(list = state.profiles) {
  const units = arrange(orderedProfiles(list));
  if (state.sort === "custom") return units;
  const groups = units.filter((u) => u.group).sort((a, b) => natural(a.group, b.group));
  return [...groups, ...units.filter((u) => !u.group)];
}

/** The ids of `units`, top to bottom, members in place of their group. */
const flattenUnits = (units) =>
  units.flatMap((u) => (u.group ? u.members.map((p) => p.id) : [u.profile.id]));

/** Every group name in use, in sidebar order, for the "file under" choices. */
function groupNames() {
  return layoutUnits().filter((u) => u.group).map((u) => u.group);
}

/** A group's header and its members. While searching, every group is shown
 *  open: a match folded out of sight would read as no match at all. */
function renderGroup(unit, rows, searching) {
  const open = searching || !state.collapsed.has(unit.group);
  const live = unit.members.filter((p) => statusOf(p.id).connected).length;
  const n = unit.members.length;
  const head = h("div", {
    class: `group-head${state.menuFor === unit.key ? " menu-target" : ""}`,
    role: "button",
    "aria-expanded": String(open),
    title: `${unit.group}: ${n} connection${n === 1 ? "" : "s"}` +
      (live ? `, ${live} connected` : "") + "\nClick to fold · drag to move the group",
    onclick: () => {
      if (swallowClick) { swallowClick = false; return; }
      if (!searching) toggleGroup(unit.group);
    },
    oncontextmenu: (e) => { e.preventDefault(); openGroupMenu(unit.group, e.clientX, e.clientY); },
    onpointerdown: rowPointerDown,
  },
    h("span", { class: "group-chevron", html:
      `<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M6 3.5 10.5 8 6 12.5"/></svg>` }),
    h("span", { class: "group-name", text: unit.group }),
    live ? h("span", { class: "group-live", "aria-label": `${live} connected` }) : null,
    h("span", { class: "group-count", text: String(n) }));
  return h("li", { class: `group-item${open ? "" : " folded"}`, "data-key": unit.key },
    head,
    h("ul", { class: "profile-list group-members", "data-group": unit.group, hidden: !open },
      ...rows));
}

function toggleGroup(name, open = state.collapsed.has(name)) {
  if (open) state.collapsed.delete(name);
  else state.collapsed.add(name);
  savePref("collapsedGroups", [...state.collapsed]);
  renderSidebar();
}

function openGroupMenu(name, x, y) {
  const key = `g:${name}`;
  const unit = layoutUnits().find((u) => u.key === key);
  if (!unit) return;
  const { first, last } = placeOf(key);
  const folded = state.collapsed.has(name);
  const n = unit.members.length;
  popupMenu(x, y, key, { name, sub: `Group · ${n} connection${n === 1 ? "" : "s"}` }, [
    { label: "Rename Group…", glyph: GLYPH.rename, action: () => renameGroupSheet(name) },
    { label: folded ? "Expand" : "Collapse", glyph: folded ? GLYPH.expand : GLYPH.collapse,
      action: () => toggleGroup(name) },
    "sep",
    { label: "Move Up", glyph: GLYPH.up, action: () => moveKey(key, "up"), disabled: first },
    { label: "Move Down", glyph: GLYPH.down, action: () => moveKey(key, "down"), disabled: last },
    { label: "Move to Top", glyph: GLYPH.top, action: () => moveKey(key, "top"), disabled: first },
    { label: "Move to Bottom", glyph: GLYPH.bottom, action: () => moveKey(key, "bottom"), disabled: last },
    "sep",
    { label: "Ungroup", glyph: GLYPH.ungroup, action: () => ungroup(name) },
    { foot: "Ungrouping keeps the connections, in the same place" },
  ]);
}

/* ── changing groups ──────────────────────────────────────────────────── */

/** File connection `id` under `group`, or take it out of its group with an
 *  empty name. The group is unfolded so the user sees where it went. */
async function fileInGroup(id, group) {
  const name = (group || "").trim() || null;
  await invoke("set_profile_group", { profileId: id, group: name });
  if (name && state.collapsed.has(name)) toggleGroup(name, true);
  await reloadProfiles();
  flashKey(`p:${id}`);
}

async function ungroup(name) {
  try {
    const n = await invoke("rename_group", { from: name, to: null });
    state.collapsed.delete(name);
    savePref("collapsedGroups", [...state.collapsed]);
    await reloadProfiles();
    toast(`Ungrouped ${n} connection${n === 1 ? "" : "s"}`);
  } catch (e) { fail(e); }
}

/** Pick or type the group to file connections under. `target` is one
 *  profile, or a list of profile ids chosen together in the sidebar. */
function groupSheet(target) {
  const many = Array.isArray(target)
    ? target.map((id) => state.profiles.find((q) => q.id === id)).filter(Boolean)
    : [target];
  if (!many.length) return;
  // What the sheet starts from: the group they all share, if they do.
  const shared = many.every((q) => groupOf(q) === groupOf(many[0])) ? groupOf(many[0]) : null;
  const p = { ...many[0], group: shared };
  const fromConfig = many.some((q) => q.from_config);
  const fileAll = async (name) => {
    for (const q of many) await fileInGroup(q.id, name);
  };
  sheet((host, close) => {
    const names = groupNames();
    const input = h("input", {
      type: "text", value: p.group || "", maxlength: "40", spellcheck: "false",
      autocomplete: "off", placeholder: names[0] || "e.g. Production",
    });
    const chips = names.length
      ? h("div", { class: "group-chips" }, ...names.map((n) => h("button", {
          class: `chip${n === p.group ? " chosen" : ""}`, text: n, type: "button",
          onclick: () => { input.value = n; input.focus(); },
        })))
      : null;
    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Save" });
    bindSubmit(go, err, async () => { await fileAll(input.value); close(); });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go.click(); } });

    const remove = p.group
      ? h("button", { class: "btn btn-danger", text: "Remove from Group",
          onclick: async () => {
            try { await fileAll(null); close(); } catch (e) { fail(e); }
          } })
      : null;

    mount(host,
      h("h2", { text: p.group ? "Change group" : "Add to group" }),
      h("p", { class: "sheet-sub", text:
        (many.length > 1 ? `Choose a group for these ${many.length} connections` : `Choose a group for ${p.name}`) +
        ", or type a new name to start one." +
        (fromConfig
          ? ` ${many.length > 1 ? "Hosts" : "This host"} from your ssh config become easySSH connections, saved in ez_config; your own config file is not changed.`
          : "") }),
      ...field("Group", input),
      chips,
      err,
      h("div", { class: "sheet-actions" },
        remove, h("span", { class: "grow" }),
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  });
}

function renameGroupSheet(name) {
  sheet((host, close) => {
    const input = h("input", { type: "text", value: name, maxlength: "40",
                               spellcheck: "false", autocomplete: "off" });
    const hint = h("p", { class: "sheet-hint", hidden: true });
    input.addEventListener("input", () => {
      const to = input.value.trim();
      hint.hidden = !(to && to !== name && groupNames().includes(to));
      hint.textContent = `"${to}" already exists: the two groups will be merged.`;
    });
    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Rename" });
    bindSubmit(go, err, async () => {
      const to = input.value.trim();
      if (!to) throw "A group needs a name. To remove the group, use Ungroup instead.";
      if (to !== name) {
        await invoke("rename_group", { from: name, to });
        // The folded state follows the group to its new name.
        if (state.collapsed.delete(name)) state.collapsed.add(to);
        savePref("collapsedGroups", [...state.collapsed]);
        await reloadProfiles();
        flashKey(`g:${to}`);
      }
      close();
    });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go.click(); } });
    mount(host,
      h("h2", { text: "Rename group" }),
      ...field("Name", input),
      hint, err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
    setTimeout(() => input.select(), 40);
  });
}
