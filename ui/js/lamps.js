/* lamps.js — the status lamps in each sidebar row. They are drawn in five
   fixed slots, so each kind of lamp sits in the same column on every row,
   and hovering them opens a card that says what each lamp is and what it
   shows right now. The colours and wording come from `leds()` in core.js. */

/** The lamps in slot order, with what each one is about. */
const LAMPS = [
  { key: "connected", name: "Session",
    about: "Whether easySSH has this connection open." },
  { key: "reachable", name: "Reachable",
    about: "Whether the server's SSH port answers. Checked in the background." },
  { key: "keyAuth", name: "Key login",
    about: "Whether your key signs in without a password." },
  { key: "tunnel", name: "Tunnels",
    about: "The port forwards this connection runs." },
  { key: "restore", name: "Auto-restore",
    about: "Whether a dropped tunnel had to be rebuilt in this session." },
];

/** Why a lamp is not lit at all, for the hover card. */
const LAMP_ABSENT = {
  tunnel: "No tunnels defined",
  restore: "Shown once connected with tunnels",
};

/** A row's lamps. A lamp that does not apply leaves an empty slot rather
 *  than closing the gap, which is what keeps the columns aligned. */
function rowLamps(p) {
  const l = leds(p);
  const el = h("span", {
    class: "row-leds",
    "aria-label": LAMPS.filter((x) => l[x.key]).map((x) => `${x.name}: ${l[x.key].label}`).join(". "),
  }, ...LAMPS.map((x) => l[x.key]
    ? h("span", { class: `led ${l[x.key].cls}`, "data-lamp": x.key })
    : h("span", { class: "led-slot", "aria-hidden": "true" })));
  el.addEventListener("mouseenter", () => showLampTip(el, p.id));
  el.addEventListener("mousemove", (e) => markLamp(e.target.dataset?.lamp));
  el.addEventListener("mouseleave", hideLampTip);
  return el;
}

let lampTip = null;
/** The connection whose card is open, so a re-render can put it back. */
let lampTipFor = null;

/** Open the card for connection `id` beside its lamps. Built fresh each
 *  time, so it always shows the current state. */
function showLampTip(anchor, id) {
  hideLampTip();
  const p = state.profiles.find((q) => q.id === id);
  if (!p || state.dragging || rowMenu) return;
  const l = leds(p);
  lampTip = h("div", { class: "lamp-tip", role: "tooltip" },
    h("div", { class: "lamp-tip-head" },
      h("span", { class: "lamp-tip-name", text: p.name }),
      h("span", { class: "lamp-tip-sub", text: "Status" })),
    ...LAMPS.map((x) => {
      const lamp = l[x.key];
      return h("div", { class: `lamp-row${lamp ? "" : " off"}`, "data-lamp": x.key },
        h("span", { class: lamp ? `led ${lamp.cls}` : "led-slot outline" }),
        h("div", { class: "lamp-text" },
          h("div", { class: "lamp-line" },
            h("span", { class: "lamp-name", text: x.name }),
            h("span", { class: "lamp-status", text: lamp ? lamp.label : LAMP_ABSENT[x.key] || "Not available" })),
          lamp?.note ? h("div", { class: "lamp-note", text: lamp.note }) : null,
          h("div", { class: "lamp-about", text: x.about })));
    }));
  document.body.append(lampTip);
  lampTipFor = id;

  // To the right of the sidebar if there is room, otherwise to the left;
  // vertically centred on the row and kept inside the window.
  const a = anchor.getBoundingClientRect();
  const t = lampTip.getBoundingClientRect();
  const left = a.right + 14 + t.width < innerWidth - 8 ? a.right + 14 : Math.max(8, a.left - 14 - t.width);
  const top = Math.min(Math.max(8, a.top + a.height / 2 - t.height / 2), innerHeight - t.height - 8);
  lampTip.style.left = `${left}px`;
  lampTip.style.top = `${top}px`;
}

/** Highlight the card's line for the lamp under the pointer. */
function markLamp(key) {
  if (!lampTip) return;
  for (const row of lampTip.querySelectorAll(".lamp-row")) {
    row.classList.toggle("active", !!key && row.dataset.lamp === key);
  }
}

function hideLampTip() {
  lampTip?.remove();
  lampTip = null;
  lampTipFor = null;
}

/** After the sidebar is rebuilt, reopen the card on the new row for the
 *  same connection. Found in review: the status poll rebuilds the list
 *  every few seconds while a tunnel is busy, and the card used to vanish
 *  while it was being read. */
function restoreLampTip(id) {
  if (!id) return;
  const lamps = $("profile-list").querySelector(`li[data-id="${CSS.escape(id)}"] .row-leds`);
  if (lamps?.offsetParent) showLampTip(lamps, id);
}

// A row rebuilt under a still pointer never gets `mouseenter`, so it would
// never get `mouseleave` either: close the card on any movement away from
// the lamps instead.
document.addEventListener("mousemove", (e) => {
  if (lampTip && !e.target.closest?.(".row-leds")) hideLampTip();
});

window.addEventListener("blur", hideLampTip);
document.addEventListener("pointerdown", hideLampTip, true);
document.querySelector(".sidebar-scroll")?.addEventListener("scroll", hideLampTip);
