/* drop.js — files and folders dragged onto the window from Finder, Explorer
   or a file manager.

   The window takes drops natively (`dragDropEnabled`), so the web page never
   opens a dropped file in place of the app; Tauri tells us the paths and the
   pointer position instead. A drop onto Send chooses what to send; a drop
   onto Share by Link starts sharing it. */

/* Tauri reports the pointer in physical pixels on Windows and in points
   (CSS pixels) on macOS and Linux. */
const DROP_SCALE = /Win/.test(navigator.platform || navigator.userAgent) ? devicePixelRatio : 1;

/** What sits under the pointer during a drag: `send`, `share`, `receive`
 *  (which cannot take a local item), `card` (somewhere else on the Files
 *  card), or null. */
function dropZoneAt(pos) {
  if (!pos) return null;
  const el = document.elementFromPoint(pos.x / DROP_SCALE, pos.y / DROP_SCALE);
  if (!el) return null;
  const tab = el.closest("#files-tabs [data-tab]");
  if (tab) return tab.dataset.tab;
  const pane = el.closest(".files-pane[data-pane]");
  if (pane && !pane.hidden) return pane.dataset.pane;
  if (el.closest("#files-card")) return "card";
  return null;
}

/** The connection a drop applies to, if it can take one. */
function dropTarget() {
  const p = selected();
  if (!p || !$("sheet-backdrop").hidden) return null;
  return statusOf(p.id).connected ? p : null;
}

function showDropZone(zone) {
  document.body.classList.add("dragging-files");
  for (const el of document.querySelectorAll(".drop-target")) el.classList.remove("drop-target");
  const which = zone === "card" ? state.filesTab : zone;
  if (which === "send" || which === "share") {
    $(`${which}-local`).classList.add("drop-target");
    document.querySelector(`#files-tabs [data-tab="${which}"]`)?.classList.add("drop-target");
  }
}

function clearDropZone() {
  document.body.classList.remove("dragging-files");
  for (const el of document.querySelectorAll(".drop-target")) el.classList.remove("drop-target");
}

/** Show the Files card on a tab, so the place a drop lands is in view. */
function openFilesTab(tab) {
  let changed = false;
  if (!state.filesOpen) { state.filesOpen = true; savePref("filesOpen", true); changed = true; }
  if (tab && state.filesTab !== tab) { state.filesTab = tab; savePref("filesTab", tab); changed = true; }
  if (changed) renderDetail();
}

async function dropSend(p, path) {
  const kind = await invoke("local_path_kind", { path });
  if (!kind) { fail(`${path} could not be read`); return; }
  openFilesTab("send");
  setSendPath(filesOf(p.id), path, kind);
  toast(`Ready to send ${leafName(path)} — choose where it goes, then Send`);
}

async function dropShare(p, path) {
  openFilesTab("share");
  await sharePath(p, path);
}

const leafName = (path) => path.split(/[\\/]/).filter(Boolean).pop() || path;

listen("tauri://drag-enter", (e) => {
  const p = dropTarget();
  if (!p) return;
  // Open the card on arrival, so the places to drop are there to aim at.
  if (!state.filesOpen) openFilesTab(state.filesTab === "receive" ? "share" : null);
  showDropZone(dropZoneAt(e.payload?.position));
});

listen("tauri://drag-over", (e) => {
  if (!dropTarget()) return;
  const pos = e.payload?.position;
  const zone = dropZoneAt(pos);
  // Hovering a tab opens it, as a folder springs open in Finder.
  if ((zone === "send" || zone === "share") && state.filesTab !== zone
      && document.elementFromPoint(pos.x / DROP_SCALE, pos.y / DROP_SCALE)?.closest("#files-tabs")) {
    openFilesTab(zone);
  }
  showDropZone(zone);
});

listen("tauri://drag-leave", clearDropZone);

listen("tauri://drag-drop", async (e) => {
  clearDropZone();
  const paths = e.payload?.paths || [];
  if (!paths.length) return;
  const sel = selected();
  if (!sel) { toast("Choose a connection first, then drop the file onto its Files card"); return; }
  if (!$("sheet-backdrop").hidden) return;
  const p = dropTarget();
  if (!p) { toast(`Connect to ${sel.name} first to send or share what you dropped`); return; }

  let zone = dropZoneAt(e.payload.position);
  if (zone === "card") zone = state.filesTab;
  if (zone !== "send" && zone !== "share") {
    openFilesTab(state.filesTab === "receive" ? "share" : null);
    toast("Drop onto Send to upload it, or onto Share by Link to share it");
    return;
  }
  const path = paths[0];
  if (paths.length > 1) {
    toast(`One item at a time — using ${leafName(path)}. Drop a folder to ${zone === "share" ? "share" : "send"} several files.`);
  }
  try {
    if (zone === "share") await dropShare(p, path); else await dropSend(p, path);
  } catch (err) { fail(err); }
});

/* If native drops are ever switched off, the web page would open a dropped
   file in place of the app. Refuse that outright. */
for (const type of ["dragover", "drop"]) {
  window.addEventListener(type, (e) => {
    if (e.dataTransfer?.types?.includes("Files")) e.preventDefault();
  });
}
