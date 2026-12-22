/* site.js — the website's only script, loaded at the end of index.html: drops
   the no-js class, shows one page at a time behind the tabs (each page is a
   `.page` with an id; the URL hash names it), honours reduced motion in the
   hero scene, reveals sections on scroll, runs the copy buttons, the agent
   setup tabs and the share-link mock, and fills in the download links,
   version and download count from the GitHub releases API. */

(() => {
  "use strict";
  document.body.classList.remove("no-js");
  const REPO = "leondavi/easySSH";
  const LATEST = `https://github.com/${REPO}/releases/latest`;
  const reduce = matchMedia("(prefers-reduced-motion: reduce)");

  /* ── pages: one at a time, chosen by the URL hash ── */
  const pages = [...document.querySelectorAll(".page")];
  const tabsEl = document.querySelector(".tabs");
  const ink = document.querySelector(".tab-ink");
  const routeLinks = document.querySelectorAll("[data-route]");
  const BASE_TITLE = document.title;
  // Links from before the site had pages keep working.
  const ALIAS = { "": "home", top: "home", agents: "agentic", "share-link": "share" };
  let current = null;

  function resolve(hash) {
    const h = decodeURIComponent(hash.replace(/^#/, ""));
    if (h in ALIAS) return { page: ALIAS[h] };
    if (pages.some((p) => p.id === h)) return { page: h };
    const el = h && document.getElementById(h);
    const owner = el && el.closest(".page");
    if (owner) return { page: owner.id, anchor: el };
    return null; // e.g. #main from the skip link: stay where we are
  }

  function moveInk() {
    const tab = tabsEl && tabsEl.querySelector('.tab[aria-current="page"]');
    if (!tab || !ink) { ink && (ink.style.opacity = "0"); return; }
    ink.style.opacity = "";
    ink.style.width = `${tab.offsetWidth}px`;
    ink.style.transform = `translateX(${tab.offsetLeft}px)`;
    // Keep the active tab in view when the tab row scrolls (narrow screens).
    const r = tab.getBoundingClientRect(), t = tabsEl.getBoundingClientRect();
    if (r.left < t.left || r.right > t.right) tabsEl.scrollTo({ left: tab.offsetLeft - 40, behavior: "smooth" });
  }

  function show(route, first) {
    if (!route) return;
    const next = document.getElementById(route.page);
    if (!next) return;
    routeLinks.forEach((a) => {
      if (a.dataset.route === route.page) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    moveInk();
    document.title = next.dataset.title ? `${next.dataset.title} — easySSH` : BASE_TITLE;

    const land = () => {
      if (route.anchor) route.anchor.scrollIntoView({ behavior: first ? "auto" : "smooth", block: "start" });
      else window.scrollTo({ top: 0, behavior: "auto" });
    };
    if (next === current) { land(); return; }
    const prev = current;
    current = next;
    const enter = () => {
      pages.forEach((p) => p.classList.toggle("active", p === next));
      if (prev) prev.classList.remove("leaving");
      if (!first && !reduce.matches) {
        next.classList.remove("entering"); void next.offsetWidth; next.classList.add("entering");
      }
      land();
      // Replay the agent chat each time its page comes into view.
      next.querySelectorAll(".play-me").forEach((c) => {
        c.classList.remove("play"); void c.offsetWidth; c.classList.add("play");
      });
    };
    if (prev && !first && !reduce.matches) {
      prev.classList.add("leaving");
      setTimeout(enter, 160);
    } else enter();
  }

  if (pages.length) {
    document.body.classList.add("paged");
    show(resolve(location.hash) || { page: "home" }, true);
    addEventListener("hashchange", () => show(resolve(location.hash)));
    addEventListener("resize", moveInk);
    // Fonts change tab widths once they arrive.
    document.fonts?.ready.then(moveInk);
    requestAnimationFrame(() => tabsEl && tabsEl.classList.add("ready"));
  }

  /* ── the home spotlight's chat plays once it scrolls into view ── */
  const spotChat = document.querySelector(".spot-demo .chat");
  if (spotChat && "IntersectionObserver" in window) {
    const so = new IntersectionObserver((en) => {
      if (en.some((e) => e.isIntersecting)) { spotChat.classList.add("play"); so.disconnect(); }
    }, { threshold: 0.35 });
    so.observe(spotChat);
  }

  /* ── agent setup: one panel per agent ── */
  document.querySelectorAll(".seg-tabs button").forEach((b) => b.addEventListener("click", () => {
    const box = b.closest(".ag-setup");
    box.querySelectorAll(".seg-tabs button").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
    box.querySelectorAll(".ag-panel").forEach((pn) => {
      const on = pn.dataset.panel === b.dataset.agent;
      pn.hidden = !on;
      if (on && !reduce.matches) { pn.classList.remove("entering"); void pn.offsetWidth; pn.classList.add("entering"); }
    });
  }));

  /* ── hero scene: honour reduced motion by freezing on a calm frame ── */
  const scene = document.getElementById("scene");
  function applyMotion() {
    if (!scene || !scene.pauseAnimations) return;
    if (reduce.matches) { scene.pauseAnimations(); try { scene.setCurrentTime(4.5); } catch {} }
    else scene.unpauseAnimations();
  }
  applyMotion();
  reduce.addEventListener?.("change", applyMotion);

  /* ── reveal on scroll ── */
  const els = document.querySelectorAll(".reveal");
  if (reduce.matches || !("IntersectionObserver" in window)) {
    els.forEach((e) => e.classList.add("in"));
  } else {
    const io = new IntersectionObserver((entries) => {
      for (const en of entries) if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
    }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
    els.forEach((e) => io.observe(e));
  }

  /* ── copy buttons ── */
  async function copyText(text, btn) {
    try { await navigator.clipboard.writeText(text); }
    catch {
      const ta = Object.assign(document.createElement("textarea"), { value: text });
      ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.append(ta); ta.select(); document.execCommand("copy"); ta.remove();
    }
    const was = btn.textContent;
    btn.textContent = "Copied"; btn.classList.add("done");
    setTimeout(() => { btn.textContent = was; btn.classList.remove("done"); }, 1400);
  }
  // Prompts ("$ ") are display-only; strip them so the paste runs as-is.
  document.querySelectorAll("[data-copy]").forEach((btn) => btn.addEventListener("click", () => {
    const text = document.getElementById(btn.dataset.copy).textContent.replace(/^\$ /gm, "");
    copyText(text, btn);
  }));

  /* ── the mock's share link: live countdown, and New Link rotates the token ── */
  let token = "9f3c2a7be41d06c58a1f77e2d9b0c4a1";
  let expires = Date.now() + 15 * 60 * 1000;
  const expiryEl = document.getElementById("mock-expiry");
  function freshToken() {
    const b = new Uint8Array(16); crypto.getRandomValues(b);
    return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  }
  function rotate() {
    token = freshToken();
    expires = Date.now() + 15 * 60 * 1000;
    document.querySelectorAll(".tok-m").forEach((e) => (e.textContent = token));
    tick();
  }
  function tick() {
    let left = Math.max(0, Math.round((expires - Date.now()) / 1000));
    if (!left) { rotate(); return; }
    expiryEl.textContent = `New link in ${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
  }
  tick(); setInterval(tick, 1000);
  document.getElementById("mock-new-link").addEventListener("click", rotate);
  document.querySelectorAll("[data-copy-mock]").forEach((btn) => btn.addEventListener("click", () => {
    const url = `http://127.0.0.1:41817/${token}/dataset`;
    copyText(btn.dataset.copyMock === "url" ? url : `curl -fsSL '${url}.tar.gz' | tar xzf -`, btn);
  }));
  document.querySelectorAll(".m-tunnel .switch").forEach((sw) => sw.addEventListener("click", () => {
    sw.setAttribute("aria-checked", String(sw.getAttribute("aria-checked") !== "true"));
  }));

  /* ── platform detection ── */
  async function detect() {
    const ua = navigator.userAgent;
    const plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
    if (/iPhone|iPad|iPod|Android/i.test(ua)) return { os: "mobile" };
    if (/Win/i.test(plat) || /Windows/i.test(ua)) return { os: "win" };
    if (/Mac/i.test(plat) || /Macintosh/i.test(ua)) {
      // Chromium tells us the architecture outright; elsewhere, the GPU name is
      // the best hint. Apple Silicon is the default: it's every Mac since 2020.
      let arch = "arm";
      try {
        if (navigator.userAgentData?.getHighEntropyValues) {
          const v = await navigator.userAgentData.getHighEntropyValues(["architecture"]);
          if (v.architecture) arch = v.architecture === "arm" ? "arm" : "x86";
        } else {
          const gl = document.createElement("canvas").getContext("webgl");
          const ext = gl && gl.getExtension("WEBGL_debug_renderer_info");
          const r = ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : "";
          if (/Intel|AMD|Radeon|NVIDIA/i.test(r)) arch = "x86";
        }
      } catch {}
      return { os: "mac", arch };
    }
    if (/Linux|X11|CrOS/i.test(plat + ua)) return { os: "linux" };
    return { os: "unknown" };
  }

  /* ── latest release: real file links, with the releases page as fallback ── */
  const SUFFIX = {
    "mac-arm": "_aarch64.dmg",
    "mac-intel": "_x64.dmg",
    "win-exe": "_x64-setup.exe",
    "win-msi": "_x64_en-US.msi",
    "deb": "_amd64.deb",
  };
  const assets = {};   // key -> { url, name }

  // Installers people download by hand. The updater's .app.tar.gz files are
  // left out so an auto-update is not counted as a second download.
  const INSTALLER = /\.(dmg|exe|msi|deb)$/;
  let downloads = 0;

  // One call for every release: the newest stable one supplies the links,
  // and all of them together supply the download count.
  async function loadRelease() {
    try {
      const ctl = new AbortController();
      const t = setTimeout(() => ctl.abort(), 6000);
      const res = await fetch(`https://api.github.com/repos/${REPO}/releases?per_page=100`,
        { headers: { Accept: "application/vnd.github+json" }, signal: ctl.signal });
      clearTimeout(t);
      if (!res.ok) throw new Error(res.status);
      const all = (await res.json()).filter((r) => !r.draft);
      for (const r of all)
        for (const a of r.assets || [])
          if (INSTALLER.test(a.name)) downloads += a.download_count || 0;
      const rel = all
        .filter((r) => !r.prerelease)
        .sort((a, b) => Date.parse(b.published_at) - Date.parse(a.published_at))[0];
      if (!rel) return null;
      for (const [key, suf] of Object.entries(SUFFIX)) {
        const a = (rel.assets || []).find((x) => x.name.endsWith(suf));
        if (a) assets[key] = { url: a.browser_download_url, name: a.name };
      }
      return rel.tag_name || null;
    } catch { return null; }
  }

  function wireAssets(tag) {
    document.querySelectorAll("[data-asset]").forEach((a) => {
      const hit = assets[a.dataset.asset];
      a.href = hit ? hit.url : LATEST;
    });
    document.querySelectorAll("[data-name]").forEach((s) => {
      const hit = assets[s.dataset.name];
      if (hit) s.textContent = hit.name;
      else if (s.textContent.includes("…") && tag) s.textContent = s.textContent.replace("…", tag.replace(/^v/, ""));
    });
    if (tag) {
      document.getElementById("hero-version").textContent = `Latest: ${tag}`;
      document.getElementById("dl-version").textContent = `Latest release: ${tag}`;
      document.getElementById("dl-version-pill").hidden = false;
      document.getElementById("mock-version").textContent = tag;
    }
    if (downloads > 0) {
      const n = `${downloads.toLocaleString("en-US")} download${downloads === 1 ? "" : "s"}`;
      document.getElementById("hero-downloads").textContent = n;
      document.getElementById("dl-downloads").textContent = ` · ${n}`;
    }
  }

  function wireHero(p) {
    const btn = document.getElementById("hero-dl");
    const label = document.getElementById("hero-dl-label");
    const alt = document.getElementById("hero-alt");
    const pick = (key) => (assets[key] ? assets[key].url : LATEST);
    let mine = null;
    if (p.os === "mac") {
      mine = "mac";
      const arm = p.arch !== "x86";
      label.textContent = `Download for macOS (${arm ? "Apple Silicon" : "Intel"})`;
      btn.href = pick(arm ? "mac-arm" : "mac-intel");
      alt.textContent = arm ? "Intel Mac?" : "Apple Silicon Mac?";
      alt.href = pick(arm ? "mac-intel" : "mac-arm");
      alt.hidden = false;
    } else if (p.os === "win") {
      mine = "win";
      label.textContent = "Download for Windows";
      btn.href = pick("win-exe");
    } else if (p.os === "linux") {
      mine = "linux";
      label.textContent = "Download for Debian / Ubuntu";
      btn.href = pick("deb");
      alt.textContent = "or install with apt";
      alt.href = "#download";
      alt.hidden = false;
    } else {
      label.textContent = "Download easySSH";
      btn.href = "#download";
    }
    if (mine) {
      document.querySelector(`.dl[data-os="${mine}"]`)?.classList.add("mine");
      const card = document.querySelector(`.dl[data-os="${mine}"]`);
      if (card && matchMedia("(max-width: 1000px)").matches) card.parentNode.prepend(card);
    }
  }

  Promise.all([detect(), loadRelease()]).then(([p, tag]) => {
    wireAssets(tag);
    wireHero(p);
  });
})();
