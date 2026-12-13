/* tunnels.js — starting, stopping and editing port-forward tunnels, importing
   ssh-config hosts, and the URL / host / port helpers the tunnel sheet uses. */

/* tunnels */

/** Make a just-saved tunnel match the live session: restart it if it was
 *  already forwarding, or start it if it is meant to come up on its own. */
async function applyTunnelToLiveSession(profileId, t, wasRunning) {
  if (!statusOf(profileId).connected) return;
  if (!wasRunning && !t.auto_start) return;
  try {
    if (wasRunning) {
      await invoke("stop_tunnel", { profileId, tunnelId: t.id });
    }
    await invoke("start_tunnel", { profileId, tunnelId: t.id });
  } catch (e) { fail(e); }
  await reloadStatuses();
}

const tunnelsBusy = new Set();

async function toggleTunnel(p, t, running) {
  const key = `${p.id}/${t.id}`;
  if (tunnelsBusy.has(key)) return;   // double click: one request at a time
  tunnelsBusy.add(key);
  try {
    await invoke(running ? "stop_tunnel" : "start_tunnel", { profileId: p.id, tunnelId: t.id });
  } catch (e) { fail(e); } finally { tunnelsBusy.delete(key); }
  await reloadStatuses();
}

/** Take a host that only exists in the ssh config and make it easySSH's own,
 *  written to ez_config from here on. */
async function importHost(p) {
  try {
    const saved = await invoke("import_ssh_host", { profileId: p.id });
    await reloadProfiles();
    await reloadConfigHosts();
    select(saved.id);
    toast(`${saved.name} imported — it is now saved in easySSH`);
  } catch (e) { fail(e); }
}

function tunnelSheet(p, existing) {
  sheet((host, close) => {
    const t = existing || {
      id: "", name: "", local_port: suggestLocalPort(p), remote_host: "localhost",
      remote_port: 8080, auto_start: true, scheme: "http",
    };

    const name = h("input", { type: "text", value: t.name, placeholder: "Web UI", spellcheck: "false" });
    const localPort = h("input", { type: "number", min: "1", max: "65535", value: String(t.local_port) });
    const remoteHost = h("input", { type: "text", value: t.remote_host, spellcheck: "false" });
    const remotePort = h("input", { type: "number", min: "1", max: "65535", value: String(t.remote_port) });
    const scheme = h("select", {},
      h("option", { value: "http", text: "http", selected: t.scheme !== "https" }),
      h("option", { value: "https", text: "https", selected: t.scheme === "https" }));

    // A URL is what you have on the clipboard when you are looking at the page
    // you want to reach, so take one apart into the fields it answers instead
    // of storing it as a host name. Done on blur so the split is visible in the
    // form rather than happening silently at save.
    remoteHost.addEventListener("change", () => {
      const url = asUrl(remoteHost.value);
      if (!url) return;
      remoteHost.value = url.host;
      if (url.port) remotePort.value = String(url.port);
      if (url.scheme) scheme.value = url.scheme;
    });
    const auto = h("input", { type: "checkbox", checked: !!t.auto_start });

    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: existing ? "Save" : "Add Tunnel" });

    bindSubmit(go, err, async () => {
      const lp = Number(localPort.value), rp = Number(remotePort.value);
      if (!(lp >= 1 && lp <= 65535)) throw "The local port must be between 1 and 65535.";
      if (!(rp >= 1 && rp <= 65535)) throw "The remote port must be between 1 and 65535.";
      if (!remoteHost.value.trim()) throw "Enter the address as the server sees it.";
      if (!isForwardableHost(remoteHost.value.trim())) {
        throw "The remote host is a host name or IP as the server sees it — " +
              "\"localhost\" or \"10.0.0.4\" — not a URL or a path.";
      }

      const next = {
        id: t.id || crypto.randomUUID(),
        name: name.value.trim() || `Port ${lp}`,
        local_port: lp,
        remote_host: remoteHost.value.trim(),
        remote_port: rp,
        auto_start: auto.checked,
        scheme: scheme.value,
      };
      const tunnels = existing
        ? p.tunnels.map((x) => (x.id === t.id ? next : x))
        : [...p.tunnels, next];
      const wasRunning = !!(statusOf(p.id).tunnels || []).find((x) => x.id === next.id)?.running;
      await saveProfile({ ...p, tunnels });
      close();
      // A tunnel is only auto-started when the connection opens, so one added
      // or edited on a session that is already up would otherwise sit idle
      // until the next reconnect. Bring it up here instead, and restart a
      // running one so the edited ports are the ones actually forwarded.
      await applyTunnelToLiveSession(p.id, next, wasRunning);
    });

    const remove = existing ? h("button", {
      class: "btn btn-danger", text: "Remove",
      onclick: async () => {
        try {
          if (statusOf(p.id).connected) {
            await invoke("stop_tunnel", { profileId: p.id, tunnelId: t.id }).catch(() => {});
          }
          await saveProfile({ ...p, tunnels: p.tunnels.filter((x) => x.id !== t.id) });
          close();
        } catch (e) { fail(e); }
      },
    }) : null;

    mount(host,
      h("h2", { text: existing ? "Edit tunnel" : "Add a web tunnel" }),
      h("p", { class: "sheet-sub",
               text: "The remote address is resolved on the server, so 'localhost' means the server itself and any other name resolves on its network." }),
      ...field("Name", name),
      ...field("Local port", localPort, "Opened on 127.0.0.1 on this machine."),
      ...field("Remote host", remoteHost, "As seen from the server: localhost, an internal IP, or a hostname on its LAN."),
      ...field("Remote port", remotePort),
      ...field("Scheme", scheme, "Used for the Open button's URL."),
      h("div", { class: "sheet-field" },
        h("label", {}),
        h("label", { class: "checkbox", style: "margin:0" }, auto,
          h("span", { text: "Start automatically when this connection opens" }))),
      err,
      h("div", { class: "sheet-actions" },
        remove,
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  });
}

/** Pull a pasted URL apart, or return null when the text is a plain host.
 *  "http://localhost:4200/access" is a URL; "localhost" is not, and neither is
 *  a bare IPv6 address, which is all colons and no scheme. */
function asUrl(value) {
  const raw = value.trim();
  if (!raw || !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return null;
  try {
    const u = new URL(raw);
    if (!u.hostname) return null;
    return {
      host: u.hostname,
      port: u.port ? Number(u.port) : null,
      scheme: u.protocol === "https:" ? "https" : u.protocol === "http:" ? "http" : null,
    };
  } catch {
    return null;
  }
}

/** Mirrors `ezconfig::is_forwardable_host`. ssh reads the remote host as one
 *  positional field, and a value it cannot parse invalidates the whole config
 *  file — so this is caught before it can be saved, not after. */
function isForwardableHost(host) {
  if (!host || host.length > 255) return false;
  if (/[\s/\\"'#=]/.test(host)) return false;
  const v6 = host.match(/^\[(.+)\]$/);
  if (v6) return /^[0-9a-f:.%]+$/i.test(v6[1]);
  return !host.includes(":");
}

function suggestLocalPort(p) {
  const used = new Set(p.tunnels.map((t) => t.local_port));
  for (let port = 8080; port < 8180; port++) if (!used.has(port)) return port;
  return 8080;
}
