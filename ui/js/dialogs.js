/* dialogs.js — the larger editing sheets: write a connection into the ssh
   config, the profile editor and delete confirmation, the changed-host-key
   review, the known-hosts editor and the keys overview. */

/* write a connection into the ssh config */

function addToConfigSheet(p) {
  sheet((host, close) => {
    const alias = h("input", { type: "text", value: suggestAlias(p), spellcheck: "false" });
    const withTunnels = h("input", { type: "checkbox", checked: p.tunnels.length > 0,
                                     disabled: p.tunnels.length === 0 });

    const err = h("div", { class: "sheet-error", hidden: true });
    const note = h("div", { class: "sheet-note", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: "Add to Config" });

    bindSubmit(go, err, async () => {
      const block = await invoke("add_to_ssh_config", {
        profileId: p.id,
        alias: alias.value.trim(),
        includeTunnels: withTunnels.checked,
      });
      await reloadConfigHosts();
      renderDetail();
      note.textContent = block;
      note.hidden = false;
      go.hidden = true;
      cancel.textContent = "Done";
      toast(`ssh ${alias.value.trim()} will now connect straight to ${p.host}`, "success", 6000);
    });

    const cancel = h("button", { class: "btn", text: "Cancel", onclick: close });

    mount(host,
      h("h2", { text: "Add to ssh config" }),
      h("p", { class: "sheet-sub",
               text: `Appends a Host block to ${state.location?.config_path ?? "your ssh config"}. Existing blocks are never rewritten.` }),
      ...field("Alias", alias, "What you will type: ssh <alias>"),
      h("div", { class: "sheet-field" },
        h("label", {}),
        h("label", { class: "checkbox", style: "margin:0" }, withTunnels,
          h("span", { text: p.tunnels.length
            ? `Include ${p.tunnels.length} tunnel${p.tunnels.length === 1 ? "" : "s"} as LocalForward lines`
            : "No tunnels to include" }))),
      note, err,
      h("div", { class: "sheet-actions" }, cancel, go));
  });
}

function suggestAlias(p) {
  const base = (p.name || p.host).toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "");
  const taken = new Set(state.configHosts.map((x) => x.alias.toLowerCase()));
  if (base && !taken.has(base)) return base;
  for (let i = 2; i < 100; i++) if (!taken.has(`${base}-${i}`)) return `${base}-${i}`;
  return base || p.host;
}

/* profile editor */

function profileSheet(existing) {
  sheet((host, close) => {
    const p = existing || {
      id: "", name: "", host: "", port: 22, username: "", auth: "password",
      key_path: state.keys[0]?.path ?? null, tunnels: [], last_connected: null,
      color: null, key_installed: false,
    };

    const name = h("input", { type: "text", value: p.name, placeholder: "Production web", spellcheck: "false" });
    const hostIn = h("input", { type: "text", value: p.host, placeholder: "example.com or 10.0.0.5", spellcheck: "false" });
    const port = h("input", { type: "number", min: "1", max: "65535", value: String(p.port) });
    const user = h("input", { type: "text", value: p.username, placeholder: "ubuntu", spellcheck: "false" });
    // Free text, with the groups already in use offered as suggestions.
    const groupList = h("datalist", { id: "editor-group-names" },
      ...groupNames().map((n) => h("option", { value: n })));
    const groupIn = h("input", { type: "text", value: p.group || "", placeholder: "None",
                                 list: "editor-group-names", maxlength: "40", spellcheck: "false",
                                 autocomplete: "off" });

    const authSel = h("select", {},
      h("option", { value: "password", text: "Password", selected: p.auth === "password" }),
      h("option", { value: "key", text: "Private key", selected: p.auth === "key" }));

    const keySel = h("select", {}, ...state.keys.map((k) => h("option", {
      value: k.path, selected: k.path === p.key_path, text: keyLabel(k),
    })));
    if (!state.keys.length) keySel.append(h("option", { value: "", text: "No keys found" }));

    const useKey = (info) => {
      if (![...keySel.options].some((o) => o.value === info.path)) {
        keySel.append(h("option", { value: info.path, text: keyLabel(info) }));
      }
      keySel.value = info.path;
      syncKeyWarn();
    };

    // A key already in ~/.ssh can be one the system ssh will not touch — moved
    // in by hand, restored from a backup. Warn before the connection is made
    // rather than after, when the error would come from ssh instead of us.
    const keyWarn = h("p", { class: "sheet-hint", hidden: true });
    const syncKeyWarn = () => {
      const k = state.keys.find((x) => x.path === keySel.value);
      keyWarn.hidden = !k?.permissions_open;
      if (keyWarn.hidden) return;
      keyWarn.replaceChildren(
        h("span", { class: "warn", text:
          `${k.name} is readable by other users, and the terminal's ssh refuses such a key.` }),
        " ",
        h("button", { class: "btn btn-plain btn-small", text: "Fix permissions",
          onclick: async () => {
            try {
              const fixed = await fixKeyPermissions(k.path);
              useKey(fixed);
              syncKeyWarn();
            } catch (e) { fail(e); }
          } }));
    };
    keySel.addEventListener("change", syncKeyWarn);

    const keyRow = h("div", { class: "sheet-field" },
      h("label", { text: "Key" }),
      h("div", { class: "grow", style: "display:flex;flex-wrap:wrap;gap:6px" },
        keySel,
        h("button", { class: "btn btn-small", text: "Browse…",
          onclick: async () => {
            try {
              const info = await chooseKeyFile();
              if (info) useKey(info);
            } catch (e) { fail(e); }
          } }),
        h("button", { class: "btn btn-small", text: "Generate…",
          onclick: () => generateKeySheet(async (info) => {
            await reloadKeys();
            useKey(info);
          }, { stack: true }) })));

    const syncAuth = () => {
      keyRow.hidden = authSel.value !== "key";
      if (keyRow.hidden) keyWarn.hidden = true;
      else syncKeyWarn();
    };

    // An EC2 instance has no password login at all: the key pair chosen when
    // it was launched is the only way in, and its user name comes from the AMI
    // rather than from anything we can see. So say so, and start them on the
    // key — but never overrule a choice they have already made.
    let authTouched = false;
    const awsHint = h("p", { class: "sheet-hint", hidden: true, text:
      "AWS EC2. The user name depends on the image: ec2-user (Amazon Linux), " +
      "ubuntu (Ubuntu), admin (Debian), or centos / rocky / fedora / bitnami. " +
      "Sign in with the .pem from the key pair you picked when launching the " +
      "instance: Browse… to it and easySSH sorts out its permissions." });
    const syncAws = () => {
      const isAws = AWS_HOST.test(hostIn.value.trim());
      awsHint.hidden = !isAws;
      if (!isAws) return;
      if (!user.value.trim()) user.value = "ec2-user";
      if (!existing && !authTouched && authSel.value !== "key") {
        authSel.value = "key";
        syncAuth();
      }
    };
    hostIn.addEventListener("input", syncAws);
    authSel.addEventListener("change", () => { authTouched = true; syncAuth(); });
    syncAuth();
    syncAws();

    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-primary", text: existing ? "Save" : "Add" });

    bindSubmit(go, err, async () => {
      const portNum = Number(port.value);
      if (!(portNum >= 1 && portNum <= 65535)) throw "The port must be between 1 and 65535.";
      await saveProfile({
        ...p,
        name: name.value.trim() || hostIn.value.trim(),
        host: hostIn.value.trim(),
        port: portNum,
        username: user.value.trim(),
        auth: authSel.value,
        key_path: authSel.value === "key" ? (keySel.value || null) : p.key_path,
        group: groupIn.value.trim() || null,
      });
      close();
    });

    mount(host,
      h("h2", { text: existing ? "Edit connection" : "New connection" }),
      h("p", { class: "sheet-sub",
               text: "Start with your password — you can install a key for passwordless login right after connecting." }),
      ...field("Name", name),
      ...field("Host", hostIn),
      ...field("Port", port),
      ...field("User", user),
      awsHint,
      ...field("Group", groupIn),
      groupList,
      ...field("Sign in with", authSel),
      keyRow,
      keyWarn,
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  });
}

function confirmDelete(p) {
  sheet((host, close) => {
    const err = h("div", { class: "sheet-error", hidden: true });
    const go = h("button", { class: "btn btn-danger", text: "Delete" });
    bindSubmit(go, err, async () => {
      await invoke("delete_profile", { profileId: p.id });
      state.statuses.delete(p.id);
      state.selectedId = null;
      await reloadProfiles();
      close();
      toast(`Deleted ${p.name}`);
    });
    mount(host,
      h("h2", { text: `Delete "${p.name}"?` }),
      h("p", { class: "sheet-sub",
               text: "This removes the connection and its tunnels from easySSH. The server, and any key already installed on it, are left untouched." }),
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }), go));
  });
}

/* changed host key */

/** If this connection's server presented a changed host key, show the review
 *  sheet and return true. `retry` runs after the new key is trusted. */
async function offerHostKeyFix(p, retry) {
  let change;
  try {
    change = await invoke("host_key_change", { profileId: p.id });
  } catch { return false; }
  if (!change) return false;
  hostKeySheet(p, change, retry);
  return true;
}

function hostKeySheet(p, change, retry) {
  sheet((host, close) => {
    const target = change.port === 22 ? change.host : `[${change.host}]:${change.port}`;
    const hostKeyFile = /rsa/.test(change.algorithm) ? "rsa"
                      : /ecdsa/.test(change.algorithm) ? "ecdsa" : "ed25519";
    const err = h("div", { class: "sheet-error", hidden: true });
    const trust = h("button", { class: "btn btn-primary",
                                text: retry ? "Trust New Key & Connect" : "Trust New Key" });

    bindSubmit(trust, err, async () => {
      const removed = await invoke("accept_host_key", {
        profileId: p.id, fingerprint: change.fingerprint });
      await reloadProbes();
      close();
      toast(`Trusted the new host key for ${p.name}` +
            (removed ? ` — replaced ${removed} old entr${removed === 1 ? "y" : "ies"} ` +
                       `(backup in known_hosts.easyssh-backup)` : ""), "success", 9000);
      // The sheet (and its error box) is gone now, so a failed retry has to
      // be reported as a toast or the user sees nothing at all.
      if (retry) retry().catch(fail);
    });

    const previous = change.previous.length
      ? change.previous.map((e) => h("div", { class: "fp-old" },
          h("span", { class: "fp-label",
                      text: `Recorded before  ·  ${e.algorithm}  ·  line ${e.line}` }),
          h("span", { class: "mono", text: e.fingerprint })))
      : [h("div", {},
          h("span", { class: "fp-label", text: "Recorded before" }),
          h("span", { text: "Already removed from known_hosts." }))];

    mount(host,
      h("h2", { text: `${p.name}: host key changed` }),
      h("p", { class: "sheet-sub",
               text: `${target} now identifies itself with a different key than the one ` +
                     `known_hosts recorded. That is expected when the server was rebuilt, ` +
                     `reinstalled or recreated — a cloud VM brought back from an image or ` +
                     `template gets a fresh key. It is also what a man-in-the-middle looks like.` }),
      h("div", { class: "fp-compare" },
        ...previous,
        h("div", {},
          h("span", { class: "fp-label", text: `Presented now  ·  ${change.algorithm}` }),
          h("span", { class: "mono", text: change.fingerprint }))),
      h("p", { class: "sheet-note",
               text: "Trust it only if you know the server changed. If you can, check the new " +
                     "fingerprint against the server itself — its console or serial log in your " +
                     `cloud provider, or ssh-keygen -lf /etc/ssh/ssh_host_${hostKeyFile}_key.pub ` +
                     "run there. If nothing should have changed, cancel and ask the server's admin." }),
      h("p", { class: "sheet-hint", style: "margin-left:0",
               text: `Trusting it removes the old entry from ${change.known_hosts} (a backup ` +
                     `is kept) and records this key, so the terminal's ssh works again too.` }),
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Cancel", onclick: close }),
        trust));
  });
}

/* known hosts editor */

async function knownHostsSheet() {
  let entries, filePath;
  try {
    [entries, filePath] = await Promise.all([
      invoke("list_known_hosts"),
      invoke("known_hosts_path"),
    ]);
  } catch (e) { fail(e); return; }

  sheet((host, close) => {
    host.classList.add("sheet-wide");
    const selection = new Map();   // line -> fingerprint
    let filter = "";

    const listEl = h("div", { class: "host-list" });
    const countEl = h("span", {});
    const removeBtn = h("button", { class: "btn btn-danger", text: "Remove" });
    const err = h("div", { class: "sheet-error", hidden: true });

    const describe = (e) => {
      if (e.hashed) return "hashed entry — name not recoverable";
      if (!e.hosts.length) return "unreadable line";
      return e.hosts.join(", ");
    };

    const matches = (e) => {
      if (!filter) return true;
      const hay = [...e.hosts, e.fingerprint, e.comment, e.algorithm].join(" ").toLowerCase();
      return hay.includes(filter);
    };

    function paint() {
      const visible = entries.filter(matches);

      listEl.replaceChildren(...(visible.length ? visible.map((e) => {
        const cb = h("input", {
          type: "checkbox",
          checked: selection.has(e.line),
          onchange: (ev) => {
            if (ev.target.checked) selection.set(e.line, e.fingerprint);
            else selection.delete(e.line);
            paint();
          },
        });

        return h("div", { class: `host-entry${selection.has(e.line) ? " selected-for-removal" : ""}` },
          cb,
          h("div", { class: "entry-main" },
            h("span", {
              class: `entry-host${e.hosts.length ? "" : " unnamed"}`,
              text: describe(e),
            }),
            h("span", { class: "entry-meta",
                        text: [e.algorithm, e.fingerprint].filter(Boolean).join("  ·  ") || `line ${e.line}` }),
            e.comment ? h("span", { class: "entry-meta", text: e.comment }) : null,
            e.used_by.length
              ? h("span", { class: "entry-used", text: `Used by ${e.used_by.join(", ")}` })
              : null),
          h("div", { class: "entry-tags" },
            e.marker ? h("span", { class: "tag danger", text: e.marker }) : null,
            e.hashed ? h("span", { class: "tag", text: "hashed" }) : null,
            !e.parsed ? h("span", { class: "tag warn", text: "unreadable" }) : null,
            h("span", { class: "tag", text: `line ${e.line}` })));
      }) : [h("p", { class: "muted-row", text: filter ? "No matches." : "This file has no entries." })]));

      const n = selection.size;
      countEl.textContent =
        `${entries.length} entr${entries.length === 1 ? "y" : "ies"}` +
        (filter ? `  ·  ${visible.length} shown` : "") +
        (n ? `  ·  ${n} selected` : "");
      removeBtn.disabled = n === 0;
      removeBtn.textContent = n ? `Remove ${n}` : "Remove";
    }

    const search = h("input", {
      type: "text", placeholder: "Filter by host, fingerprint or comment", spellcheck: "false",
      oninput: (ev) => { filter = ev.target.value.trim().toLowerCase(); paint(); },
    });

    bindSubmit(removeBtn, err, async () => {
      const chosen = [...selection.entries()].map(([line, fingerprint]) => ({ line, fingerprint }));
      const removed = await invoke("remove_known_hosts", { entries: chosen });

      // Re-read rather than patching locally: line numbers shift on every
      // delete, and a stale list would target the wrong rows next time.
      entries = await invoke("list_known_hosts");
      selection.clear();
      paint();
      toast(`Removed ${removed} entr${removed === 1 ? "y" : "ies"} from known_hosts`, "success");
    });

    mount(host,
      h("h2", { text: "Known hosts" }),
      h("p", { class: "sheet-sub", text: `${filePath} — the host keys easySSH and ssh trust. Remove an entry when a server has been rebuilt or its key legitimately changed; the next connection records the new one.` }),
      h("div", { class: "select-all-row" },
        countEl,
        h("div", {},
          h("button", { class: "link-btn", text: "Select all shown",
            onclick: () => {
              for (const e of entries.filter(matches)) selection.set(e.line, e.fingerprint);
              paint();
            } }),
          h("span", { text: "  ·  " }),
          h("button", { class: "link-btn", text: "None",
            onclick: () => { selection.clear(); paint(); } }))),
      search,
      listEl,
      err,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Close",
          onclick: () => { host.classList.remove("sheet-wide"); close(); } }),
        removeBtn));

    search.style.width = "100%";
    search.style.marginBottom = "6px";
    paint();
  });
}

/* keys overview */

function keysSheet() {
  sheet((host, close) => {
    host.classList.add("sheet-wide");
    const rows = state.keys.length
      ? state.keys.map((k) => h("div", { class: "tunnel-row key-row" },
          // Fingerprints have no spaces to wrap at, so they are told to break
          // anywhere (people compare them, so none of it is hidden); names
          // and comments are cut off with an ellipsis, the whole in a tooltip.
          h("div", { class: "tunnel-main key-main" },
            h("span", { class: "tunnel-name key-line", title: k.path,
                        text: `${k.name}  ·  ${k.algorithm}${k.encrypted ? "  ·  passphrase" : ""}` }),
            h("span", { class: "tunnel-path mono key-fp", text: k.fingerprint }),
            k.comment ? h("span", { class: "tunnel-path key-line", title: k.comment, text: k.comment }) : null),
          h("div", { class: "key-actions" },
          // The place to delete or move a key: easySSH itself never deletes
          // one, and the agent API sends people here when asked to.
          h("button", {
            class: "btn btn-plain btn-small", text: "Show in Folder",
            title: `Show ${k.path} in the file manager`,
            onclick: () => invoke("reveal_key", { path: k.path }).catch(fail),
          }),
          h("button", {
            class: "btn btn-plain btn-small", text: "Show",
            title: "Show the public key",
            onclick: () => showPublicKeySheet(k.path),
          }),
          h("button", {
            class: "btn btn-plain btn-small", text: "Copy",
            onclick: async () => {
              try {
                copyText(await invoke("public_key_text", { path: k.path }), "Public key copied");
              } catch (e) { fail(e); }
            },
          }))))
      : [h("p", { class: "muted-row",
                  text: `No keys found in ${state.location?.dir ?? "~/.ssh"} yet.` })];

    mount(host,
      h("h2", { text: "SSH keys" }),
      h("p", { class: "sheet-sub",
               text: `Private keys found in ${state.location?.dir ?? "~/.ssh"}.` }),
      h("div", {}, ...rows),
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Close", onclick: close }),
        h("button", { class: "btn btn-primary", text: "Generate…",
                      onclick: () => generateKeySheet(() => keysSheet()) })));
  });
}
