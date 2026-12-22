/* agents.js — the Agents API from the window's side: the "Agent prompt"
   button, the Agents sheet (on/off, the skill, recent activity), and what
   the window says when an agent does something. Agent-supplied text (its
   name, paths, commands) is only ever set as text, never as markup. */

state.agent = { enabled: false, running: false, url: null, discovery_path: "", error: null };
state.agentActivity = [];

async function reloadAgentStatus() {
  try { setAgentStatus(await invoke("agent_api_status")); } catch { /* shown as off */ }
  try { state.agentActivity = await invoke("agent_activity"); } catch { state.agentActivity = []; }
}

let agentFlash = null;

function setAgentStatus(s) {
  state.agent = s;
  renderAgentLamp();
}

/** The lamp on the button: green while agents can reach easySSH, red when
 *  it should but cannot, amber for a moment whenever an agent does something,
 *  absent while access is off. */
function renderAgentLamp() {
  const a = state.agent;
  const lamp = agentFlash ? { cls: "amber blink", label: agentFlash }
    : a.running ? { cls: "green", label: `Agent access on — ${a.url}` }
    : a.enabled && a.error ? { cls: "red", label: `Agent access could not start: ${a.error}` }
    : null;
  setLamp($("agent-led"), lamp);
  $("agent-prompt-btn").title = a.running
    ? "Copy a prompt that lets your AI agent use easySSH (agent access is on)"
    : "Turn on agent access and copy a prompt for your AI agent (Claude Code, Codex, Gemini CLI…)";
}

async function copyAgentPrompt() {
  const prompt = await invoke("agent_prompt", { selected: selected()?.name ?? null });
  await copyText(prompt, "Prompt copied — paste it into Claude Code, Codex, Gemini CLI or another agent");
}

$("agent-prompt-btn").addEventListener("click", async () => {
  if (!state.agent.running) { agentSheet({ consent: true }); return; }
  try { await copyAgentPrompt(); } catch (e) { fail(e); }
});
$("agent-more").addEventListener("click", () => agentSheet());

/** What agents can and cannot do, in plain words, for the consent sheet and
 *  the Agents sheet. */
function agentRules() {
  const li = (t) => h("li", { text: t });
  return h("div", { class: "agent-rules" },
    h("div", {},
      h("strong", { text: "Agents can" }),
      h("ul", {},
        li("list, add and change connections and tunnels"),
        li("connect with keys, run commands, browse folders"),
        li("send and fetch files, share a file by link"),
        li("list and generate keys"))),
    h("div", {},
      h("strong", { text: "Agents can't" }),
      h("ul", {},
        li("delete keys, or connections they didn't add"),
        li("use your passwords or passphrases"),
        li("trust a new or changed server key"),
        li("touch .ssh folders, or close your sessions unasked"))));
}

function agentSheet({ consent = false } = {}) {
  sheet((host, close) => {
    host.classList.add("sheet-wide");

    if (consent) {
      const go = h("button", { class: "btn btn-primary", text: "Turn On & Copy Prompt" });
      go.addEventListener("click", async () => {
        go.disabled = true;
        try {
          setAgentStatus(await invoke("set_agent_api", { enabled: true }));
          await copyAgentPrompt();
          close();
        } catch (e) { fail(e); go.disabled = false; }
      });
      mount(host,
        h("h2", { text: "Let an AI agent use easySSH" }),
        h("p", { class: "sheet-sub",
                 text: "Turn on agent access, then paste the prompt into Claude Code, Codex, Gemini CLI or any agent that can run commands on this computer. It can then use your connections the way you do here — and you'll see everything it does in this window." }),
        agentRules(),
        h("p", { class: "agent-note",
                 text: "easySSH listens only on 127.0.0.1, with a key that only your user account can read and that changes every time easySSH starts. Web pages are refused. You can turn it off at any time from the ⋯ beside the button." }),
        h("div", { class: "sheet-actions" },
          h("button", { class: "btn", text: "Cancel", onclick: close }), go));
      return;
    }

    const body = h("div");
    const draw = () => {
      const a = state.agent;
      const sw = h("div", { class: "switch", role: "switch", tabindex: "0",
                            "aria-checked": String(a.enabled), "aria-label": "Agent access" });
      const toggle = async () => {
        try { setAgentStatus(await invoke("set_agent_api", { enabled: !state.agent.enabled })); }
        catch (e) { fail(e); await reloadAgentStatus(); }
        draw();
      };
      sw.addEventListener("click", toggle);
      sw.addEventListener("keydown", (e) => { if (e.key === " " || e.key === "Enter") { e.preventDefault(); toggle(); } });

      const lampCls = a.running ? "green" : a.enabled && a.error ? "red" : "unknown";
      const statusText = a.running ? `On — listening on ${a.url}`
        : a.enabled && a.error ? `Could not start: ${a.error}` : "Off";

      const activity = state.agentActivity.slice(0, 50);
      body.replaceChildren(
        h("div", { class: "agent-status" },
          h("span", { class: `led ${lampCls}` }),
          h("span", { class: "agent-status-text", text: statusText }),
          sw),
        h("div", { class: "copy-row agent-copy" },
          h("span", { class: "copy-label", text: "File" }),
          h("code", { class: "mono copy-value", text: a.discovery_path, title: a.discovery_path }),
          h("button", { class: "btn btn-small", text: "Copy",
                        onclick: () => copyText(a.discovery_path, "Path copied") })),
        h("div", { class: "agent-buttons" },
          h("button", { class: "btn btn-small", text: "Copy Prompt", disabled: !a.running,
                        onclick: () => copyAgentPrompt().catch(fail) }),
          h("button", { class: "btn btn-small", text: "Revoke Access", disabled: !a.running,
                        title: "New port and key: every agent that read the old ones is cut off",
                        onclick: async () => {
                          try {
                            setAgentStatus(await invoke("rotate_agent_token"));
                            toast("New key issued — agents must re-read the key file");
                            draw();
                          } catch (e) { fail(e); }
                        } })),
        h("h3", { class: "agent-h", text: "What agents may do" }),
        agentRules(),
        h("h3", { class: "agent-h", text: "Agent skill" }),
        h("p", { class: "agent-note",
                 text: "A skill teaches an agent easySSH once, so you needn't paste the prompt each time." }),
        h("div", { class: "agent-buttons" },
          h("button", { class: "btn btn-small", text: "Install for Claude Code", onclick: installSkill }),
          h("button", { class: "btn btn-small", text: "Copy SKILL.md", onclick: async () => {
            try { await copyText(await invoke("agent_skill_text"), "SKILL.md copied"); } catch (e) { fail(e); }
          } })),
        h("details", { class: "more-info" },
          h("summary", { text: "Codex, Gemini CLI and others" }),
          h("p", { text: "Codex: save SKILL.md as ~/.codex/skills/easyssh/SKILL.md (or paste it into ~/.codex/AGENTS.md), and allow network access for the session — Codex's sandbox blocks 127.0.0.1 by default." }),
          h("p", { text: "Gemini CLI: save it as ~/.gemini/easyssh.md and add the line @easyssh.md to ~/.gemini/GEMINI.md." }),
          h("p", { text: "Anything else: paste the prompt. The API also serves the skill at /v1/skill and a full reference at /v1/help." })),
        h("h3", { class: "agent-h", text: "Recent activity" }),
        activity.length
          ? h("div", { class: "agent-activity" }, ...activity.map((e) =>
              h("div", { class: "agent-row" },
                h("span", { class: `led ${e.ok ? (e.notify ? "green" : "unknown") : "red"}` }),
                h("span", { class: "agent-when", text: new Date(e.at * 1000).toLocaleTimeString() }),
                h("span", { class: "agent-what", text: `${e.agent}: ${e.summary}`, title: `${e.method} ${e.path}` }))))
          : h("p", { class: "muted-row", text: "Nothing yet." }));
    };
    draw();
    const redraw = () => { if (host.contains(body)) draw(); };
    agentSheetRedraw = redraw;

    mount(host,
      h("h2", { text: "AI agents" }),
      h("p", { class: "sheet-sub",
               text: "Agents on this computer can use easySSH through a local API while access is on." }),
      body,
      h("div", { class: "sheet-actions" },
        h("button", { class: "btn", text: "Close", onclick: () => { agentSheetRedraw = null; close(); } })));
  });
}

/** Redraws the Agents sheet when it is open and something changes. */
let agentSheetRedraw = null;

async function installSkill() {
  try {
    const path = await invoke("install_agent_skill", { overwrite: false });
    toast(`Skill installed at ${path} — Claude Code picks it up in new sessions`, "success", 7000);
  } catch (e) {
    const msg = String(e);
    if (msg.startsWith("exists:")) {
      // Asked in a sheet of our own: the dialog plugin makes window.confirm
      // asynchronous, so `!confirm(…)` was always false and the user's own
      // SKILL.md was replaced without asking.
      const path = msg.slice(7);
      sheet((host, close) => {
        const err = h("div", { class: "sheet-error", hidden: true });
        const go = h("button", { class: "btn btn-danger", text: "Replace" });
        bindSubmit(go, err, async () => {
          await invoke("install_agent_skill", { overwrite: true });
          close();
          toast(`Skill replaced at ${path}`, "success");
        });
        mount(host,
          h("h2", { text: "Replace the existing skill?" }),
          h("p", { class: "sheet-sub",
                   text: `${path} already exists and is different — perhaps edited by you. Replacing it puts easySSH's skill in its place.` }),
          err,
          h("div", { class: "sheet-actions" },
            h("button", { class: "btn", text: "Keep Mine", onclick: close }), go));
      }, { stack: !!currentSheet });
    } else fail(e);
  }
}

listen("agent-api-changed", (e) => { setAgentStatus(e.payload); agentSheetRedraw?.(); });

listen("agent-activity", (e) => {
  const a = e.payload;
  state.agentActivity.unshift(a);
  state.agentActivity.length = Math.min(state.agentActivity.length, 100);
  agentFlash = `${a.agent}: ${a.summary}`;
  renderAgentLamp();
  clearTimeout(renderAgentLamp.timer);
  renderAgentLamp.timer = setTimeout(() => { agentFlash = null; renderAgentLamp(); }, 2000);
  agentSheetRedraw?.();

  if (a.first_from_agent) toast(`${a.agent} started using easySSH`, "", 6000);
  if (!a.ok && a.notify) {
    toast(`${a.agent} was refused: ${a.summary}`, "error", 8000);
  } else if (a.notify) {
    toast(`${a.agent} ${a.summary}`, "success", 6000);
  }
});

/* An agent changed a setting: show the new values. */
listen("settings-changed", async () => { await reloadSettings(); renderSidebar(); renderDetail(); });

reloadAgentStatus();
