# easySSH × AI agents — integration proposal

Scope: (1) how the agent-facing text (SKILL.md, help.md, the copied prompt) should be
written so agents use easySSH reliably, with a full replacement SKILL.md; (2) the best
integration architecture for "SSH across many machines, local and remote agents", judged
against the 1.7.0 HTTP API.

All file:line references are to the repo at commit `9e0f473` (master).

---

## 0. What exists today (the baseline)

| Area | Today | Where |
|---|---|---|
| Transport | HTTP/1.1 on `127.0.0.1:<random port>`, one request per connection, no keep-alive, no streaming. 10 s deadline on reading the request only; handlers can run longer (`run` up to 600 s). | `agentapi/http.rs:1-13, 30, 341-368` |
| Auth | One 256-bit bearer token for all agents, new on every start / Revoke. Host-header and browser (Origin/Sec-Fetch-Site/OPTIONS) refusal. | `agentapi/mod.rs:131-135, 183-265`; `http.rs:279-311` |
| Discovery | `agent-api.json` (url, token, pid…) + `agent-api.curl` (curl config holding the header), 0600, removed on stop. | `mod.rs:126-179` |
| Concurrency | 16 requests in flight, 64 sockets. A long poll holds a slot. | `http.rs:33, 37`; `mod.rs:214-215` |
| Agent identity | Self-declared `X-Agent-Name`, cleaned to 40 chars. | `guard.rs:345-358`; `routes.rs:131` |
| Commands | `run` = SSH `exec` channel, **no PTY, stdin closed**, default 120 s / max 600 s, 4 MiB output cap; on timeout the channel is closed and code 255 + `[stopped after Ns …]` is appended to stderr. | `routes.rs:855-880`; `commands/terminals.rs:111-141`; `ssh/remote.rs:37-140` |
| Guard rails | `risky_command` is a substring/word pattern deny-list for writes to keys/authorized_keys/sshd, `rm -rf ~`, stopping sshd, passwd/usermod. Documented as a guard rail, not a boundary. | `guard.rs:159-238` |
| Local file guard | Send/share refuse protected dirs (`.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, gcloud, Keychains, app dir) and any tree holding a `.ssh` or a private key. | `guard.rs:39-152, 276-334` |
| Groups | Exposed per connection (`group`), including ssh-config hosts' sidebar groups; no group filter or group operation. | `routes.rs:424`; `state.rs:257-262` |
| Audit | In-memory ring of 100 entries; GETs not recorded unless refused; `run` logged as the first 80 chars, no exit code, not toasted. Lost on quit. | `mod.rs:43, 306-315`; `routes.rs:147, 870, 878` |
| Approvals | None. Either allowed or refused with `ask_user`. | `routes.rs` throughout |
| Agent setup | "Agent prompt" copies text pointing at the discovery file (`mod.rs:320-346`); "Install for Claude Code" writes only `SKILL.md` into `~/.claude/skills/easyssh/` (`mod.rs:349-367`); Codex/Gemini instructions are manual (`ui/js/agents.js:144-148`, `agent-skill/README.md`). |
| Remote-forward machinery | Share-by-link already does `tcpip_forward("127.0.0.1", 0)` on the server and answers forwarded channels in-process. Reusable for bridging the API to a remote agent. | `publish.rs:1-27, 840`; `commands/publish.rs:81-126` |

The foundation is good: one code path for window and API, honest refusals with
`ask_user`, no secrets in the prompt, careful local-path guarding. What's missing is
mostly (a) how agents actually execute the skill, (b) many-host ergonomics, (c)
long-running work, and (d) finer-grained consent.

---

## Part 1 — The agent-facing text

### 1.1 Critique of the current SKILL.md / help.md / prompt

**Mechanical bugs (P0)**

1. **The `ez` helper is a shell function, and shell state doesn't survive between tool
   calls.** Claude Code's Bash tool (and Codex's exec) starts a fresh shell for each
   command, so `ez()` and `export EZ_AGENT=…` (`SKILL.md:30-46`) are gone on the next call.
   In practice the agent either pastes the 15-line function into every command (costly and
   error-prone) or gives up on it and hand-rolls `curl`, losing the "re-read the file on
   every call" property and often putting the token on the command line. Fix: ship the
   helper as an executable file next to SKILL.md (`scripts/ez`) and call it by path.
   Claude Code substitutes `${CLAUDE_SKILL_DIR}` in skill content and in `allowed-tools`
   ([skills docs](https://code.claude.com/docs/en/skills)).
2. **JSON quoting.** `ez POST …/run '{"command":"df -h"}'` falls apart as soon as the
   command has quotes, `$`, backslashes or newlines (`grep -r "foo" .`, `awk '{print $1}'`).
   This is the most common way an agent breaks a call. The helper needs a `run`
   subcommand that JSON-escapes for the agent, plus stdin bodies (`-`) for everything else.
3. **The install writes only SKILL.md** (`mod.rs:349-367`), so a bundled script would
   never arrive. `install_skill` must write `scripts/ez` (0755) as well, and the site's
   `curl` one-liners (`site/index.html` "Set up your agent") must fetch it too.

**Content gaps**

4. **Safety rules cover only SSH-lockout cases.** The Rules section (`SKILL.md:84-96`)
   lists what easySSH refuses, but says nothing about what *the agent* should check with
   the user first: deleting data, restarting services, package upgrades, DB migrations,
   `git push --force`, writes to production, reboots. Those are the real risks, and the
   pattern guard (`guard.rs:161`) doesn't cover them by design.
5. **No secrets hygiene.** `run` output goes straight into the agent transcript. Nothing
   says "don't `cat .env`", "use `test -f` / `grep -c` / `wc -c`", or "never echo tokens
   or private keys". Worse, `run "cat ~/.ssh/id_ed25519"` is *allowed*: `risky_command`
   needs both a sensitive path **and** a writer (`guard.rs:198-205`), while `fetch`
   refuses any remote `.ssh` path (`guard.rs:155-157`). That's inconsistent with "keys
   never leave through an agent" (see recommendation R9).
6. **No guidance on the execution environment**: no TTY, stdin closed (`remote.rs:48,
   59`), a non-interactive and often non-login shell (PATH can differ from the user's
   terminal), `sudo` that prompts will fail. Agents waste turns on `top`, `less`, `vim`,
   `sudo apt upgrade`, pagers in `git`/`systemctl`.
7. **No guidance on long-running work.** The 600 s cap is mentioned, but not that on
   timeout easySSH just closes the channel (`remote.rs:103-108`). Without a PTY the
   remote process isn't reliably killed and may keep running orphaned, or die on its next
   write. Agents need to know to use `nohup`/`tmux` and poll.
8. **No output-size discipline.** Up to 4 MiB of stdout (`terminals.rs:131`) can come back
   into the context window. The skill should say to filter on the server (`| tail -n
   200`, `| head`, `--since`, `grep -m`).
9. **No multi-host patterns.** It doesn't cover running the same thing on a group,
   comparing results, rolling changes (canary first), or the 16-in-flight limit
   (`http.rs:33`): a naive parallel loop over 30 hosts gets 503s.
10. **Incomplete error table.** `SKILL.md:98-103` leaves out 400 (the message names the
    bad field), 404 (`GET /v1/connections`), 408, 503 `busy` (back off and retry), 409
    `ambiguous` (use the `id` from `details`), 409 `user_session`, and how to read code 255
    plus a `[stopped after …]` / `[output cut off …]` marker in stderr.
11. **When to use easySSH vs plain `ssh` is left implicit.** "Without the API"
    (`SKILL.md:105-109`) should be a decision rule: prefer easySSH when it's running
    (the user sees everything, host trust is enforced, refusals are guarded). Use
    `ssh <alias>` only when easySSH is closed and the user agreed, or for an interactive
    TTY task the API can't do.
12. **Three sources of truth.** The rules exist in SKILL.md, help.md (`help.md:43-58`) and
    the copied prompt (`mod.rs:326-342`), each worded a little differently. They will
    drift. The prompt should say "fetch `GET /v1/skill` and follow it" plus the three
    discovery steps, and help.md should stay a pure reference.
13. **Description/trigger.** The current description (`SKILL.md:3`) is a feature list. It
    works, but it should lead with the trigger ("run commands on / move files to / check
    my servers"), name the multi-host case, and fit in well under Claude Code's
    1,536-character listing cap ([skills docs](https://code.claude.com/docs/en/skills)).
14. **Minor:** `help.md:30-31` uses a macOS-only path in its python one-liner. The helper
    parses JSON with `sed` (fine for this file, but worth a comment). `EZ_AGENT` defaults
    to "agent", so most activity rows read "agent: …".

### 1.2 Principles for agent-facing text

- **Executable over narrative**: one helper by absolute path, copy-pasteable recipes, no
  state that has to survive between tool calls.
- **Decision rules over feature lists**: "if X, do Y", for triggers, errors and
  confirmations.
- **Put safety in what the agent does, not only in what easySSH refuses.** The agent must
  confirm destructive or prod-affecting actions *before* calling, show the exact command
  and the hosts, and report per host afterwards.
- **Small core plus progressive disclosure.** Keep SKILL.md under ~150 lines and send
  agents to `ez GET /v1/help` (or a `reference.md` beside it) for the full endpoint list.
- **One source.** The prompt points at the skill, and the skill points at help.

### 1.3 Proposed `agent-skill/easyssh/scripts/ez`

POSIX `sh`, no python/jq dependency. Two jobs: (a) a raw API call, (b) `run`, which does
the JSON escaping.

```sh
#!/bin/sh
# ez — call easySSH's local Agents API. Reads the discovery file on every call;
# the token never appears on a command line or in output.
#   ez GET  /v1/connections
#   ez POST /v1/connections/web/connect
#   ez POST /v1/connections/web/send '{"local_path":"~/site"}'
#   ez POST /v1/connections/web/run - <<'JSON'      # body from stdin
#   {"command":"grep -r \"TODO\" src | head"}
#   JSON
#   ez run web 'df -h /'                              # JSON-escaped for you
#   ez run web --timeout 300 'make test 2>&1 | tail -n 100'
set -u
case "$(uname -s)" in
  Darwin) d="$HOME/Library/Application Support/easySSH" ;;
  MINGW*|MSYS*|CYGWIN*) d="${APPDATA:-}/easySSH" ;;
  *) d="${XDG_CONFIG_HOME:-$HOME/.config}/easySSH" ;;
esac
u=$(sed -n 's/.*"url": *"\([^"]*\)".*/\1/p' "$d/agent-api.json" 2>/dev/null)
if [ -z "$u" ]; then
  echo '{"error":"easyssh_off","message":"easySSH is not running or agent access is off","ask_user":"Open easySSH and click Agent prompt in its title bar to turn agent access on."}'
  exit 3
fi
name=${EZ_AGENT:-}
[ -n "$name" ] || { [ -n "${CLAUDECODE:-}" ] && name="Claude Code"; }
[ -n "$name" ] || name="agent"

esc() { # JSON-escape stdin to one line
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" -e "s/$(printf '\r')//g" \
    | awk 'NR>1{printf "\\n"} {printf "%s",$0}'
}
call() { # METHOD PATH [BODY|-]
  if [ $# -ge 3 ]; then
    if [ "$3" = "-" ]; then
      curl -sS -K "$d/agent-api.curl" -H "X-Agent-Name: $name" -X "$1" "$u$2" --data-binary @-
    else
      curl -sS -K "$d/agent-api.curl" -H "X-Agent-Name: $name" -X "$1" "$u$2" --data-binary "$3"
    fi
  else
    curl -sS -K "$d/agent-api.curl" -H "X-Agent-Name: $name" -X "$1" "$u$2"
  fi
}
if [ "${1:-}" = run ]; then
  conn=$2; shift 2; t=""
  if [ "${1:-}" = --timeout ]; then t=",\"timeout_secs\":$2"; shift 2; fi
  c=$(printf '%s' "$*" | esc)
  conn_enc=$(printf '%s' "$conn" | sed -e 's/%/%25/g' -e 's/ /%20/g' -e 's|/|%2F|g' -e 's/:/%3A/g')
  call POST "/v1/connections/$conn_enc/run" "{\"command\":\"$c\"$t}"
else
  call "$@"
fi
echo
```

(Windows without Git Bash gets the CLI from R2/R6. Until then, `ez.ps1` is an option,
about 40 lines of PowerShell using `Invoke-RestMethod` with the token read from the JSON.)

### 1.4 Proposed SKILL.md (full draft)

````markdown
---
name: easyssh
description: Run commands on, move files to/from, and check the user's SSH servers — one host or a whole group — through easySSH, the desktop SSH app on this computer. Use when the user mentions easySSH, a server/host/box/VM/cluster by name, "on prod/staging/the GPU box", deploying, tailing logs, checking disk/load/services across machines, copying files to or from a server, or opening a tunnel to a remote web app. Prefer it over plain ssh/scp while easySSH is running.
allowed-tools: Bash("${CLAUDE_SKILL_DIR}/scripts/ez" GET *)
---

# easySSH

easySSH is a desktop SSH app. With **Agent access** on, it serves a local API that
uses the user's saved connections. Everything you do shows live in its window, and it
refuses things only the user should do. You never see passwords or keys.

## The helper

Call easySSH only through the bundled helper, by its full path, in every command (shell
state does not carry over between your commands):

    EZ="${CLAUDE_SKILL_DIR}/scripts/ez"

If that variable isn't expanded in your environment, the helper is at
`~/.claude/skills/easyssh/scripts/ez` (Claude Code), `~/.codex/skills/easyssh/scripts/ez`
(Codex) or next to this file. Usage:

    "$EZ" GET  /v1/connections                     # any endpoint
    "$EZ" POST /v1/connections/web/connect
    "$EZ" run web 'df -h /'                        # run; quoting handled for you
    "$EZ" run web --timeout 300 'make test 2>&1 | tail -n 80'
    "$EZ" POST /v1/connections/web/send - <<'JSON' # JSON body from stdin
    {"local_path":"~/site","remote_dir":"~/deploy","compress":"tar.gz"}
    JSON

Never print, echo or `cat` the discovery file or its token.

## Start of every task

1. `"$EZ" GET /v1/connections` → pick hosts by `name`, `group`, `host`. Use the `id` when
   a name is ambiguous (409 `ambiguous` lists them).
2. Not `connected`? `"$EZ" POST /v1/connections/<conn>/connect`. A reply with
   `ask_user` (password, passphrase, first contact, changed host key) → stop and relay it.
3. Need an endpoint not shown here? `"$EZ" GET /v1/help` has the full reference.

If the helper prints `easyssh_off`, ask the user to open easySSH and click **Agent
prompt**. Don't fall back to plain ssh unless they say so.

## Running commands

The command runs with **no terminal and no stdin**, in a non-interactive shell:
- Use batch modes: `top -bn1`, `systemctl --no-pager`, `git --no-pager`,
  `journalctl --no-pager -n 200`, `DEBIAN_FRONTEND=noninteractive apt-get -y …`.
- `sudo` only as `sudo -n …`. If it says a password is required, ask the user.
  Don't try to supply one.
- PATH may differ from the user's terminal. Use full paths or `bash -lc '…'` if a tool
  "isn't found".
- Keep output small: filter on the server (`| tail -n 100`, `| head -n 50`,
  `grep -m 20`, `--since "1 hour ago"`). Output over 4 MiB is cut off.
- Reply: `code`, `stdout`, `stderr`. Code 255 with `[stopped after …]` or
  `[output cut off …]` at the end of stderr means the command did not finish normally.

**Longer than ~2 minutes** (builds, backups, model training): don't wait on `run`. Start
it detached, then poll:

    "$EZ" run box 'mkdir -p ~/.ez-jobs && cd ~/proj && nohup sh -c "make all; echo \$? > ~/.ez-jobs/build.exit" > ~/.ez-jobs/build.log 2>&1 &'
    "$EZ" run box 'tail -n 40 ~/.ez-jobs/build.log; cat ~/.ez-jobs/build.exit 2>/dev/null'

If `tmux` is there, prefer `tmux new -d -s ez-build '…'` so the user can attach with
`tmux attach -t ez-build`. Tell the user the session name.

## Many hosts

- Choose targets explicitly (a `group`, or a list of names) and **say the list** before
  changing anything.
- Read-only checks (uptime, disk, versions, `systemctl is-active`) may run on all hosts.
  Run at most 8 calls at once. On 503 `busy`, wait a second and retry.
- Changes roll out **one host first** (canary). Check it, then the rest in small batches,
  and stop at the first failure.
- Report results as a table (host · result · code). Group identical outputs
  ("11 hosts: nginx 1.24.0; db-2: not installed") rather than pasting every output.

## Files

- **Upload**: `POST /v1/connections/<c>/send` `{"local_path","remote_dir"?,"compress"?:"zip"|"tar.gz","overwrite"?}` → a transfer.
- **Download**: `POST /v1/connections/<c>/fetch` `{"remote_path","local_dir"?}` → a transfer.
  Never overwrites local files.
- Follow either with `"$EZ" GET "/v1/transfers/<id>?wait=30"` until `state` is
  `finished`, `failed` or `cancelled`. Stop with `POST /v1/transfers/<id>/stop`.
- **Hand a local file to a program on the server without copying it**:
  `POST …/share {"local_path"}` → run the reply's `fetch_command` on the server →
  `POST …/share/stop`.
- Server ↔ server: fetch to a local temp folder, then send. Or, if they can reach each
  other, run `scp`/`rsync` on one of them.
- Paths on this computer must be absolute (or start with `~/`). `.ssh` folders, keys and
  credential folders are refused both ways.

## Tunnels

`POST /v1/connections/<c>/tunnels {"local_port":8080,"remote_port":3000,"start":true}` →
the service is at `http://127.0.0.1:8080`.

## Safety rules

1. **Ask before anything destructive or hard to undo**: deleting files or data, `rm -r`,
   dropping or migrating databases, restarting or stopping services, reboots, package
   upgrades, firewall changes, `git push --force`, anything on a host or group named like
   prod/production/live. Show the exact command and the hosts, wait for a yes. A
   read-only look first (`--dry-run`, `ls`, `git status`, `nginx -t`) is always fine.
2. **Secrets stay out of the transcript.** Don't `cat`/`grep` contents of `.env`,
   credential, key or token files, or print environment variables wholesale. Check with
   `test -f`, `wc -c`, `grep -c KEY=` or `stat` instead. If output shows a secret by
   accident, don't repeat it and tell the user.
3. **`ask_user` means stop.** Pass the sentence on to the user. Don't get the same result
   another way (rephrasing a refused command, plain ssh, editing files by hand).
4. easySSH refuses agents: deleting keys; deleting connections or tunnels the agent
   didn't create; passwords and passphrases; trusting new or changed host keys; editing
   the user's ssh config; `.ssh` folders and key files; commands that change
   authorized_keys or sshd, stop sshd, change accounts, or wipe a home folder.
5. Don't disconnect sessions the user opened (`opened_by: "user"`) unless asked.
6. **Finish with a summary**: per host, what you ran or changed, what you left running
   (tmux sessions, tunnels, shares), and anything the user needs to do.

## Errors

JSON `{"error","message","ask_user"?,"details"?}`.

| Status | Do |
|---|---|
| 400 | Fix the request; `message` names the bad field. |
| 401 | easySSH restarted; just retry (the helper re-reads the file). |
| 403 | Relay `ask_user`. |
| 404 | Wrong name or endpoint; `GET /v1/connections` or `/v1/help`. |
| 409 | `not_connected` → connect; `ambiguous` → use an `id` from `details`; `busy` → wait; `host_unknown`/`host_key_changed`/`user_session` → relay `ask_user` or ask. |
| 422 | The action ran and failed; `message` is the reason. Fix or report. |
| 503 | Too many calls at once; back off 1–2 s and retry. |

## When not to use easySSH

- easySSH isn't running and the user doesn't want to open it: key-login connections
  also work as `ssh <alias>` (`GET /v1/connections/<c>/ssh-command` shows it).
- A task that truly needs an interactive terminal (a TUI installer, a REPL): ask the
  user to click **Terminal** in easySSH, or use a tmux session as above.
````

Notes on the draft:
- `allowed-tools` pre-approves **only GET calls** through the helper, so Claude Code
  won't prompt for listing and polling but still asks before `run`/`send`/`connect`.
  Agents other than Claude Code ignore it. This is the cheapest "read freely, ask to act"
  policy available today.
- The `${CLAUDE_SKILL_DIR}` substitution is Claude Code-specific. The fallback line
  covers Codex and others.
- ~150 lines, so it stays well inside the 500-line guidance, with help.md as the deep
  reference.

### 1.5 Changes to help.md and the prompt

- **help.md**: add a "Command environment" section (no PTY, stdin closed, timeout
  semantics, output markers), the 16-in-flight limit, 408/405/415, and the remote `.ssh`
  rule for fetch. Replace the python one-liner (`help.md:28-35`) with the helper. Keep the
  rules section to three lines that point at the skill.
- **Prompt** (`mod.rs:320-346`): reduce it to "(1) the discovery file path, (2) the
  curl config line, (3) `GET <url>/v1/skill` — read it and follow it". That keeps
  one source for the rules. Keep the "currently looking at <name>" line, which is good
  context.
- **Test** (`mod.rs:387-395`): also assert that SKILL.md mentions `scripts/ez` and that
  the installed skill dir contains an executable `scripts/ez`.

---

## Part 2 — Integration architecture

### 2.1 Options compared

| Option | User experience | Fit with current code | Security | Verdict |
|---|---|---|---|---|
| **Skill + curl (today)** | Paste prompt or install skill; works with any agent that has a shell. Every call is a Bash command → one opaque permission (`Bash(curl …)`), quoting pain, no per-action permissions. Codex needs network access to 127.0.0.1. | Done | OK; token in a 0600 file | Keep as the universal fallback, fixed per Part 1 |
| **MCP stdio shim (bundled binary)** | One click: "Connect Claude Code". Agent sees typed tools (`run`, `list_connections`…), and per-tool permission rules work (e.g. auto-allow `mcp__easyssh__list_connections`, always ask for `mcp__easyssh__run`). No quoting, no discovery steps, no skill needed for the basics. Works in Claude Code, Claude Desktop, Codex, Gemini CLI, Cursor, … | Thin proxy over the existing HTTP API: reads the discovery file on every call, so port/token rotation is invisible. No change to `routes.rs` needed to start. | Same trust boundary as today (same-user process reads a 0600 file). Tool annotations help clients prompt correctly. | **Recommended primary path (P0)** |
| **MCP over streamable HTTP, served by the app** | Config is `{"type":"http","url":…}`, but the port and token change every start (`mod.rs:193-199`), so a static client config breaks. That needs a fixed port or a headers helper. | `http.rs` is deliberately one-shot with no streaming (`http.rs:1-13`). The 2026-07-28 MCP revision removed protocol sessions (stateless POSTs), which fits that better, but progress streams still need SSE responses. | Fixed port = a stable target for other local users/processes (the token still guards). | P2. Useful mainly for the remote bridge (R10) and HTTP-only clients |
| **CLI wrapper (`easyssh` on PATH)** | `easyssh run --group prod -- uptime` for agents *and* humans. Cross-platform replacement for the sh helper, including Windows. | Same binary as the MCP shim, different front end. | Same as shim | P1. Ship it inside the shim binary |
| **Claude Code plugin** (skill + `.mcp.json` + optional hooks) | `/plugin marketplace add leondavi/easySSH` → skill, MCP server and an approval hook in one install. | `.mcp.json` must point at a per-OS app path; a small launcher in the plugin's `bin/` can find it. | Hooks can add PreToolUse checks | P2. Nice distribution channel once the shim exists |

**Why stdio over streamable HTTP for local agents:** the app already has the hard part
(discovery file, token rotation, guard rails). A stdio shim makes rotation invisible
because it re-reads the file on every call, and the client config never changes. HTTP MCP
would mean either a fixed port or teaching every client to re-discover, and `http.rs`
would need streaming.

**Ship the shim as a separate console binary, not as a mode of the GUI binary.** The
main binary is built with `windows_subsystem = "windows"` in release (`main.rs:2`), which
is hostile to stdio on Windows, and it would start the Tauri/WebView stack. A small
console sidecar (`easyssh-mcp`, bundled via Tauri `bundle.externalBin` in
`tauri.conf.json:31`) starts in milliseconds and has no GUI dependencies.

### 2.2 Recommendations

Each item: **benefit · size (files) · security · priority**.

---

#### R1 — Fix and upgrade the skill (Part 1) — **P0**

- **Benefit**: the existing integration starts working reliably today in every agent.
  Fewer failed calls, safer behaviour on destructive or multi-host work, and read-only
  calls auto-approved in Claude Code.
- **Size**: S (~1 day). `agent-skill/easyssh/SKILL.md` (rewrite), new
  `agent-skill/easyssh/scripts/ez`, `agentapi/mod.rs:37` (also `include_str!` the
  script), `mod.rs:349-367` (write `scripts/ez` with mode 0755; compare both files for the
  "already installed" check), `mod.rs:320-346` (shorter prompt), `help.md`,
  `agent-skill/README.md`, `site/index.html` setup snippets, `.gitattributes` (keep LF
  on the script, as commit `d7a5371` did for the skill).
- **Security**: improves things. The token stays off argv. The GET-only `allowed-tools`
  pattern keeps every state change behind Claude Code's permission prompt. Explicit
  secrets and destructive-action rules cover what `risky_command` doesn't.

---

#### R2 — `easyssh-mcp`: a bundled stdio MCP server — **P0**

- **Benefit**: typed tools instead of curl strings, per-tool permissions in the agent,
  no setup prompt, and the same server for Claude Code, Claude Desktop, Codex, Gemini CLI
  and Cursor. Likely removes Codex's need for sandbox network access, since MCP servers
  run as their own process (verify against current Codex behaviour).
- **Design**:
  - Proxy to the HTTP API. On every tool call, read `agent-api.json` (path logic shared
    with `mod.rs:126-129` via a tiny shared module). If it's missing, return a tool
    error: "easySSH isn't running or agent access is off — ask the user to open easySSH
    and click Agent prompt."
  - Send `X-Agent-Name` from MCP `clientInfo` (e.g. "claude-code"), so activity rows name
    the real client.
  - **Tools** (~16, deterministic order). Annotations follow MCP tool annotations
    (`readOnlyHint`, `destructiveHint`, `openWorldHint`):
    `status`, `list_connections{connected?,group?,query?}` (ro),
    `get_connection` (ro), `connect{conn|group}`, `run{conn,command,timeout_secs?,tail_lines?}`
    (destructive), `run_many{targets|group,command,concurrency?,stop_on_error?}`
    (destructive, R3), `list_dir` (ro), `send`, `fetch`, `transfer_status{id,wait?}` (ro),
    `stop_transfer`, `share_file`/`stop_share`, `tunnel_create`/`tunnel_start`/`tunnel_stop`,
    `list_keys` (ro), `public_key` (ro), `generate_key`, plus `job_*` once R5 lands.
  - `ask_user` replies become `isError: true` results whose text starts with
    `NEEDS THE USER:`, followed by the sentence. A short server `instructions` string carries
    the five safety rules from §1.4.
  - **Output shaping** in the shim: return at most ~400 lines / 64 KiB of `run` output
    (head + tail with an omitted-bytes note), and offer `save_to` to write the full output
    to a local file. Agents' MCP clients cap tool output, and 4 MiB in context is never
    useful.
  - Long polls stay ≤ 30 s per call (`transfer_status{wait}`), well inside client tool
    timeouts (Claude Code: `MCP_TOOL_TIMEOUT`, per-server `timeout`).
  - Subcommands give the CLI (R6) for free: `easyssh-mcp` with no arguments = MCP over
    stdio; `easyssh-mcp run web -- df -h` = CLI.
- **Size**: M–L (~800–1,200 lines). New `src-tauri/src/bin/easyssh-mcp.rs` (or a small
  workspace crate `mcp/`), the official Rust MCP SDK (`rmcp`) or a hand-rolled JSON-RPC
  loop (the tool set is small). `tauri.conf.json` `bundle.externalBin`; `scripts/build.sh`,
  `scripts/build.ps1`, `.github/workflows/release.yml` and `apt.yml` to build, sign and
  notarize the sidecar on macOS and install it as `/usr/bin/easyssh-mcp` in the .deb.
  No change to `routes.rs` is needed for the first version.
- **Security**: no new trust boundary. It's a same-user process reading the same 0600
  file. Annotations let clients prompt for `run`/`send`, though they are hints and the
  app must keep enforcing (it does). Don't log tokens. The shim must never accept the
  token as an argument or environment variable from config files, which keeps it out of
  `~/.claude.json` and similar.

---

#### R3 — Fleet operations: `run_many` / `connect_many`, group-aware — **P0**

- **Benefit**: this is the core "SSH across multiple machines" experience. "Check disk on
  prod", "restart worker on all GPU boxes, canary first" become one call, with a grouped
  summary. Today an agent has to loop itself, hits the 16-slot limit (`http.rs:33`)
  because each `run` holds a slot for its whole duration, and spends a turn per host.
- **API**:
  `POST /v1/run {"targets": ["web","db"] | {"group":"prod"}, "command", "timeout_secs"?,
  "concurrency"?: 8 (max 32), "stop_on_error"?: false, "canary"?: "web"}`
  → `{"results":[{"conn","code","stdout","stderr","ms","error"?,"ask_user"?}],
  "summary":{"ok":n,"failed":n,"skipped":n,"distinct_outputs":[{"stdout_hash","hosts":[…],"sample"}]}}`.
  Hosts that aren't connected are connected first where allowed (key + known host).
  The rest come back as `skipped` with their `ask_user`, so one password host doesn't
  fail the batch. `risky_command` is checked once up front. Also add
  `POST /v1/connect {"group"}` and `GET /v1/connections?group=prod`.
- **Size**: S–M (~250 lines). `agentapi/routes.rs` (new routes near the dispatch table at
  `routes.rs:179-310`, reusing `resolve` at 341, the connect logic at 702 and
  `commands::run_command`), a `tokio::task::JoinSet` with a semaphore (no new crate),
  `help.md`, the skill. In the UI, the activity row reads "ran `uptime` on 12 hosts in prod
  (11 ok, 1 failed)".
- **Security**: a bigger blast radius per call, so R4's policies apply per target, a
  group with any `ask`-level host triggers one combined approval, and the activity
  entry is a notifying one (`notify: true`). Cap concurrency to protect the laptop and the
  servers.

---

#### R4 — Per-connection agent access levels and in-app approvals — **P1** (the "hidden" level alone is P0-cheap)

- **Benefit**: users can safely point agents at a mixed fleet: personal dev boxes fully
  open, prod gated, the bank VPN invisible. This is the most-requested control in tools
  of this kind. Today it's all or nothing: anything visible in the sidebar is usable
  (`routes.rs:341-379`).
- **Design**: a per-connection (and per-group default) setting **Agent access**:
  - `hidden`: `resolve()` and the list skip it, so agents can't see it at all.
  - `read`: list, status, `ls`, `fetch`, tunnels to it; `run`/`send`/`share` refused with
    `ask_user` "<name> is read-only for agents; change it in easySSH".
  - `ask` (default for groups named prod/production, and suggested for user-created
    connections): each `run`/`send`/`share`/`disconnect` shows an **approval sheet in the
    easySSH window** with agent name, host(s) and the exact command. Choices: Allow once /
    Allow this agent on this host for 15 min / Deny. The HTTP request waits for the
    answer, up to 120 s; then 403 `declined` with `ask_user`.
  - `full`: today's behaviour.
  - The approval lives in easySSH's own window on purpose, not in the agent's UI (MCP
    elicitation) or a hook: the agent can't fake it, and it works the same for every
    agent. The MCP shim's tool descriptions mention that a call may wait for the user.
- **Size**: M (~500 lines). `model.rs` (Profile `agent_access`, layout field for groups),
  `ezconfig` persistence, `routes.rs` (gate in `resolve`, `run`, `send`, `share`,
  `create_tunnel`, `disconnect`), `agentapi/mod.rs` (a pending-approvals map of
  `oneshot` senders in `Control`, `mod.rs:52-64`), a new Tauri command
  `answer_agent_approval` in `commands/agents.rs`, an approval sheet + per-connection
  selector in `ui/js/agents.js` and the detail view, plus a native notification when the
  window is in the background. Note: approval waits hold one of the 16 in-flight slots
  (`http.rs:33`); count them separately or raise the limit.
- **Security**: a real upgrade. It turns the pattern guard (bypassable by design,
  `guard.rs:159-161`) into a human-in-the-loop boundary for sensitive hosts. The hard
  parts: show the *full* command (no truncation) in a monospace, scrollable view; make
  "Allow 15 min" per agent name *and* per host; never auto-approve on timeout. An agent
  on the same account could click the UI with OS automation, which is out of scope, the
  same as today.

---

#### R5 — Jobs: long-running commands with incremental output (tmux-backed) — **P1**

- **Benefit**: builds, deploys, training runs, `apt upgrade`, test suites. Anything over
  a few minutes becomes start → poll → done. It survives laptop sleep and easySSH
  restarts, because the state lives on the server, and the user can `tmux attach` to the
  same session. It also fixes the orphan-on-timeout problem (`remote.rs:72-76, 103-108`).
- **API**:
  `POST /v1/connections/{c}/jobs {"command","name"?,"cwd"?}` → `{"id","session":"ez-<id>"}`.
  On the server: `tmux new-session -d -s ez-<id> "sh -c '<cmd>' > ~/.cache/easyssh/jobs/<id>.log 2>&1; echo $? > …/<id>.exit"`.
  Fallback without tmux: `setsid nohup sh -c … &`, with the pid recorded.
  `GET /v1/jobs/{id}?since=<byte offset>&wait=30` → `{"state","code"?,"output","next"}`
  (reads `tail -c +offset`, long-polls like transfers). `POST /v1/jobs/{id}/stop`
  (`tmux kill-session` / `kill -TERM -<pgid>`). `GET /v1/connections/{c}/jobs`.
  Jobs show in the Files card / activity with the agent's name.
- **Size**: M (~400 lines). New `src-tauri/src/agentapi/jobs.rs` (or `src-tauri/src/jobs.rs`
  beside `transfers.rs`, copying its long-poll registry), routes, help, skill, and an
  MCP `job_start`/`job_output`/`job_stop`. The UI gets a small "Jobs" list per connection
  with **Attach** (opens a terminal running `tmux attach -t ez-<id>` via the existing
  terminal launcher, `commands/terminals.rs:92`).
- **Security**: commands go through the same `risky_command` + R4 gate. Logs land in a
  0700 dir on the server and are capped with `tail -c` on read. Jobs outlive the
  agent, so the UI must list and stop them, and the end-of-task summary rule (§1.4 rule 6)
  matters.

---

#### R6 — `easyssh` CLI (same binary as the MCP shim) — **P1**

- **Benefit**: a cross-platform, human-friendly replacement for the sh helper:
  `easyssh ls`, `easyssh run web -- df -h`, `easyssh run --group prod -- uptime`,
  `easyssh send web ./site ~/deploy --tar`, `easyssh job start box -- make all`. Agents
  without MCP (Aider, scripts, CI on the laptop) and humans get the same ergonomics.
  Windows works without Git Bash.
- **Size**: S on top of R2 (~300 lines of argument parsing and printing). Put it on PATH:
  the .deb installs `/usr/bin/easyssh`. macOS: an "Install command-line tool" button that
  symlinks into `~/.local/bin` (or `/usr/local/bin` with an admin prompt). Windows: the
  NSIS installer adds the user PATH entry (`tauri.conf.json` `nsis.installMode:
  currentUser`).
- **Security**: same as R2. Plain-text output should never include the token. The
  `run` exit code becomes the CLI's exit code, so scripts behave.

---

#### R7 — One-click "Connect an agent" in the AI agents sheet — **P1**

- **Benefit**: replaces "copy prompt / paste / install skill / edit config" with one
  button per detected agent. That's the biggest friction cut for non-experts.
- **Design**: detect agents (`claude` on PATH, `~/.codex/`, `~/.gemini/`, `~/.cursor/`,
  the Claude Desktop config folder) and, per agent, **Connect**, which:
  - Claude Code: run `claude mcp add --scope user easyssh -- "<abs path>/easyssh-mcp"`
    (the CLI owns `~/.claude.json`, which holds much more than MCP config, so don't edit
    it directly) and install the skill (R1). Stdio entries take `command`/`args`/`env`.
    Scopes are local/project/user ([Claude Code MCP docs](https://code.claude.com/docs/en/mcp)).
  - Codex: `codex mcp add easyssh -- <path>`, or add `[mcp_servers.easyssh] command = "<path>"`
    to `~/.codex/config.toml` ([Codex MCP docs](https://developers.openai.com/codex/mcp)).
  - Gemini CLI: add `mcpServers.easyssh = {"command": "<path>"}` to `~/.gemini/settings.json`
    ([Gemini CLI MCP docs](https://www.geminicli.com/docs/tools/mcp-server)).
  - Cursor / Claude Desktop: write their `mcpServers` JSON (paths to be verified per
    release; Claude Desktop also accepts `.mcpb` bundles).
  - Show a diff/preview of what will be written, back up the original file, merge without
    reordering keys, and offer **Disconnect** to remove exactly that entry.
  - Keep **Copy prompt** for everything else.
- **Size**: M (~400 lines). `commands/agents.rs` (detect, connect, disconnect per
  agent, JSON/TOML merge; a TOML crate may be needed, or line-based append for Codex),
  `ui/js/agents.js:136-148` (replace the skill block with an "Agents on this computer"
  list), README/site.
- **Security**: easySSH writes other apps' config files, so do it only on an explicit
  click, with a preview and backup, never with a token inside (the shim reads the
  discovery file itself). Write user scope, not project scope, so nothing lands in a
  git repo by accident.

---

#### R8 — Persistent audit log — **P1**

- **Benefit**: "what did the agent do on prod yesterday?" is answerable. Activity
  currently holds 100 entries in memory (`mod.rs:43, 306-315`), drops GETs
  (`routes.rs:147`), truncates commands to 80 chars (`routes.rs:870`) and records no exit
  code.
- **Size**: S (~120 lines). Append JSON lines to `<app dir>/agent-audit.jsonl` (0600,
  rotate at ~5 MB × 3) from `agentapi::record`: time, agent, endpoint, connection, full
  command, exit code, duration, bytes, approval decision (R4). UI: "Open log" / "Export"
  in the AI agents sheet, and a filter by host.
- **Security**: the log itself is sensitive (commands can contain secrets). Keep it
  0600 in the app dir, which is already a protected dir for agents (`guard.rs:57-59`),
  so agents can't read or exfiltrate it. Offer "Clear log".

---

#### R9 — Close the remote-key gap in `run` and redact key material — **P1**

- **Benefit**: makes "keys never leave through an agent" true for remote keys too.
  `fetch` refuses remote `.ssh` (`guard.rs:155-157`), but `run "cat ~/.ssh/id_ed25519"`
  passes, because `risky_command` needs a writer (`guard.rs:198-205`).
- **Size**: S (~60 lines). (a) In `risky_command`, treat *reading* a private key path
  (`id_rsa|id_ed25519|id_ecdsa|ssh_host_*_key` without `.pub`, or `*.pem` under `.ssh`)
  as risky. (b) In `routes.rs` `run`, scrub `-----BEGIN … PRIVATE KEY-----` …
  `-----END … PRIVATE KEY-----` blocks and PuTTY key bodies from stdout/stderr, replaced
  with `[private key redacted by easySSH]`. Add tests beside `guard.rs:364-392`.
- **Security**: still a guard rail (encodings get past it), but it removes the obvious
  accidental leak into agent transcripts and logs. Document it as such.

---

#### R10 — Remote agents — **P1 for the session helpers, P2 for the API bridge**

Two different needs:

**(a) Running an agent *on* a server, driven by the user (P1, small).**
- "Start Claude Code on this server": a per-connection action that opens the user's
  terminal with `ssh -t <alias> 'tmux new -A -s claude'` (session persists across
  disconnects and laptop sleep; reattach with the same click). Generalize it as **Open in
  tmux** for the Terminal button. A preference picks the session name; if tmux isn't
  installed, fall back to a plain shell with a hint.
- Combine it with existing features: **Share by link** hands the remote agent local files
  without copying (`publish.rs:1-27`), tunnels expose its web UIs, and R5 jobs let a
  *local* agent orchestrate remote headless agents (`job_start box -- claude -p "…"
  --output-format json`) and poll their output.
- easySSH should **not** carry the remote agent's API keys or OAuth login. The user signs
  in once in that tmux session.
- **Size**: S (~100 lines). `commands/terminals.rs:92` (`terminal_preview` and the launch
  path gain a `tmux` option), detail-view button in the UI, the skill's long-running section.
- **Security**: no new surface. It's the user's own terminal.

**(b) Letting a remote agent use easySSH (P2, opt-in, scoped).**
- Use case: an agent on a jump/dev box needs to reach the *other* hosts in the user's
  fleet, or move files between hosts, through the laptop's saved trust. It can't reach the
  laptop's 127.0.0.1.
- Mechanism: reuse the share-by-link remote-forward plumbing (`publish.rs:840`,
  `commands/publish.rs:81-126`). On "Allow agents on <host> to use easySSH", ask the
  server to listen on its own 127.0.0.1:<random>, answer forwarded channels with
  `routes::dispatch`, and write `~/.config/easyssh-remote/agent-api.json` (0600) on the
  server with a **separate scoped token**. Only the stateless parts of MCP are needed, so
  the streamable-HTTP endpoint (2.1) could also be exposed here.
- Scope for remote tokens is mandatory: an explicit host/group allowlist; **no**
  endpoints that read or write local paths on the laptop (`send` local_path, `share`,
  `fetch` local_dir, `keys`, `settings`, create/patch connections); every call at R4 `ask`
  level by default; expires after N hours or when the session closes; shown as a
  distinct agent ("remote: gpu-box") in activity.
- **Size**: L (~700 lines). Per-token scopes (R11), a remote-forward listener feeding
  `http::serve`, remote discovery-file writing, UI toggle and expiry.
- **Security**: the significant risk on this list. Root, or anyone who can read that
  user's files on the server, gets a token that drives the user's *other* servers through
  their laptop. So: off by default, per host, time-boxed, strictly scoped, approvals on,
  loud in the UI, and revoked on disconnect. Many users are better served by (a) plus a
  local orchestrating agent.

---

#### R11 — Per-agent tokens and scopes — **P1** (needed by R7/R10)

- **Benefit**: "Revoke Claude Code but keep Codex", true per-agent attribution
  (`X-Agent-Name` is self-declared, `guard.rs:345`), and the building block for remote
  tokens and per-agent policies.
- **Design**: the app keeps a small token table `{token_hash, agent, scopes, created,
  expires?}`. The discovery file keeps today's "default" token for curl/skill users. The
  MCP shim can be launched as `easyssh-mcp --client claude-code` and reads its token from
  `agent-tokens/claude-code` (0600), created by R7's Connect. `http.rs:298-310`
  compares against the table (constant time per entry; or derive with HMAC and compare
  once). The agents sheet lists clients with last-seen and **Revoke**.
- **Size**: M (~300 lines). `agentapi/mod.rs` (table, persistence, rotation),
  `http.rs` `refuse_head`, `routes.rs` `Ctx` (scope checks), `commands/agents.rs`,
  `ui/js/agents.js`.
- **Security**: to be honest, between same-user processes this is attribution and
  convenience, not isolation: any process as the user can read any 0600 file. It becomes
  a real boundary for remote tokens (R10b), where the holder is not the local user.

---

#### R12 — Smaller API ergonomics — **P2**

- `run` gains `cwd`, `env` (allow-listed names), `tail_lines`/`max_bytes`, and `stdin`
  (a string, ≤1 MiB, since `MAX_BODY` is 1 MiB, `http.rs:27`). Today agents wrap
  everything in `cd … && …` and heredocs.
- `GET /v1/connections?group=&q=` filtering, and a `facts` probe
  (`uname -srm`, distro, CPU/RAM, disk, uptime, cached for 10 min) for "which box has a
  free GPU?" questions.
- Record agent-created connections across restarts (`created_profiles` is in-memory,
  `mod.rs:58-61`), so an agent can still clean up what it made yesterday. `added_by` is
  already persisted.
- Streamable-HTTP MCP endpoint inside the app (§2.1), mainly for R10b and HTTP-only
  clients.
- A Claude Code plugin (skill + `.mcp.json` + optional PreToolUse hook) distributed
  from the repo as a marketplace, once R2 exists.

---

### 2.3 Priority summary and suggested order

| # | Item | Priority | Size | Depends on |
|---|---|---|---|---|
| R1 | Skill rewrite + bundled `scripts/ez` + GET-only auto-approve | **P0** | S | — |
| R2 | `easyssh-mcp` stdio sidecar (typed tools, output shaping) | **P0** | M–L | — |
| R3 | Fleet ops: `run_many` / group connect / group filter | **P0** | S–M | — (exposed via R2) |
| R4 | Per-connection agent access (hidden/read/ask/full) + in-app approvals | **P1** (hidden: P0-cheap) | M | — |
| R5 | tmux/nohup-backed jobs with incremental output | **P1** | M | — |
| R6 | `easyssh` CLI (same binary as R2) | **P1** | S | R2 |
| R7 | One-click "Connect agent" (Claude Code, Codex, Gemini, Cursor, Desktop) | **P1** | M | R2 |
| R8 | Persistent audit log with full commands and exit codes | **P1** | S | — |
| R9 | Refuse reading remote private keys; redact key blocks in `run` output | **P1** | S | — |
| R10a | "Start agent in tmux" / Open in tmux | **P1** | S | — |
| R11 | Per-agent tokens and scopes | **P1** | M | — |
| R10b | Scoped API bridge for remote agents | **P2** | L | R4, R11 |
| R12 | `run` cwd/env/stdin/tail, facts, filters, HTTP MCP, CC plugin | **P2** | S each | — |

Suggested releases:
- **1.7.x**: R1, R9, R8, and the `hidden` level of R4 (docs and guard-rail fixes, no new
  surface).
- **1.8 "agents everywhere"**: R2 + R6 (one binary), R3, R7, R4 approvals.
- **1.9 "long work & remote"**: R5, R10a, R11, then R10b behind an experimental flag.

### 2.4 Things to verify before building

- Rust MCP SDK choice (`rmcp`) against the current spec. The 2026-07-28 revision made the
  protocol stateless (no `initialize` handshake, `server/discover` required), so check
  which revision Claude Code, Codex and Gemini CLI speak today and target that ([MCP
  changelog](https://modelcontextprotocol.io/specification/2026-07-28/changelog)).
- Whether Codex runs MCP servers outside its network sandbox, which would remove the
  documented "allow network access" step.
- Tauri `externalBin` signing and notarization of the sidecar on macOS, and its install
  path in the .deb.
- That the remote process really outlives a closed exec channel on common sshd configs
  (it motivates R5 and the skill text). Test against the existing test server
  (`src-tauri/src/testserver.rs`) and a real OpenSSH.
- `CLAUDECODE` env var detection in `scripts/ez` is a convenience only. It falls back to
  `EZ_AGENT` / "agent".

### Sources

- Claude Code MCP configuration (scopes, `claude mcp add`, `.mcp.json`, transports, timeouts): https://code.claude.com/docs/en/mcp
- Claude Code skills (frontmatter, `allowed-tools`, `${CLAUDE_SKILL_DIR}`, 1,536-char listing cap, scripts): https://code.claude.com/docs/en/skills
- Claude Code plugin manifest (skills + `mcpServers` + hooks + `bin/`): https://code.claude.com/docs/en/plugins-reference
- MCP 2026-07-28 changelog (stateless Streamable HTTP, MRTR elicitation, tasks extension, SSE deprecated): https://modelcontextprotocol.io/specification/2026-07-28/changelog
- Codex MCP (`~/.codex/config.toml`, `[mcp_servers.<name>]`, `codex mcp add`): https://developers.openai.com/codex/mcp
- Gemini CLI MCP (`~/.gemini/settings.json`, `mcpServers`): https://www.geminicli.com/docs/tools/mcp-server
