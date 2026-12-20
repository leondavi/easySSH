---
name: easyssh
description: Use easySSH, the desktop SSH app on this computer, through its local Agents API — list or create SSH connections, connect, run commands on servers, send and fetch files and folders (with progress, stop, and .zip/.tar.gz packing), share a local file with a server by link, manage port-forward tunnels, and list or generate SSH keys. Use when the user mentions easySSH, or wants something run on, moved to, or fetched from a server they manage with it.
---

# easySSH

easySSH is a desktop SSH app. While it runs, and once the user has turned on
**Agent access**, it answers an HTTP API on `127.0.0.1`. Everything you do there
shows live in its window, and it refuses the things only the user should do.

## Before you start

1. Find the discovery file (readable only by this user):

   | OS | Folder |
   | --- | --- |
   | macOS | `~/Library/Application Support/easySSH/` |
   | Linux | `${XDG_CONFIG_HOME:-~/.config}/easySSH/` |
   | Windows | `%APPDATA%\easySSH\` |

   `agent-api.json` holds `url` and `token`; `agent-api.curl` beside it is a curl
   config carrying the token. If they are missing, easySSH is closed or agent
   access is off: ask the user to open easySSH and click **Agent prompt** in its
   title bar.
2. Use this helper (POSIX shell; on Windows use Git Bash or WSL, or translate it).
   It reads the file on every call, so a restarted easySSH is picked up, and it
   keeps the token off the command line. Never print or repeat the token.

   ```sh
   ez() {  # usage: ez METHOD PATH [JSON]   e.g.  ez GET /v1/connections
     case "$(uname -s)" in
       Darwin) d="$HOME/Library/Application Support/easySSH" ;;
       MINGW*|MSYS*|CYGWIN*) d="$APPDATA/easySSH" ;;
       *) d="${XDG_CONFIG_HOME:-$HOME/.config}/easySSH" ;;
     esac
     u=$(sed -n 's/.*"url": *"\([^"]*\)".*/\1/p' "$d/agent-api.json" 2>/dev/null)
     [ -n "$u" ] || { echo "easySSH agent access is off or easySSH is not running" >&2; return 1; }
     if [ $# -ge 3 ]; then
       curl -sS -K "$d/agent-api.curl" -H "X-Agent-Name: ${EZ_AGENT:-agent}" -X "$1" "$u$2" -d "$3"
     else
       curl -sS -K "$d/agent-api.curl" -H "X-Agent-Name: ${EZ_AGENT:-agent}" -X "$1" "$u$2"
     fi
   }
   export EZ_AGENT="Claude Code"   # your own name, shown to the user
   ```
3. `ez GET /v1/status`, then `ez GET /v1/help` for the full reference (every
   endpoint, field and error).

## Recipes

Connections are addressed by `id` (URL-encoded) or exact name: `/v1/connections/web`.

- **See what's there:** `ez GET /v1/connections` — each has `connected`,
  `reachable`, `key_login`, `tunnels`, `share`, `transfers`.
- **Connect:** `ez POST /v1/connections/web/connect`. Works for key logins to
  servers already trusted. `needs_secret` (a password or passphrase) or
  `host_unknown` (first contact) → relay `ask_user`; the user clicks Connect once.
- **Run a command:** `ez POST /v1/connections/web/run '{"command":"df -h"}'` →
  `code`, `stdout`, `stderr`. Up to 600 s with `"timeout_secs"`.
- **Upload:** `ez POST /v1/connections/web/send '{"local_path":"/Users/me/site","remote_dir":"~/deploy"}'`
  (add `"compress":"zip"` or `"tar.gz"` to leave it packed as one archive).
  Returns a transfer at once; follow it with
  `ez GET "/v1/transfers/<id>?wait=30"` until `state` is `finished`, `failed`
  or `cancelled`. `eta_secs` and `rate` say how long is left. Stop with
  `ez POST /v1/transfers/<id>/stop`.
- **Download:** `ez POST /v1/connections/web/fetch '{"remote_path":"~/logs","local_dir":"/Users/me/Downloads"}'`
  — a named file or folder (not `~` or `/`); it never overwrites something
  already on this computer.
- **Share a local file with the server by link** (no copy needed, only processes
  on the server can reach it, the link rotates every 15 minutes):
  `ez POST /v1/connections/web/share '{"local_path":"/Users/me/data.csv"}'` → run
  the reply's `fetch_command` on the server (`…/run`) → `ez POST /v1/connections/web/share/stop`.
- **Reach a web app on the server:**
  `ez POST /v1/connections/web/tunnels '{"local_port":8080,"remote_port":3000,"start":true}'`
  → it is at `http://127.0.0.1:8080`.
- **Create a connection:** `ez GET /v1/keys` (or `ez POST /v1/keys '{"name":"id_ed25519_work"}'`),
  then `ez POST /v1/connections '{"name":"web","host":"203.0.113.7","username":"deploy","key_path":"<path>"}'`.
  It answers to `ssh agent-web` in a terminal (the reply's `alias`).
  Installing the key on the server needs the user's password, so ask them to
  click **Set Up…** in easySSH (or add the public key from `GET /v1/keys/public?path=`
  yourself over a session that already works).

## Rules

- A reply with **`ask_user`** means only the user can do it. Stop, tell them that
  sentence, and don't try another way round.
- easySSH refuses to agents: deleting keys, deleting connections or tunnels they
  didn't create, anything needing a password or passphrase, trusting a new or
  changed server key, editing the user's ssh config, switching `.ssh` locations,
  and moving files in or out of `.ssh` folders — or anything holding one or a
  private key, like a home folder or a backup of one.
- `run` refuses commands that would change keys, `authorized_keys` or the SSH
  server, or delete a home folder. Don't rephrase them to slip through.
- Don't disconnect sessions the user opened unless they asked (`{"force":true}`).
- When you're done, tell the user what you changed.

## Errors

JSON `{"error","message","ask_user"?}`. 401 → re-read the discovery file (easySSH
restarted). 403 → relay `ask_user`. 409 → a state problem (`not_connected`,
`busy`, `host_unknown`, …) — fix it or relay `ask_user`. 422 → the action failed;
`message` says why.

## Without the API

Connections that log in with a key also work as `ssh <alias>` in any terminal,
because easySSH writes them to `~/.ssh/ez_config`, which the user's ssh config
includes. `GET /v1/connections/{conn}/ssh-command` gives the exact command.
