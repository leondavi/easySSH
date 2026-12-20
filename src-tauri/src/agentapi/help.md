# easySSH Agents API — reference (v1)

easySSH is a desktop SSH app. This API lets you, an agent on the same computer,
use it: list and create SSH connections, connect, run commands on servers,
send and fetch files, share a local file with a server by link, and manage
tunnels and keys. Everything you do shows live in the easySSH window.

## Connecting to the API

The user turns the API on in easySSH. It then writes a discovery file, readable
only by this user:

| OS | Discovery file |
| --- | --- |
| macOS | `~/Library/Application Support/easySSH/agent-api.json` |
| Linux | `~/.config/easySSH/agent-api.json` |
| Windows | `%APPDATA%\easySSH\agent-api.json` |

It holds `url` (e.g. `http://127.0.0.1:52817`), `token` and `curl_config`
(`agent-api.curl` beside it). The port and token change every time easySSH
starts: re-read the file after a 401 or a refused connection. If the file is
missing, easySSH is closed or the API is off — ask the user to open easySSH and
click **Agent prompt** in its title bar.

Make requests with curl and the config file, so the token never appears on a
command line or in your output:

```sh
CFG="$HOME/Library/Application Support/easySSH/agent-api.curl"   # see the table
URL=$(python3 -c 'import json,os,sys;print(json.load(open(os.path.expanduser(sys.argv[1])))["url"])' \
      "~/Library/Application Support/easySSH/agent-api.json")
curl -sS -K "$CFG" -H "X-Agent-Name: Claude Code" "$URL/v1/status"
curl -sS -K "$CFG" -H "X-Agent-Name: Claude Code" -X POST "$URL/v1/connections/web/run" \
     -d '{"command": "uptime"}'
```

Without the curl config, send `Authorization: Bearer <token>` and, with a body,
`Content-Type: application/json`. Never print or repeat the token. Requests
from web browsers are refused.

`X-Agent-Name` is optional: a short name for yourself, shown to the user.

## Rules

- **`ask_user`**: some things are only the user's to do. Those replies (403, or
  409 for state problems) carry an `ask_user` sentence. Stop, pass that
  sentence on to the user, and do not try to get the same result another way.
- Agents **never delete keys**, never handle **passwords or passphrases**, never
  **trust a new or changed server key**, and never move files **in or out of
  `.ssh` folders** — nor anything holding one or a private key (your home
  folder, a backup of one), wherever it is.
- Agents may delete only connections and tunnels **they created** in this run of
  easySSH.
- Don't close sessions the user opened unless they asked (`force: true`).
- `run` refuses commands that would change SSH keys, `authorized_keys` or the SSH
  server, or delete a home folder. It is a guard rail against mistakes: don't
  rephrase a refused command to get it through.
- Tell the user what you changed.

## Errors

Every error is JSON: `{"error": "<code>", "message": "…", "ask_user"?: "…", "details"?: {…}}`.

| Status | `error` | Meaning |
| --- | --- | --- |
| 400 | `bad_request` | The request is wrong; `message` says how (unknown fields are named). |
| 401 | `unauthorized` | Token missing or stale: re-read the discovery file. |
| 403 | `forbidden_for_agents`, `needs_secret` | Only the user may do this: relay `ask_user`. |
| 404 | `not_found` | No such endpoint, connection, tunnel or transfer. |
| 409 | `host_unknown`, `host_key_changed`, `not_connected`, `busy`, `duplicate`, `ambiguous`, `user_session`, `not_cancellable` | State conflict. |
| 422 | `failed` | The action was tried and failed; `message` is easySSH's own explanation. |
| 503 | `busy` | Too many requests at once; retry shortly. |

## Endpoints

`{conn}` is a connection's `id` (URL-encode it — ids of hosts from the ssh
config contain `/` and `:`) or its exact name, ignoring case.

### General

| | |
| --- | --- |
| `GET /v1/help` | This text. |
| `GET /v1/skill` | The easySSH agent skill (SKILL.md). |
| `GET /v1/status` | App version, API version, counts. |
| `GET /v1/settings` | `show_config_hosts`, `auto_restore_tunnels`, `terminal`, `ssh_dir`. |
| `PATCH /v1/settings` | `{"show_config_hosts"?: bool, "auto_restore_tunnels"?: bool}` |

### Connections

| | |
| --- | --- |
| `GET /v1/connections` | All connections (`?connected=true` for open ones). |
| `GET /v1/connections/{conn}` | One connection: settings, `connected`, `opened_by`, `reachable`, `key_login`, `tunnels`, `share`, `transfers`. |
| `POST /v1/connections` | Create: `{"host", "username", "name"?, "port"?: 22, "auth"?: "key"\|"password", "key_path"?, "group"?, "color"?, "allow_duplicate"?}`. Key login needs a `key_path` from `GET /v1/keys`. It answers to `ssh agent-<name>` in a terminal (`alias` in the reply). → 201 |
| `PATCH /v1/connections/{conn}` | Change `name`, `auth`, `key_path`, `group`, `color`; `host`, `port`, `username` only on connections you created. |
| `DELETE /v1/connections/{conn}` | Only connections you created. → 204 |
| `POST /v1/connections/{conn}/connect` | `{}`. Key-login connections only, to hosts already in known_hosts. Password logins, passphrase keys and first contacts → `ask_user`. |
| `POST /v1/connections/{conn}/disconnect` | `{"force"?: bool}` — `force` needed for sessions the user opened. |
| `GET /v1/connections/{conn}/ssh-command` | The `ssh …` command the Terminal button runs. Key-login connections also work as `ssh <alias>` in any terminal. |
| `POST /v1/connections/{conn}/run` | `{"command", "timeout_secs"?: 1-600 (120)}` → `{"code", "stdout", "stderr"}`. Output is capped at 4 MiB. |
| `GET /v1/connections/{conn}/ls?path=~` | `{"path", "entries": [{"name", "is_dir"}], "truncated"}` |

### Files

| | |
| --- | --- |
| `POST /v1/connections/{conn}/send` | `{"local_path", "remote_dir"?: "~", "compress"?: null\|"zip"\|"tar.gz", "overwrite"?: false}` → 202 with a transfer. Refused if it holds a `.ssh` folder or a private key; paths may not contain `..`. Folders are merged into a folder of the same name (nothing there is deleted). With `compress`, the item arrives packed as `<name>.zip` / `<name>.tar.gz`; an existing archive is only replaced with `overwrite`. |
| `POST /v1/connections/{conn}/fetch` | `{"remote_path", "local_dir"?: Downloads}` → 202 with a transfer. `remote_path` must name a file or folder (not `~` or `/`). Never replaces something already on this computer. |
| `GET /v1/transfers` | Running transfers, then the last 20 finished. |
| `GET /v1/transfers/{id}?wait=30` | One transfer; with `wait` (0-60 s), returns when it ends or the wait runs out. |
| `POST /v1/transfers/{id}/stop` | Stops it; nothing is left half-written. 409 `not_cancellable` once it is finishing. |

A transfer: `{"id", "direction": "send"\|"receive", "state": "running"\|"finished"\|"failed"\|"cancelled", "phase", "done", "total", "estimated", "rate", "eta_secs", "cancellable", "outcome": {"destination", "names", "archive"}, "error"}`.

Follow a transfer: `GET /v1/transfers/{id}?wait=30` in a loop until `state` is not `running`.

### Share by link

Hands a local file or folder to programs on the server, without copying it:
the server fetches `http://127.0.0.1:<port>/<token>/<name>` through the SSH
connection. Only processes on the server can reach it; the link changes every
15 minutes.

| | |
| --- | --- |
| `GET /v1/connections/{conn}/share` | What is shared, or `null`: `{"name", "serving", "url", "archive_url", "fetch_command", "expires_at"}`. |
| `POST /v1/connections/{conn}/share` | `{"local_path"}` — share it (replacing anything shared before) and switch the link on. |
| `POST /v1/connections/{conn}/share/serving` | `{"on": bool}` |
| `POST /v1/connections/{conn}/share/new-link` | `{}` — new token; old links stop working. |
| `POST /v1/connections/{conn}/share/stop` | `{}` → 204 |

Run the returned `fetch_command` on the server (e.g. via `run`) to download it
there; a folder arrives as a `.tar.gz` stream unpacked in place.

### Tunnels

| | |
| --- | --- |
| `GET /v1/connections/{conn}/tunnels` | `[{"id", "name", "local_port", "remote_host", "remote_port", "scheme", "url", "running", "error"}]` |
| `POST /v1/connections/{conn}/tunnels` | `{"local_port", "remote_port", "name"?, "remote_host"?: "localhost", "scheme"?: "http", "auto_start"?: false, "start"?: false}` → 201 |
| `POST /v1/connections/{conn}/tunnels/{tunnel}/start` / `stop` | `{}` |
| `DELETE /v1/connections/{conn}/tunnels/{tunnel}` | Only tunnels you created. |

Once running, the service is at `url` on this computer (`http://127.0.0.1:<local_port>`).

### Keys and known hosts

| | |
| --- | --- |
| `GET /v1/keys` | The private keys in the active `.ssh` folder (no key material): `path`, `name`, `algorithm`, `fingerprint`, `encrypted`. |
| `POST /v1/keys` | `{"name", "algorithm"?: "ed25519"\|"rsa", "comment"?}` → 201. No passphrase; never replaces an existing file. |
| `GET /v1/keys/public?path=` | The public key line, for `authorized_keys`. |
| `GET /v1/known-hosts` | The trusted server keys. |

Refused (`ask_user`): deleting keys, removing known hosts, accepting a changed
host key, setting up passwordless login (`setup-key`, needs the password),
writing to the user's own ssh config (`add-to-ssh-config`), switching `.ssh`
locations.

## Recipes

**Run a command:** `GET /v1/connections` → find it → `POST …/connect` (if not
connected; on `ask_user`, relay it) → `POST …/run {"command": "df -h"}`.

**Give a server a local file:** `POST …/share {"local_path": "/Users/me/data.csv"}`
→ `POST …/run {"command": "<fetch_command from the reply>"}` → `POST …/share/stop`.

**Upload a folder packed:** `POST …/send {"local_path": "~/site", "remote_dir": "~/deploy", "compress": "tar.gz"}`
→ `GET /v1/transfers/<id>?wait=30` until done.

**Reach a web app on the server:** `POST …/tunnels {"local_port": 8080, "remote_port": 3000, "start": true}`
→ open `http://127.0.0.1:8080`.
