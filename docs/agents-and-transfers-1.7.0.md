# Agents API, stoppable transfers and the review fixes (1.7.0)

What was asked for, how it was built, and how it was checked.

## What it does

| Request | What was built |
|---------|----------------|
| Stop a fetch (it couldn't be stopped) | **Stop** for fetches and sends. A transfer can be stopped until it *commits*; a stop and the commit race through one atomic (`transfer::Control`), so exactly one wins and a stop never reports "nothing changed" over an upload the server goes on to unpack. |
| A status light per Files tab, visible while switching tabs | Send, Fetch and Share by Link each carry the sidebar's compact lamp: amber blinking while running, green when done (until the tab has been looked at), red when it failed (blinking until seen), green/grey for a live/switched-off link. The collapsed card shows a running or failed transfer too. A send and a fetch may now run side by side. |
| Estimated time for send and fetch | A smoothed rate per phase (seeded with the phase average, then a 3 s exponential average) and the time left, shown as "46 MB of 97 MB · 4.0 MB/s · 15 s left". Packing reports uncompressed tar bytes against a stat-walk estimate; a fetch counts uncompressed bytes through a streaming gzip decoder against an estimate from `du` plus 768 bytes of header per entry (`find | wc -l`), capped at 99%. |
| Send with compression (zip or tar.gz), off by default | **Compress into one archive** with a `.zip` / `.tar.gz` choice. The item arrives packed as `<name>.zip` or `<name>.tar.gz`. Zip is written by the `zip` crate (deflate through the flate2 already in the tree; links stay links, Unix modes kept). |
| SSH keys window overlapping | The rows reused the tunnel rows, whose text never wrapped or clipped, so 50-character fingerprints ran under Show/Copy. Keys rows now have their own classes: fingerprints wrap (people compare them) at a slightly smaller size, names and comments clip with a tooltip, the buttons never shrink, the sheet is wider. **Show in Folder** was added. |
| Agents API, with guards, and no key deletion | A local HTTP API that Claude Code, Codex, Gemini CLI or any agent with `curl` uses. See below. |
| A prompt button near Copy SSH | **Agent prompt** (a split button; ⋯ opens the AI agents sheet). The first click explains what agents can and can't do and asks to turn access on. The prompt points at the discovery file and `/v1/help`; it never contains the token. |
| An easySSH skill for any agent | `agent-skill/easyssh/SKILL.md`: agent-neutral Markdown with a POSIX `ez` helper (works under zsh too). One-click install for Claude Code; instructions for Codex and Gemini CLI in `agent-skill/README.md`. Served at `GET /v1/skill`. |

## Transfers: never half a transfer

- **Send.** The upload streams into a hidden, uniquely named file in the
  destination, removed by an `EXIT` trap however the script ends. Only when its
  size matches what was sent is it unpacked (merging into a folder of the same
  name, as before: nothing already there is deleted) or renamed into place.
  sshd does not signal a command whose channel closes, it just sees end of
  input, so the size check is what tells a stopped upload from a finished one.
  The last chunk is the commit point.
- **Fetch.** The stream lands in a private temporary archive here, is unpacked
  into a private staging folder inside the destination, and only then moved
  (or merged) into place. Unpacking is local and quick, and is the commit point.
- A stop drains the channel for at most 10 s, so a server that never answers
  cannot keep the task alive.

## The Agents API

- Off until the user turns it on; the setting persists. On, it listens on
  `127.0.0.1` on a random port with a random 256-bit token, both new at every
  start and on **Revoke Access**.
- Discovery: `agent-api.json` (`url`, `token`, `pid`, …) and `agent-api.curl`
  (a curl config, so the token never appears in `argv`) in the app's data
  folder, written 0600 through one atomic write, removed when the API stops or
  the app quits (also on SIGTERM/SIGINT) — only by the process that wrote them.
- HTTP: one request per connection, 16 KiB head, 1 MiB body, one 10 s deadline,
  at most 64 open connections and 16 requests in flight. Checked from the head
  alone, before any body is read: `Host` must be `127.0.0.1:<port>` or
  `localhost:<port>` (DNS rebinding), no `Origin`/`Sec-Fetch-Site`/`OPTIONS`
  (browsers), the bearer token in constant time; a body must be JSON.
- Every endpoint calls the same function as the window and emits the same
  events, so agent actions show live. Agent transfers carry the agent's name
  into the Files card; an activity log and toasts report what agents did and
  every refusal.

### What agents are refused

Each refusal answers 403 (or 409) with `ask_user`: a sentence telling the agent
what to ask the user to do in the window.

| Refused | Why |
|---------|-----|
| Deleting or replacing keys (`DELETE /v1/keys…`, a name that exists, a passphrase) | The user's to decide; easySSH itself never deletes keys. The reply points at **Show in Folder**. |
| Deleting connections/tunnels it didn't create in this run | Agents create and change; they don't delete the user's work. |
| Connecting with a password or passphrase key | Agents never handle secrets. |
| Connecting to a host not in known_hosts, or whose key changed; accepting a key | First contact and trust are the user's (`RequireKnown` + a known_hosts pre-check). |
| Setting up key login, writing the user's ssh config, switching or adding `.ssh` locations, editing known_hosts | Need a password, or change which keys and host keys the guards themselves trust. |
| Changing host/port/user of a connection the user made | Would send their password elsewhere on the next Connect. |
| Sending or sharing anything inside, or holding, a `.ssh` folder, the app data folder, an added location, a connection's key file, `~/.aws`, `~/.gnupg` … — and any tree containing a `.ssh` folder or a file that starts like a private key | Keys never leave through an agent. |
| Writing into any of those locally; a remote path with `.ssh` or `..`; a fetch of `~`, `.` or `/`; replacing an existing local item | Keeps agents out of credential folders and other users' homes. |
| `run` commands that would change keys, `authorized_keys` or sshd, stop sshd, change accounts, or wipe a home folder | A guard rail against mistakes, documented as such. |
| Closing a session the user opened (without `force`) | A speed bump; it may need their password to reopen. |

Connections an agent creates answer to a fixed `agent-<name>` alias in
ez_config (never one the user's config has). The alias is included before the
user's own config, so a dotted or bare name could otherwise take over
`ssh github.com` or a host reached through a wildcard block. They are marked
**Added by <agent>** in the window, persisted in `ez_config.json`, and their
password prompt says where the password will go.

## Also fixed (reviews of the existing code)

Security (third pass): a fetch whose name only the server decides (`~`, `.`)
skipped the archive name check, so a hostile server could replace dotfiles in
the destination; such items may no longer be hidden or replace anything, and the
default receive folder is never the home folder itself.

Stability: rebuilds and tunnel restarts check a per-session generation (a slow
rebuild could take over a session the user had since reopened); a dead session
without tunnels showed green, and Run command hung on it; on Windows the Command
Prompt terminal mangled quoted key paths (now passed with `raw_arg`); profile
save/rename/delete/import rolled back nothing when the save failed; config,
known_hosts and settings are written through one private, uniquely named temp
file; a stalled login counted as a refused key; switching location looked like
an outside config edit; the Run button re-enabled mid-command; a refused location
switch left the picker wrong; a failing rename trapped focus; `setup_key_auth`
left its session open on failure. Removed: duplicated helpers, an unused
dependency and feature, dead CSS. A stderr logger now catches `log` output that
was silently dropped.

## How it was checked

- `cargo test`: 224 passing (from 187), including the send script under a real
  `sh` (complete, truncated, merge, keep, folder in the way, `.ssh` through a
  link, hostile quoting), staged unpack (hidden and existing names, links at the
  destination, read-only folders), zip round trips, cancel-before-start against
  the test SSH server, compressed sends end to end, the registry (one per
  direction, stop/commit, history, long poll), the rate seeding, and the HTTP
  layer (rebinding, browsers, tokens, sizes, deadlines, busy).
- Clippy `-D warnings` and `cargo fmt --check` clean; UI scripts and id/command
  wiring checked as CI does.
- The built app was run against an isolated `HOME` and driven with the skill's
  helper: key generation, connection create/patch, the alias fix in ez_config,
  refusals with `ask_user`, browser and rebinding refusals, discovery files 0600
  and removed on quit and on SIGTERM.
- The UI was rendered headless against a stubbed bridge to check the Files card,
  keys sheet, AI agents sheet, consent sheet and agent-added warning.
- Two rounds of review: three reviewers on the existing code (security,
  stability, redundancy), a planner and a plan reviewer, then two reviewers on
  the new code. Every finding was checked against the code before it was fixed.

## Left open

- The `run` guard is pattern matching; an agent that encodes a command gets
  past it. It exists for honest mistakes, and the docs say so.
- A local agent that swaps files on disk between the guard's check and the read
  could still send what it swapped in; it could read those files directly
  anyway. Shares refuse to serve once the shared path changes.
- After a hard kill (power loss), a hidden `.easyssh-upload-*` file can stay on
  the server, and `agent-api.json` can point at a dead port until the next
  start.
- The Windows build was type-checked only by CI (cross-checking from macOS
  needs the Windows SDK for `ring`).
