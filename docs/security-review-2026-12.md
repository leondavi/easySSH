# Security review, December 2026 (release 1.6.8)

A review of the Rust backend, the UI and the Tauri configuration. Each
finding was checked against the code before anything was changed. This note
lists what was fixed, what was looked at and found sound, and what is left
open on purpose.

## Fixed

### Received archives could drop extra files (medium)

`transfer::receive` runs `tar czf -` on the server and unpacks the result with
overwriting on. `tar` already refuses `../` and absolute paths, but nothing
stopped the archive from holding more than the one item asked for. A hostile
or compromised server answering "fetch `logs`" could add `.zshrc`,
`.ssh/authorized_keys` or a LaunchAgent beside it. When the destination is the
user's home folder (the fallback when there is no Downloads folder), those
replaced the user's own files.

**Now:** `transfer::unpack` refuses, before writing anything, an archive that
does not hold exactly one top-level entry, or whose entry is not named as
requested (`expected_name` mirrors the server's `basename`).
Tests: `extra_entries_from_the_server_are_refused`,
`an_entry_under_another_name_is_refused`.

### Host certificates were accepted unchecked (latent)

`check_server_key` returned `Ok(true)` for any host certificate, with no check
of the signing CA. russh does not negotiate certificate host key algorithms
unless `Preferred::host_key_certificates` is set (still true in 0.66), so this
could not be reached. Turning that on would have let any man in the middle
present a self-signed certificate and be trusted.

**Now:** certificates are refused, and a warning is logged.

### Unbounded output and time from remote commands (low-medium)

`ssh::exec` collected output with no size cap and no timeout. It is used for
`describe_remote` (which runs on every connect), `list_remote` and
`install_public_key`. The transfer scripts' stderr was buffered without limit
too. A server streaming output could grow memory until the app failed. A host
whose login shell blocks (a `ForceCommand` menu, a prompt in `.bashrc`) held
connect until the session's one-hour inactivity timeout.

**Now:** `exec` caps output at 16 MiB and time at 60 s. The connect-time
`uname` gets 64 KiB and 10 s. Transfer stderr keeps only its last 64 KiB
(`keep_tail`), which is the part that matters, since `send` reads the
destination from the last line.

### ssh option injection through the user name (low)

The terminal command line put `user@host` straight after the options. A user
name beginning with `-`, such as `-oProxyCommand=…` (possible in a hand-edited
ssh config), was read by `ssh` as an option and ran a local command when a
terminal was opened.

**Now:** `--` ends the options before the destination, which covers
connections from the ssh config as well. `save_profile` also refuses a host or
user name starting with `-`. Test: `a_dash_in_the_user_name_cannot_become_an_option`.

### Switching a tunnel off left its connections open (low)

`RunningTunnel::stop` aborted only the accept loop. Connections already
relaying ran on their own tasks, so an open websocket or database session kept
reaching the server through a tunnel the user had switched off.

**Now:** `stop` signals every connection task through a `watch` channel, and
each one closes both its local socket and its SSH channel.
Test: `stopping_a_tunnel_closes_its_open_connections`, which fails without the
fix.

### Capabilities the UI never used (low)

`opener:allow-open-url` and `dialog:allow-open` let page JavaScript call those
plugins directly. That route bypassed the 127.0.0.1 allowlist that `open_url`
applies. The UI uses only `core.invoke` and `event.listen`. Both plugins are
called from Rust, which capabilities do not restrict, so the two permissions
were removed. This only mattered if an XSS bug ever appeared, but there was no
reason to keep them.

### CI token had the default scopes (low)

`ci.yml` set no `permissions`, so every job's `GITHUB_TOKEN` had the
repository's default scopes (CodeQL `actions/missing-workflow-permissions`).
No job writes to the repository.

**Now:** the workflow grants `contents: read` only.

## Second pass

A second, independent review of the tree above. Each finding was checked
against the code, and each fix has a test that fails without it.

| # | Finding | Severity | Fix |
|---|---------|----------|-----|
| F1 | `./.zshrc` and `/.profile` entries slipped past the one-item archive check: they were not counted, yet `tar` wrote them | high | `transfer::entry_path` normalises entries as `tar` does and refuses absolute or `..` paths |
| F2 | A host pinned under one key type that presents another read as unknown and was trusted on first use; wildcard and negated patterns and `@revoked` lines were ignored; names compared case-sensitively | high | `hostpin.rs` reads known_hosts as OpenSSH does and makes the trust decision; russh only records new keys |
| F3 | Received files kept setuid bits and world-writable modes | medium | only `0o777` kept, group/other write dropped |
| F4 | Temporary archives were 0644 in the shared `/tmp` | medium | `transfer::create_private`: 0600, never reusing an existing path |
| F5 | The publish token sat in curl's argv on the server, and survived a port change after a rebuild | low/medium | URL fed to `curl -K -` by the `printf` builtin; token rotated on a new port |
| F6 | Each archive request repacked the whole folder, HEAD included; 30 s per read let a client trickle a request | medium (efficiency) | HEAD answered without packing; two packs at most; one 30 s deadline for the whole request head |
| F7 | russh's defaults accepted every channel a server opened unasked | low | all refused (`ssh/handler.rs`) |
| F8 | Accepting a changed key could delete another host's hashed pin that shared the key | low | hashed lines matched by HMAC, and only exact or hashed lines are replaced |
| F9 | Only `save_profile` checked values written to `ez_config`; a connection could shadow the user's own `Host` | low | `ezconfig::save` refuses unsafe values itself; new aliases avoid the user's own |
| F10 | `open_url` prefix check passed `http://127.0.0.1:1@evil.example/` | low | URL parsed: http(s), host 127.0.0.1, a port, no user info |

Checking F2 against russh also turned up a regression from the 0.66
upgrade: with `default-features = false`, passphrase-protected keys, hashed
known_hosts entries, ECDSA host keys, Diffie-Hellman and ML-KEM key exchange
and AES-CTR/GCM had all been compiled out. `Cargo.toml` now enables what
0.63 built in; `ssh/compat_tests.rs` guards it.

Still open from this pass: a fetch has no size limit (a hostile server can
fill the disk on a fetch the user started), and published folders are packed
afresh per download rather than cached.

## Checked and found sound

- **XSS:** UI strings are set with `textContent` or the `h()` helper; the
  `html:` helper is only given constants.
- **CSP:** `default-src 'self'`, with no inline scripts in the app.
- **Secrets:** passwords and passphrases stay in memory, are never written to
  disk and never logged (no logger is installed). Generated keys are written
  0600, and `ez_config` is written 0600 and atomically.
- **Shell building:** `sanitize_public_key` refuses newlines and invalid key
  data. Remote paths go through `sh_quote`.
- **Publishing:** `resolve_inside` vets path components and also compares the
  canonicalised path with the published folder. The link token is compared in
  constant time.
- **known_hosts:** entries are removed only by fingerprint, and a changed host
  key is refused and shown to the user.
- **ssh config:** cycles of `Include` are guarded.
- **CodeQL "hard-coded password" alerts** point at `testserver.rs` and the
  ssh tests: dummy passwords for the in-process test server, compiled only
  under `#[cfg(test)]`. False positives, and safe to dismiss as "used in tests".

## Left open on purpose

- **Trust on first use.** An unknown host key is recorded and the login
  continues without asking, much as `ssh -o StrictHostKeyChecking=accept-new`
  does. Background tasks use `RequireKnown`, so they never trust a host the
  user has not met. Asking before the first login would be a UX change worth
  making separately.
- **known_hosts that cannot be written.** If recording a new host key fails,
  only a warning is logged, and that host stays "first contact" on every
  connect. OpenSSH behaves the same way.
- **Key discovery offers up to 5 local keys** to a host, the way `ssh` does
  without `IdentitiesOnly`. Release 1.6.8 cuts how often this happens: a key
  that works is re-tested after 6 h instead of every 5 minutes. Restricting it
  to configured keys would lose the "this server already trusts a key here"
  feature.
- **Windows shells.** On Windows the terminal command is quoted with `"`.
  PowerShell still expands `$(...)` inside those quotes, so a user name or key
  path containing `$(` could run code there. The input comes from the user's
  own settings, so the risk is low. A proper fix needs per-shell quoting and
  testing on Windows.
