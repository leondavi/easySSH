# Drag and drop, and the December review fixes (1.7.1)

What was asked for, how it was built, and how it was checked.

## Drag and drop

| Request | What was built |
|---------|----------------|
| Dropping an image onto easySSH replaced the window with the image | Native drag-and-drop was switched off (`dragDropEnabled: false`), so the webview opened the dropped file as a page. It is now on: Tauri takes the drop and hands the page real paths through `tauri://drag-*` events. A file drop that still reaches the page is refused. |
| Share by link: drop a file or folder instead of using a dialog | Dropping onto **Share by Link** (the tab or its pane) starts sharing at once. Dropping onto **Send** chooses what to send. A new `local_path_kind` command tells whether a dropped path is a file or a folder. |
| Make it easy to aim | When a drag enters, the Files card opens, the places that take a drop are outlined, and the one under the pointer lights up. Hovering a tab switches to it. A drop elsewhere says where to drop; several items use the first and say so; a disconnected server says to connect first. |

Drop positions come in physical pixels on Windows and in points on macOS and
Linux (wry reports whatever the platform gives), so `drop.js` scales only on
Windows.

Checked in headless Chrome with a mocked Tauri bridge: enter, hover over a
tab, drop on the share chip, drop on the Send tab, drop elsewhere and drop
while disconnected each give the expected command calls and messages.

## Review fixes

Four reviewers each covered one area. Only findings they confirmed against
the code were fixed.

**SSH core**
- Keyboard-interactive login answers every round. OpenSSH with PAM sends a
  second round with no prompts, so logins to servers with password auth off
  always failed.
- Host-key algorithms already pinned in known_hosts are preferred, as
  OpenSSH does. A host pinned by its ECDSA key no longer reads as changed
  because the server also offers Ed25519.
- Set Up asks for the passphrase of an encrypted key. It checks the
  passphrase before touching the server, then uses it to verify the login.
- A tunnel started while a session is being rebuilt binds to the new session.
- A connection that times out during key exchange closes its socket instead
  of keeping it for up to an hour.

**Transfers and share links**
- Files are packed at exactly the length in their tar header. A file that
  grew or shrank while it was read used to corrupt every header after it.
- A fetch where GNU tar reports "file changed as we read it" (exit 1, with a
  valid archive) succeeds, and the warning is shown.
- Folder listings percent-encode their paths, so names containing `#`, `?`,
  `%` or spaces can be fetched as listed.
- A shared file is sent at exactly its Content-Length. Devices such as
  `/dev/zero` can no longer be shared.

**ssh config, known_hosts and keys**
- Values containing `'`, starting with `#`, and similar cases are quoted, so
  easySSH can no longer write a line that breaks every `ssh` on the machine.
- The parser follows OpenSSH's tokenising: trailing comments, both quote
  styles, `=`, and backslash escapes. Within matching blocks the first value
  wins.
- *Add to ssh config* inserts the new block above the first wildcard `Host`
  or `Match` block, where OpenSSH will actually use its values.
- Writes to a symlinked known_hosts or ez_config go through the link.
- Repointing an old Include keeps non-UTF-8 bytes and changes only that line.
- Windows: the key ACL is set with one `icacls` call that grants the user's
  SID before removing inheritance, and a failure is reported. This was
  compiled for Windows but not run there.
- Removing a known_hosts entry refuses a line that is blank or a comment.

**UI**
- Installing the agent skill over a different SKILL.md asks first. The
  dialog plugin makes `window.confirm` asynchronous, so the old check never
  stopped the overwrite.
- Check Now cannot be clicked twice, and no longer sticks on "Checking…".
- When the selected connection disappears, the next one starts clean.
- A sidebar drag survives a re-render mid-press.
- A late error in the remote folder browser no longer covers a newer listing.

**Known limits**
- known_hosts removal still cannot tell apart two lines with the same key
  (a host's name and its IP) that swapped places since the list was loaded.
  That needs a host field in `KnownHostRef`.
- A UNC key path (`\\server\share\…`) is now written quoted, with escaped
  backslashes. OpenSSH older than 8.7, such as the 8.1 bundled with Windows
  10, reads those backslashes literally.
- Sparse files are packed in full (gzip compresses the zeros).

Tests: 255 pass. Clippy and rustfmt are clean, and the UI wiring check
passes.

The agent-integration proposal written alongside this release is in
[agent-integration-proposal.md](agent-integration-proposal.md).
