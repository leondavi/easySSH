# Sidebar groups, sorting, multi-select and copy (1.6.9)

What was asked for, how it was built, and how it was checked.

## What it does

| Request | What was built |
|---------|----------------|
| Easy copy of `user@<ip>` | A copy button beside `user@host` in the title, *Copy user@host* in the row menu, and ⌘C with nothing highlighted. The port is left off: this is what goes into scp, rsync or a message. |
| Copy the ssh command next to Terminal, with a confirmation | **Copy SSH** beside **Terminal** copies exactly what Terminal runs (`terminal_preview`), and a toast says "SSH command copied to clipboard" and shows the command. If the clipboard is refused, a sheet shows the command already selected. |
| Change the order of the list | This already existed in 1.6.7 (drag, right-click, ⌥↑/⌥↓) but was hard to find. A grip now appears on hover, the right-click menu and a one-time tip say so, and whole groups can be moved too. |
| Group connections (easySSH's config only) | `Profile.group`, kept in `ez_config.json`. Groups fold, rename, merge, ungroup and reorder. A host from the user's ssh config is grouped in the layout entry (`config_groups`) and stays theirs; their config file is never written to. |
| Sort the list, saved in easySSH's config | Custom, Name, Host and Recently Used. Groups come first in a sorted view. Dragging while sorted switches to Custom, starting from what is on screen. The sort and the custom order moved from the app's `settings.json` into the location's `ez_config.json`. |
| More ssh configuration paths | **+** beside the location picker adds any folder holding an ssh config (stored canonical, up to 24); **−** removes an added one. Nothing on disk changes. |
| Aligned status lights that explain themselves on hover | Five fixed slots per row, so each kind lines up. Hovering opens a card with each light's name, what it measures, its current status and note, and highlights the light under the pointer. |
| Open a terminal for each selected connection | ⌘/Ctrl-click and ⇧-click select several. Terminal opens one per connection, one after another (AppleScript misbehaves when asked for several windows at once), without tunnels, since they would fight over the same local ports. A failure is reported without stopping the rest. |
| Friendlier, more appealing view | At most three toasts, with success/error marks, click to dismiss, and progress messages replaced by their result. Long explanations fold behind a "How this works" disclosure. A resizable sidebar. Full names on hover. |

## Where the layout lives

`ez_config.json` stays a JSON array of per-connection entries, the format
every release reads. The sidebar layout is one extra entry whose alias is
`#easyssh-sidebar`:

```json
{ "alias": "#easyssh-sidebar", "id": "", "name": "",
  "sidebar": { "sort": "name", "order": ["…profile ids…"] } }
```

- **Older versions** match entries to `Host` blocks by alias. No alias can
  start with `#` (ssh reads it as a comment), so they skip the entry. If one
  rewrites the file it drops the entry, which costs only the sort setting.
- **The entry is written only once it holds something** other than the
  defaults, so a user who never sorts gets the same file as before.
- **Sorting only hosts from the user's own config** writes just the sidecar.
  Creating `ez_config` would also add an `Include` line to their config.
- **The order from 1.6.7** (`settings.profile_order`) moves into the location's
  file once, and is then cleared, so choosing the automatic order later is not
  undone at the next start.

## Code

- `src-tauri/src/ezconfig/`: `mod.rs` (the managed file), `sidecar.rs` (the
  JSON side file and the layout entry) and `tests.rs`.
- `src-tauri/src/commands/groups.rs`: `set_profile_group`, `rename_group`.
  `commands/profiles.rs`: `set_sort_mode`, `sidebar_layout`, and `adopt`
  (shared with rename). `commands/ssh_config.rs`: `add_ssh_location`,
  `remove_ssh_location`.
- `ui/js/`:
  - `sidebar.js`: rendering, menus, rename, keys, tip, resizer;
  - `groups.js`: arranging rows into groups, the group sheets;
  - `reorder.js`: order, sorts, drag;
  - `selection.js`: multi-select, terminals;
  - `lamps.js`: light slots and the hover card.
- `ui/css/sidebar.css`: the styles for these.

## How it was checked

- **Rust tests (181):**
  - group name rules, adoption and merging;
  - layout round-trip, compatibility with the old format, migration;
  - no `ez_config` or `Include` line for layout-only saves;
  - folder validation and canonical paths.
- **A browser run of the real UI (111 checks):**
  - **Setup:** the real `ui/` folder runs in headless Chrome against a stub of
    the Tauri bridge that follows the Rust commands' rules.
  - **Checked:** real clipboard reads, real mouse drags and keyboard shortcuts.
  - **Covered:** every feature above, light/dark screenshots, and no script
    errors over the run.

## Bug review before release

An independent review of this work found six issues. Each was checked
against the code, and each fix has a test that fails without it.

| # | Issue | Fix |
|---|-------|-----|
| 1 | Every save chmod-ed the folder to 0700, so merely sorting changed a shared or added folder's permissions, and failed outright on one the user does not own (`/etc/ssh`) | an existing folder is left as it is; only a missing one is created |
| 2 | A change whose save failed stayed in memory; the UI rolled back, but the next reload showed it and the next save wrote it | `Inner::change_and_persist` undoes the change when saving fails |
| 3 | Grouping a host from the ssh config adopted it into ez_config, and that copy (included first) took over `ssh <alias>` machine-wide, with a guessed user if `User` came from a wildcard block | config hosts are filed in the layout (`config_groups`) and stay the config's |
| 4 | An `ez_config` that existed but could not be read loaded as empty, and a sort then wrote the empty list over it | a save refuses to overwrite a file it cannot read |
| 5 | ssh resolves a relative `Include` against `~/.ssh`, so an added folder's config pulled in the default location's `ez_config` | outside `~/.ssh` the Include names the folder's own file in full, and an old relative line is corrected |
| 6 | The lamp card vanished whenever the status poll re-rendered the list | the card is put back on the new row, and closes on any movement away |

