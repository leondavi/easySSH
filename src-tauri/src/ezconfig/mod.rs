//! easySSH's own connection store, kept beside the user's SSH material.
//!
//! Connections easySSH owns are written to `<ssh dir>/ez_config`, a real
//! OpenSSH config file pulled into the user's `config` by a single
//! `Include ez_config` line. That keeps the two apart — easySSH never rewrites
//! the file the user maintains by hand — while still making every connection
//! usable as plain `ssh <alias>` from any terminal.
//!
//! The handful of things OpenSSH has no directive for (our profile id, the
//! colour swatch, the group, whether we installed the key, tunnel names and
//! schemes), and how the sidebar is arranged, live in a sidecar
//! `ez_config.json` next to it (see `sidecar`).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::model::{AuthMethod, Profile, SidebarLayout, Tunnel};
use crate::sshconfig::{quote_value, split_directive};

mod sidecar;
use sidecar::Meta;

/// The managed config file's name. Also used to keep it out of the host list
/// parsed from the user's own config, which `Include`s it.
pub const FILE_NAME: &str = "ez_config";

pub fn path_for(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

pub fn meta_path_for(dir: &Path) -> PathBuf {
    sidecar::path_for(dir)
}

/// How the sidebar is arranged for this `.ssh` location.
pub fn load_layout(dir: &Path) -> SidebarLayout {
    sidecar::load(dir).1
}

/// Is this the file easySSH manages? Compared by name so an `Include` written
/// as `ez_config`, `~/.ssh/ez_config` or an absolute path all match.
pub fn is_managed(path: &Path) -> bool {
    path.file_name().map(|n| n == FILE_NAME).unwrap_or(false)
}

// ───────────────────────────────────────────────────────────── reading

/// One `Host` block as written to `ez_config`.
#[derive(Default)]
struct Entry {
    alias: String,
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    forwards: Vec<(u16, String, u16)>,
}

/// Parse the managed file. Deliberately its own small parser rather than the
/// general one in `sshconfig`: this file is ours, and we need the
/// `LocalForward` lines that the profile list does not otherwise care about.
fn parse(path: &Path) -> Vec<Entry> {
    // Lossy rather than strict: one non-UTF-8 byte from a hand edit must not
    // read as "no connections", which the next save would then make true.
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<Entry> = Vec::new();

    for raw in text.lines() {
        // Read as ssh reads it — quotes, escapes and trailing comments — so
        // a hand edit like `Port 2222 # alt` means what it means to ssh.
        let Some((keyword, args)) = split_directive(raw) else {
            continue;
        };
        let key = keyword.to_ascii_lowercase();

        if key == "host" {
            // A pattern list is not something easySSH writes; take the first
            // word so a hand-edited block still resolves to one connection.
            out.push(Entry {
                alias: args[0].clone(),
                ..Default::default()
            });
            continue;
        }
        let Some(entry) = out.last_mut() else {
            continue;
        };
        // ssh keeps the first value of each directive, so we do too.
        let value = &args[0];
        match key.as_str() {
            "hostname" if entry.hostname.is_none() => entry.hostname = Some(value.clone()),
            "user" if entry.user.is_none() => entry.user = Some(value.clone()),
            "port" if entry.port.is_none() => entry.port = value.parse().ok(),
            "identityfile" if entry.identity_file.is_none() => {
                entry.identity_file = Some(value.clone());
            }
            "localforward" => {
                if let Some(f) = parse_forward(&args) {
                    entry.forwards.push(f);
                }
            }
            _ => {}
        }
    }
    out.retain(|e| !e.alias.is_empty());
    out
}

/// `LocalForward [bind:]port host:hostport`, the two forms OpenSSH accepts.
fn parse_forward(args: &[String]) -> Option<(u16, String, u16)> {
    let local = args.first()?;
    let remote = args.get(1)?;

    // The local side may carry a bind address we always write as 127.0.0.1.
    let local_port: u16 = local.rsplit(':').next()?.parse().ok()?;
    let (host, port) = remote.rsplit_once(':')?;
    if !is_forwardable_host(host) {
        return None; // ssh would not accept this line either
    }
    Some((local_port, host.to_string(), port.parse().ok()?))
}

/// True when `host` can stand as the remote side of a `LocalForward`.
///
/// This is not a nicety. ssh parses that field positionally, so a slash, a
/// space or a stray colon does not spoil one connection — it makes the whole
/// file invalid, and `ez_config` is included from the user's own config, so
/// every `ssh` on the machine stops working, easySSH's or not:
///
/// ```text
/// ~/.ssh/ez_config line 21: Bad forwarding specification.
/// ~/.ssh/ez_config: terminating, 1 bad configuration options
/// ```
///
/// A URL pasted where a host was asked for is the way in — that is exactly
/// what people have on the clipboard when they are looking at the page they
/// want to reach.
pub fn is_forwardable_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 255
        || host.contains(char::is_whitespace)
        || host.contains(['/', '\\', '"', '\'', '#', '='])
    {
        return false;
    }
    match host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        // A bracketed IPv6 literal is the one form that may hold colons.
        Some(inner) => {
            !inner.is_empty()
                && inner
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, ':' | '.' | '%'))
        }
        None => !host.contains(':'),
    }
}

/// The `Host` aliases easySSH has taken in this directory. ssh resolves them
/// from the same namespace as the user's own config, so nothing else may
/// reuse one.
pub fn aliases(dir: &Path) -> Vec<String> {
    parse(&path_for(dir)).into_iter().map(|e| e.alias).collect()
}

/// The `Host` alias a saved connection answers to in this directory.
pub fn alias_of(dir: &Path, profile_id: &str) -> Option<String> {
    sidecar::load(dir)
        .0
        .into_iter()
        .find(|m| m.id == profile_id)
        .map(|m| m.alias)
}

/// Every connection easySSH owns in this `.ssh` directory.
pub fn load(dir: &Path) -> Vec<Profile> {
    let (metas, _) = sidecar::load(dir);
    let entries = parse(&path_for(dir));

    entries
        .into_iter()
        .map(|e| {
            let meta = metas.iter().find(|m| m.alias == e.alias);
            let host = e.hostname.unwrap_or_else(|| e.alias.clone());
            let key_path = e.identity_file;
            // A block edited by hand can name a key where the sidecar said
            // password, and the file on disk is the one ssh would obey.
            let auth = match meta.map(|m| m.auth) {
                Some(a) if key_path.is_some() || a == AuthMethod::Password => a,
                _ if key_path.is_some() => AuthMethod::Key,
                _ => AuthMethod::Password,
            };

            Profile {
                id: meta
                    .map(|m| m.id.clone())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                name: meta
                    .map(|m| m.name.clone())
                    .unwrap_or_else(|| e.alias.clone()),
                host,
                port: e.port.unwrap_or(22),
                username: e.user.unwrap_or_else(local_user),
                auth,
                key_path,
                tunnels: tunnels_for(meta, &e.forwards),
                last_connected: meta.and_then(|m| m.last_connected),
                color: meta.and_then(|m| m.color.clone()),
                key_installed: meta.map(|m| m.key_installed).unwrap_or(false),
                from_config: false,
                config_alias: meta.and_then(|m| m.config_alias.clone()),
                // Everything in this file is the user's own by definition:
                // it only gets here because they saved or imported it.
                customized: true,
                group: meta.and_then(|m| m.group.clone()),
                added_by: meta.and_then(|m| m.added_by.clone()),
            }
        })
        .collect()
}

/// Match the sidecar's tunnels to the `LocalForward` lines actually in the
/// file, so a forward added there by hand shows up in the app rather than
/// being silently dropped the next time we write.
fn tunnels_for(meta: Option<&Meta>, forwards: &[(u16, String, u16)]) -> Vec<Tunnel> {
    let known: Vec<Tunnel> = meta.map(|m| m.tunnels.clone()).unwrap_or_default();
    let mut out: Vec<Tunnel> = known
        .iter()
        .filter(|t| {
            forwards.iter().any(|(lp, h, rp)| {
                *lp == t.local_port && *rp == t.remote_port && h == &t.remote_host
            })
        })
        .cloned()
        .collect();

    for (lp, host, rp) in forwards {
        if out.iter().any(|t| t.local_port == *lp) {
            continue;
        }
        out.push(Tunnel {
            id: uuid::Uuid::new_v4().to_string(),
            name: format!("Port {lp}"),
            local_port: *lp,
            remote_host: host.clone(),
            remote_port: *rp,
            auto_start: true,
            scheme: "http".into(),
        });
    }
    out
}

/// The local account name, used when a config Host block names no User.
pub(crate) fn local_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into())
}

// ───────────────────────────────────────────────────────────── writing

/// Write every owned connection to `ez_config`, and them and the sidebar
/// `layout` to its sidecar, and make sure the user's config pulls the file in.
///
/// Config-derived entries are left out: they are rebuilt from the user's own
/// config each time, and copying them here would shadow the file they came
/// from — deleting their `Host` block would no longer remove them.
pub fn save(dir: &Path, profiles: &[Profile], layout: &SidebarLayout) -> io::Result<()> {
    let owned: Vec<&Profile> = profiles.iter().filter(|p| !p.from_config).collect();

    let mut used: HashSet<String> = HashSet::new();
    // ez_config is included first, so an alias here wins over the user's own
    // `Host` block of the same name for every ssh on the machine. Their
    // aliases are reserved (`unique_alias` explains the one exception).
    let reserved: HashSet<String> =
        crate::sshconfig::parse_config(&crate::sshconfig::config_path_for(dir))
            .map(|hosts| {
                hosts
                    .into_iter()
                    .map(|h| h.alias.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
    let mut body = String::from(
        "# easySSH connections.\n\
         #\n\
         # Written by easySSH and included from your ssh config. Your own\n\
         # config file is never modified beyond that one Include line, and\n\
         # anything you add here by hand is read back — but easySSH rewrites\n\
         # this file whenever a connection changes, so comments and layout\n\
         # will not survive.\n",
    );
    let mut metas: Vec<Meta> = Vec::new();

    for p in &owned {
        // Checked here as well as where the values come in: this is the one
        // place every writer passes through, and a value ssh cannot parse
        // stops it reading the file, so every connection on the machine
        // breaks, not just this one. Without a host or user the block cannot
        // be written at all; it is left out, as an unsafe tunnel is below.
        if !safe_value(&p.host) || !safe_value(&p.username) {
            log::warn!(
                "connection {:?} has a host or user ssh could not parse; leaving it out of {}",
                p.name,
                FILE_NAME
            );
            continue;
        }
        let alias = unique_alias(p, &mut used, &reserved);

        body.push_str(&format!("\nHost {alias}\n"));
        body.push_str(&format!("    HostName {}\n", quote_value(&p.host)));
        body.push_str(&format!("    User {}\n", quote_value(&p.username)));
        if p.port != 22 {
            body.push_str(&format!("    Port {}\n", p.port));
        }
        if p.auth == AuthMethod::Key {
            if let Some(key) = p.key_path.as_ref().filter(|k| {
                let ok = safe_value(k);
                if !ok {
                    log::warn!(
                        "key path for {:?} could not be written safely; left out",
                        p.name
                    );
                }
                ok
            }) {
                body.push_str(&format!("    IdentityFile {}\n", quote_value(key)));
                // Without this ssh offers every agent key first and can hit
                // MaxAuthTries before it ever gets to this one.
                body.push_str("    IdentitiesOnly yes\n");
            }
        }
        for t in &p.tunnels {
            // Leaving the line out costs one tunnel. Writing it costs the
            // user every ssh on the machine, so this check comes last as
            // well as first: nothing easySSH stores may make ssh refuse to
            // read the file it is included from.
            if !is_forwardable_host(&t.remote_host) {
                log::warn!(
                    "tunnel {:?}: {:?} is not an address ssh can forward to, \
                     leaving it out of {}",
                    t.name,
                    t.remote_host,
                    FILE_NAME
                );
                continue;
            }
            body.push_str(&format!(
                "    LocalForward 127.0.0.1:{} {}:{}\n",
                t.local_port, t.remote_host, t.remote_port
            ));
        }

        metas.push(Meta {
            alias,
            id: p.id.clone(),
            name: p.name.clone(),
            auth: p.auth,
            color: p.color.clone(),
            key_installed: p.key_installed,
            last_connected: p.last_connected,
            config_alias: p.config_alias.clone(),
            tunnels: p.tunnels.clone(),
            // A host adopted from the ssh config keeps the group it was
            // filed under while it was the config's.
            group: p
                .group
                .clone()
                .or_else(|| layout.config_groups.get(&p.id).cloned()),
            added_by: p.added_by.clone(),
        });
    }

    // Create the folder only if it is missing. An existing one is left as
    // it is: chmod-ing it to 0700 on every save (found in review) changed a
    // shared or added folder's permissions when the user merely sorted the
    // list, and failed outright on a folder they do not own, /etc/ssh say.
    if !dir.exists() {
        crate::keys::ensure_dir(dir).map_err(|e| io::Error::other(e.to_string()))?;
    }
    // A file that exists but cannot be read would load as empty, and saving
    // over it would throw away every connection it held (found in review:
    // after a `sudo easySSH` left them owned by root). Refuse instead.
    for existing in [path_for(dir), meta_path_for(dir)] {
        if let Err(e) = fs::File::open(&existing) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "{} exists but cannot be read ({e}); not overwriting it",
                        existing.display()
                    ),
                ));
            }
        }
    }
    // Once a host belongs to easySSH its group travels on its own entry, so
    // the layout stops holding one for it.
    let mut layout = layout.clone();
    layout
        .config_groups
        .retain(|id, _| !owned.iter().any(|p| &p.id == id));
    let json = sidecar::render(&metas, &layout)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    // Someone who only sorts the hosts from their own ssh config has no
    // connections for ez_config to hold. Creating it then would also add an
    // Include line to their config, an edit they never asked for, so only
    // the sidecar is written until there is something to include.
    if !owned.is_empty() || path_for(dir).exists() {
        write_private(&path_for(dir), &body)?;
        ensure_include(dir)?;
    }
    write_private(&meta_path_for(dir), &json)?;
    Ok(())
}

/// Write-then-rename so a crash mid-write cannot truncate what is there, and
/// keep the result 0600 like the rest of `~/.ssh`. A symlinked file (a
/// dotfiles manager's) is written through, not replaced by a plain file.
fn write_private(path: &Path, body: impl AsRef<[u8]>) -> io::Result<()> {
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    crate::store::write_atomic(&path, body)
}

/// Add `Include ez_config` to the user's config unless it is already there.
///
/// It goes at the very top: an `Include` inside a `Host` block would only
/// apply to that host, and OpenSSH takes the first value it sees for each
/// directive, so an easySSH connection must be able to state its own.
pub fn ensure_include(dir: &Path) -> io::Result<()> {
    let path = crate::sshconfig::config_path_for(dir);
    // Write through a symlinked config (stow, chezmoi…) rather than replacing
    // the link with a plain file.
    let path = fs::canonicalize(&path).unwrap_or(path);
    // Only a missing file counts as empty. A config that exists but cannot be
    // read must never be "rewritten" as just the Include line — that would
    // throw the user's own hosts away.
    let raw = match fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            return Err(io::Error::new(
                e.kind(),
                format!(
                    "could not read {} to add the easySSH Include line: {e}",
                    path.display()
                ),
            ))
        }
    };
    // Each line is looked at on its own, as ssh would read it; the bytes of
    // the file are never rebuilt from lossy text.
    let lines: Vec<&[u8]> = raw.split_inclusive(|b| *b == b'\n').collect();
    let include_args = |line: &[u8]| -> Option<Vec<String>> {
        let (keyword, args) = split_directive(&String::from_utf8_lossy(line))?;
        keyword.eq_ignore_ascii_case("include").then_some(args)
    };

    // ssh resolves a relative Include against ~/.ssh, not the folder of the
    // file that includes it. Only the default location can say just
    // `ez_config`; any other folder must name its own file in full, or
    // `ssh -F <folder>/config` would pull in ~/.ssh/ez_config instead.
    let target = include_target(dir);
    let present = lines
        .iter()
        .filter_map(|line| include_args(line))
        .any(|args| {
            args.iter().any(|w| {
                // A relative line only counts where ssh would read it as
                // this folder's file: in the default location.
                is_managed(Path::new(w)) && (Path::new(w).is_absolute() || target == FILE_NAME)
            })
        });
    if present {
        return Ok(());
    }

    // A folder that is not the default may carry the relative line an
    // earlier version wrote, which ssh reads as ~/.ssh/ez_config. That line
    // is easySSH's own, so it is pointed at this folder's file rather than
    // left beside a second one. Only that line changes, found by position —
    // not by searching the text, which could hit `#Include ez_config_old`.
    if target != FILE_NAME {
        let old = lines
            .iter()
            .position(|line| include_args(line).is_some_and(|args| args == [FILE_NAME]));
        if let Some(index) = old {
            let mut body = Vec::with_capacity(raw.len() + target.len());
            for (i, line) in lines.iter().enumerate() {
                if i != index {
                    body.extend_from_slice(line);
                    continue;
                }
                body.extend_from_slice(format!("Include {}", quote_value(&target)).as_bytes());
                if line.ends_with(b"\r\n") {
                    body.extend_from_slice(b"\r\n");
                } else if line.ends_with(b"\n") {
                    body.push(b'\n');
                }
            }
            return write_private(&path, &body);
        }
    }

    // Prepend to the original bytes, not the lossy text: whatever encoding
    // the rest of the file is in stays exactly as it was.
    let mut body = format!(
        "# easySSH keeps its own connections in {FILE_NAME}, beside this file.\n\
         Include {}\n\n",
        quote_value(&target)
    )
    .into_bytes();
    body.extend_from_slice(&raw);
    write_private(&path, &body)
}

/// What the Include line names: just `ez_config` in the default `~/.ssh`,
/// where ssh looks for relative includes, and the full path anywhere else.
fn include_target(dir: &Path) -> String {
    let canon = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let is_default =
        crate::keys::default_ssh_dir_path().is_some_and(|home| canon(&home) == canon(dir));
    if is_default {
        FILE_NAME.to_string()
    } else {
        plain_path(&canon(dir).join(FILE_NAME))
    }
}

/// A path as a person (and ssh) writes it. On Windows `canonicalize` returns
/// the verbatim form, `\\?\C:\…` or `\\?\UNC\server\…`, which ssh does not
/// expect, and whose leading `\\` would be quoted as a network path.
pub(crate) fn plain_path(path: &Path) -> String {
    let s = path.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match s.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.to_string(),
        _ => s,
    }
}

/// Whether a value can go into an ssh config line. A line break would start
/// a directive of its own, and a `"`, though `quote_value` escapes it, is
/// read as a quote by OpenSSH older than 8.7, which knows no escapes.
fn safe_value(value: &str) -> bool {
    !value.contains(|c: char| c.is_control() || c == '"')
}

/// A stable, ssh-safe `Host` alias for a profile: unique within ez_config, and
/// never one the user's own config defines (`reserved`, lowercase), which
/// would otherwise be overridden for every ssh on the machine. The one
/// exception is a host adopted from that config: answering to its own alias
/// is the point of adopting it.
fn unique_alias(
    profile: &Profile,
    used: &mut HashSet<String>,
    reserved: &HashSet<String>,
) -> String {
    // Prefer the alias this connection already answers to, so importing a host
    // from the user's config and then editing it does not rename it.
    let preferred = profile
        .config_alias
        .clone()
        .unwrap_or_else(|| profile.name.clone());

    let mut base: String = preferred
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "-_.".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    base = base.trim_matches('-').to_string();
    if base.is_empty() {
        let id: String = profile.id.chars().filter(|c| *c != '-').take(8).collect();
        base = format!("ez-{id}");
    }

    let adopted = profile.config_alias.as_deref().map(str::to_ascii_lowercase);
    let taken = |alias: &str, used: &HashSet<String>| {
        let lower = alias.to_ascii_lowercase();
        used.contains(&lower) || (reserved.contains(&lower) && adopted.as_deref() != Some(&lower))
    };
    let mut alias = base.clone();
    let mut n = 2;
    while taken(&alias, used) {
        alias = format!("{base}-{n}");
        n += 1;
    }
    used.insert(alias.to_ascii_lowercase());
    alias
}

#[cfg(test)]
mod tests;
