//! easySSH's own connection store, kept beside the user's SSH material.
//!
//! Connections easySSH owns are written to `<ssh dir>/ez_config`, a real
//! OpenSSH config file pulled into the user's `config` by a single
//! `Include ez_config` line. That keeps the two apart — easySSH never rewrites
//! the file the user maintains by hand — while still making every connection
//! usable as plain `ssh <alias>` from any terminal.
//!
//! The handful of things OpenSSH has no directive for (our profile id, the
//! colour swatch, whether we installed the key, tunnel names and schemes) live
//! in a sidecar `ez_config.json` next to it, keyed by alias.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{AuthMethod, Profile, Tunnel};
use crate::sshconfig::quote_value;

/// The managed config file's name. Also used to keep it out of the host list
/// parsed from the user's own config, which `Include`s it.
pub const FILE_NAME: &str = "ez_config";

pub fn path_for(dir: &Path) -> PathBuf {
    dir.join(FILE_NAME)
}

pub fn meta_path_for(dir: &Path) -> PathBuf {
    dir.join("ez_config.json")
}

/// Is this the file easySSH manages? Compared by name so an `Include` written
/// as `ez_config`, `~/.ssh/ez_config` or an absolute path all match.
pub fn is_managed(path: &Path) -> bool {
    path.file_name().map(|n| n == FILE_NAME).unwrap_or(false)
}

// ───────────────────────────────────────────────────────────── sidecar

/// Everything about a connection that an ssh config cannot express.
#[derive(Serialize, Deserialize, Clone)]
struct Meta {
    alias: String,
    id: String,
    name: String,
    #[serde(default)]
    auth: AuthMethod,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    key_installed: bool,
    #[serde(default)]
    last_connected: Option<u64>,
    #[serde(default)]
    config_alias: Option<String>,
    /// Tunnels, with the names, schemes and auto-start flags that the
    /// `LocalForward` lines in `ez_config` cannot carry.
    #[serde(default)]
    tunnels: Vec<Tunnel>,
}

fn load_meta(dir: &Path) -> Vec<Meta> {
    let path = meta_path_for(dir);
    let Ok(raw) = fs::read(&path) else {
        return Vec::new();
    };
    serde_json::from_slice(&raw).unwrap_or_else(|e| {
        // The next save rewrites this file from what was understood, which
        // would make the loss of names, tunnels and colours permanent. Keep
        // the original beside it so it can still be recovered by hand.
        let backup = PathBuf::from(format!("{}.bak", path.display()));
        let kept = fs::copy(&path, &backup).is_ok();
        log::warn!(
            "ez_config.json is not readable ({e}); falling back to the config file alone{}",
            if kept {
                format!(" — the original is kept as {}", backup.display())
            } else {
                String::new()
            }
        );
        Vec::new()
    })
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
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // `Keyword value` and `Keyword=value` are both valid ssh config.
        let mut parts = line.splitn(2, |c: char| c.is_whitespace() || c == '=');
        let key = parts.next().unwrap_or("").to_ascii_lowercase();
        let value = parts
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('=')
            .trim();
        if value.is_empty() {
            continue;
        }

        if key == "host" {
            // A pattern list is not something easySSH writes; take the first
            // word so a hand-edited block still resolves to one connection.
            out.push(Entry {
                alias: value.split_whitespace().next().unwrap_or("").to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(entry) = out.last_mut() else {
            continue;
        };
        match key.as_str() {
            "hostname" => entry.hostname = Some(value.trim_matches('"').to_string()),
            "user" => entry.user = Some(value.trim_matches('"').to_string()),
            "port" => entry.port = value.parse().ok(),
            "identityfile" if entry.identity_file.is_none() => {
                entry.identity_file = Some(value.trim_matches('"').to_string());
            }
            "localforward" => {
                if let Some(f) = parse_forward(value) {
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
fn parse_forward(value: &str) -> Option<(u16, String, u16)> {
    let mut words = value.split_whitespace();
    let local = words.next()?;
    let remote = words.next()?;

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

/// Every connection easySSH owns in this `.ssh` directory.
pub fn load(dir: &Path) -> Vec<Profile> {
    let metas = load_meta(dir);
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

fn local_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into())
}

// ───────────────────────────────────────────────────────────── writing

/// Write every owned connection to `ez_config` and its sidecar, and make sure
/// the user's config pulls the file in.
///
/// Config-derived entries are left out: they are rebuilt from the user's own
/// config each time, and copying them here would shadow the file they came
/// from — deleting their `Host` block would no longer remove them.
pub fn save(dir: &Path, profiles: &[Profile]) -> io::Result<()> {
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
        });
    }

    crate::keys::ensure_dir(dir).map_err(|e| io::Error::other(e.to_string()))?;
    write_private(&path_for(dir), &body)?;
    let json = serde_json::to_string_pretty(&metas)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_private(&meta_path_for(dir), &json)?;
    ensure_include(dir)?;
    Ok(())
}

/// Write-then-rename so a crash mid-write cannot truncate what is there, and
/// keep the result 0600 like the rest of `~/.ssh`.
fn write_private(path: &Path, body: impl AsRef<[u8]>) -> io::Result<()> {
    let tmp = PathBuf::from(format!("{}.tmp", path.display()));
    fs::write(&tmp, body)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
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
    let existing = String::from_utf8_lossy(&raw);

    let present = existing.lines().any(|line| {
        let line = line.trim();
        if line.starts_with('#') {
            return false;
        }
        let mut words = line.split_whitespace();
        words.next().map(|w| w.eq_ignore_ascii_case("include")) == Some(true)
            && words.any(|w| is_managed(Path::new(w.trim_matches('"'))))
    });
    if present {
        return Ok(());
    }

    // Prepend to the original bytes, not the lossy text: whatever encoding
    // the rest of the file is in stays exactly as it was.
    let mut body = format!(
        "# easySSH keeps its own connections in {FILE_NAME}, beside this file.\n\
         Include {FILE_NAME}\n\n"
    )
    .into_bytes();
    body.extend_from_slice(&raw);
    write_private(&path, &body)
}

/// A stable, ssh-safe `Host` alias for a profile.
/// Whether a value can go into an ssh config line. Quotes are only written
/// around values with spaces (`quote_value`), so a `"` would end the value
/// early, and a line break would start a directive of its own.
fn safe_value(value: &str) -> bool {
    !value.contains(|c: char| c.is_control() || c == '"')
}

/// The alias a connection is written under: unique within ez_config, and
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
mod tests {

    use super::*;

    fn profile(name: &str, host: &str) -> Profile {
        Profile {
            id: uuid::Uuid::new_v4().to_string(),
            name: name.into(),
            host: host.into(),
            port: 22,
            username: "david".into(),
            auth: AuthMethod::Key,
            key_path: Some("/home/david/.ssh/id_ed25519".into()),
            tunnels: Vec::new(),
            last_connected: None,
            color: None,
            key_installed: false,
            from_config: false,
            config_alias: None,
            customized: true,
        }
    }

    fn tunnel(local: u16, remote: u16) -> Tunnel {
        Tunnel {
            id: uuid::Uuid::new_v4().to_string(),
            name: "cells".into(),
            local_port: local,
            remote_host: "localhost".into(),
            remote_port: remote,
            auto_start: true,
            scheme: "https".into(),
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("easyssh-ez-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A Windows user name and key path with spaces must be quoted, or ssh
    /// rejects ez_config — and with it the user's whole config.
    #[test]
    fn values_with_spaces_are_quoted_and_read_back() {
        let dir = tmpdir("spaces");
        let mut p = profile("work", "10.0.0.5");
        p.username = "John Doe".into();
        p.key_path = Some(r"C:\Users\John Doe\.ssh\id_ed25519".into());
        save(&dir, std::slice::from_ref(&p)).unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("User \"John Doe\""), "{text}");
        assert!(
            text.contains(r#"IdentityFile "C:\Users\John Doe\.ssh\id_ed25519""#),
            "{text}"
        );

        let back = load(&dir);
        assert_eq!(back[0].username, "John Doe");
        assert_eq!(back[0].key_path, p.key_path);
    }

    /// The Include line is prepended to the user's config byte for byte —
    /// never by replacing a file that did not read as UTF-8.
    #[test]
    fn the_include_line_keeps_a_non_utf8_config_intact() {
        let dir = tmpdir("latin1");
        let config = crate::sshconfig::config_path_for(&dir);
        let original: &[u8] = b"# caf\xe9\nHost box\n    HostName 10.0.0.9\n";
        fs::write(&config, original).unwrap();

        ensure_include(&dir).unwrap();

        let after = fs::read(&config).unwrap();
        assert!(
            after.ends_with(original),
            "the user's config was not preserved"
        );
        assert!(String::from_utf8_lossy(&after).contains("Include ez_config"));
    }

    #[cfg(unix)]
    #[test]
    fn the_include_line_is_written_through_a_symlinked_config() {
        let dir = tmpdir("symlink");
        let real = dir.join("dotfiles-config");
        fs::write(&real, "Host box\n").unwrap();
        let config = crate::sshconfig::config_path_for(&dir);
        std::os::unix::fs::symlink(&real, &config).unwrap();

        ensure_include(&dir).unwrap();

        assert!(fs::symlink_metadata(&config)
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::read_to_string(&real)
            .unwrap()
            .contains("Include ez_config"));
    }

    #[test]
    fn an_unreadable_sidecar_is_kept_as_a_backup() {
        let dir = tmpdir("badmeta");
        fs::write(meta_path_for(&dir), "{ not json").unwrap();
        assert!(load_meta(&dir).is_empty());
        let backup = PathBuf::from(format!("{}.bak", meta_path_for(&dir).display()));
        assert_eq!(fs::read_to_string(backup).unwrap(), "{ not json");
    }

    #[test]
    fn a_short_dashed_id_does_not_panic_the_alias() {
        let mut p = profile("שרת", "10.0.0.1");
        p.config_alias = None;
        p.id = "a-b-c".into();
        let alias = unique_alias(&p, &mut HashSet::new(), &HashSet::new());
        assert_eq!(alias, "ez-abc");
    }

    #[test]
    fn a_saved_connection_comes_back_whole() {
        let dir = tmpdir("roundtrip");
        let mut p = profile("cells models serv", "35.188.133.141");
        p.port = 2222;
        p.key_installed = true;
        p.last_connected = Some(42);
        p.tunnels.push(tunnel(4000, 4000));

        save(&dir, std::slice::from_ref(&p)).unwrap();
        let back = load(&dir);

        assert_eq!(back.len(), 1);
        let got = &back[0];
        assert_eq!(got.id, p.id);
        assert_eq!(got.name, "cells models serv");
        assert_eq!(got.host, "35.188.133.141");
        assert_eq!(got.port, 2222);
        assert_eq!(got.username, "david");
        assert_eq!(got.key_path, p.key_path);
        assert!(got.key_installed);
        assert_eq!(got.last_connected, Some(42));
        // The tunnel keeps the parts a LocalForward line cannot carry.
        assert_eq!(got.tunnels.len(), 1);
        assert_eq!(got.tunnels[0].id, p.tunnels[0].id);
        assert_eq!(got.tunnels[0].scheme, "https");
        assert!(got.tunnels[0].auto_start);
    }

    #[test]
    fn the_managed_file_is_real_ssh_config() {
        let dir = tmpdir("syntax");
        let mut p = profile("serv", "10.0.0.4");
        p.tunnels.push(tunnel(4000, 4000));
        save(&dir, &[p]).unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("Host serv\n"), "{text}");
        assert!(text.contains("    HostName 10.0.0.4\n"), "{text}");
        assert!(text.contains("    User david\n"), "{text}");
        assert!(
            !text.contains("Port 22"),
            "the default port is noise: {text}"
        );
        assert!(
            text.contains("    LocalForward 127.0.0.1:4000 localhost:4000\n"),
            "{text}"
        );
    }

    #[test]
    fn the_users_config_gains_one_include_and_keeps_its_content() {
        let dir = tmpdir("include");
        fs::write(dir.join("config"), "Host mine\n    HostName example.com\n").unwrap();

        save(&dir, &[profile("a", "1.1.1.1")]).unwrap();
        save(&dir, &[profile("a", "1.1.1.1"), profile("b", "2.2.2.2")]).unwrap();

        let text = fs::read_to_string(dir.join("config")).unwrap();
        assert_eq!(
            text.matches("Include ez_config").count(),
            1,
            "the include must not accumulate: {text}"
        );
        assert!(
            text.contains("Host mine"),
            "the user's own hosts survive: {text}"
        );
        // And it comes before any Host block, or it would apply to that host only.
        assert!(text.find("Include").unwrap() < text.find("Host mine").unwrap());
    }

    #[test]
    fn two_connections_with_the_same_name_get_distinct_aliases() {
        let dir = tmpdir("aliases");
        save(
            &dir,
            &[profile("serv", "1.1.1.1"), profile("serv", "2.2.2.2")],
        )
        .unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("Host serv\n"), "{text}");
        assert!(text.contains("Host serv-2\n"), "{text}");
        assert_eq!(load(&dir).len(), 2);
    }

    #[test]
    fn a_forward_added_by_hand_shows_up_as_a_tunnel() {
        let dir = tmpdir("handedit");
        save(&dir, &[profile("serv", "1.1.1.1")]).unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        fs::write(
            path_for(&dir),
            format!("{text}    LocalForward 9000 127.0.0.1:9000\n"),
        )
        .unwrap();

        let back = load(&dir);
        assert_eq!(back[0].tunnels.len(), 1);
        assert_eq!(back[0].tunnels[0].local_port, 9000);
        assert_eq!(back[0].tunnels[0].remote_host, "127.0.0.1");
    }

    #[test]
    fn our_own_hosts_do_not_come_back_as_config_hosts() {
        let dir = tmpdir("noecho");
        fs::write(dir.join("config"), "Host mine\n    HostName example.com\n").unwrap();
        save(&dir, &[profile("serv", "1.1.1.1")]).unwrap();

        // The config now includes ez_config, so a parser that followed it would
        // list `serv` a second time as a host merely defined in the config.
        let hosts = crate::sshconfig::parse_config(&dir.join("config")).unwrap();
        let aliases: Vec<&str> = hosts.iter().map(|h| h.alias.as_str()).collect();
        assert_eq!(
            aliases,
            ["mine"],
            "easySSH's own hosts must not be re-listed"
        );
    }

    #[test]
    fn config_derived_entries_are_not_written() {
        let dir = tmpdir("derived");
        let mut derived = profile("from-config", "3.3.3.3");
        derived.from_config = true;
        save(&dir, &[profile("owned", "1.1.1.1"), derived]).unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("Host owned"));
        assert!(!text.contains("from-config"), "{text}");
    }

    /// The failure this guards against is not a broken tunnel but a broken
    /// machine: ssh stops reading the file, so every connection on it fails.
    #[test]
    fn a_url_is_not_an_address_ssh_can_forward_to() {
        assert!(!is_forwardable_host("http://localhost:4200/access"));
        assert!(!is_forwardable_host("localhost:4200"));
        assert!(!is_forwardable_host("with space"));
        assert!(!is_forwardable_host("has/slash"));
        assert!(!is_forwardable_host("trailing#comment"));
        assert!(!is_forwardable_host(""));
    }

    #[test]
    fn plain_hosts_and_bracketed_ipv6_are_forwardable() {
        for host in ["localhost", "10.0.0.4", "db-1.internal", "srv_2", "[::1]"] {
            assert!(is_forwardable_host(host), "{host}");
        }
    }

    /// A forward that would take ssh's whole config down is left out, and the
    /// connection it belongs to is still written.
    #[test]
    fn a_tunnel_ssh_could_not_parse_is_left_out_of_the_file() {
        let dir = tmpdir("badforward");
        let mut p = profile("dash", "34.135.236.0");
        let mut bad = tunnel(4200, 4200);
        bad.remote_host = "http://localhost:4200/access".into();
        p.tunnels = vec![bad, tunnel(4300, 4300)];

        save(&dir, &[p]).unwrap();
        let text = std::fs::read_to_string(path_for(&dir)).unwrap();

        assert!(!text.contains("http://"), "{text}");
        assert!(
            text.contains("LocalForward 127.0.0.1:4300 localhost:4300"),
            "{text}"
        );
        assert!(
            text.contains("HostName"),
            "the connection survives:\n{text}"
        );
    }

    /// And a line like that already in the file is not read back into a
    /// tunnel, which would only write it out again.
    #[test]
    fn a_forward_ssh_would_reject_is_not_read_back() {
        assert!(parse_forward("127.0.0.1:4200 http://localhost:4200/access:4200").is_none());
        assert_eq!(
            parse_forward("127.0.0.1:4200 localhost:4200"),
            Some((4200, "localhost".to_string(), 4200))
        );
    }

    /// Found in review: only save_profile checked values, and other writers
    /// (a key path from setup_key_auth) reached this file unchecked. A line
    /// break would have started a directive of its own, `Match exec` say.
    #[test]
    fn a_value_ssh_cannot_parse_never_reaches_the_file() {
        let dir = tmpdir("unsafe");
        let mut bad_key = profile("serv", "10.0.0.4");
        bad_key.key_path = Some("/tmp/k\nMatch exec \"touch /tmp/pwned\"".into());
        let mut bad_host = profile("other", "10.0.0.5\nProxyCommand evil");
        bad_host.auth = AuthMethod::Password;
        save(&dir, &[bad_key, bad_host]).unwrap();

        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(
            !text.contains("Match") && !text.contains("ProxyCommand"),
            "{text}"
        );
        assert!(
            text.contains("Host serv\n"),
            "the safe parts are still written: {text}"
        );
        assert!(!text.contains("IdentityFile"), "{text}");
    }

    /// Found in review: ez_config is included first, so a connection named
    /// like one of the user's own hosts overrode it for every ssh.
    #[test]
    fn a_new_connection_does_not_shadow_the_users_own_host() {
        let dir = tmpdir("shadow");
        fs::write(dir.join("config"), "Host work\n    HostName 10.9.9.9\n").unwrap();
        save(&dir, &[profile("work", "10.0.0.4")]).unwrap();
        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("Host work-2\n"), "{text}");

        // A host adopted from that config keeps answering to its alias.
        let mut adopted = profile("work", "10.9.9.9");
        adopted.config_alias = Some("work".into());
        save(&dir, &[adopted]).unwrap();
        let text = fs::read_to_string(path_for(&dir)).unwrap();
        assert!(text.contains("Host work\n"), "{text}");
    }
}
