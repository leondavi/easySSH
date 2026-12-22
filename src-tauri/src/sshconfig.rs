//! Finding `.ssh` directories on this machine and reading OpenSSH `config` files.
//!
//! The parser covers the subset of `ssh_config(5)` that maps onto an easySSH
//! profile — `Host`, `HostName`, `User`, `Port`, `IdentityFile` — and follows
//! `Include` directives. Directives it does not understand are skipped rather
//! than treated as errors, because a config full of `ProxyJump` and
//! `ControlMaster` lines should still yield its host list.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::model::{SshHostEntry, SshLocation};

/// Directive values collected for one `Host` block.
#[derive(Default, Clone)]
struct Block {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_file: Option<String>,
    source: String,
}

impl Block {
    /// Fill anything still unset from `other`. OpenSSH reads every block that
    /// matches a host in file order and keeps the first value it sees for each
    /// directive, so folding the matching blocks in order through this gives
    /// what `ssh <alias>` would use — a `Host *` above a host's own block
    /// overrides it, and one below only fills the gaps.
    fn inherit(&mut self, other: &Block) {
        if self.hostname.is_none() {
            self.hostname = other.hostname.clone();
        }
        if self.user.is_none() {
            self.user = other.user.clone();
        }
        if self.port.is_none() {
            self.port = other.port;
        }
        if self.identity_file.is_none() {
            self.identity_file = other.identity_file.clone();
        }
    }
}

/// Does a `Host` line's pattern list select `name`? As in OpenSSH, any
/// matching `!pattern` rules the block out whatever else matches, and the
/// comparison is case-sensitive (`ssh myh` does not match `Host MYH`).
fn host_matches(patterns: &[String], name: &str) -> bool {
    let mut matched = false;
    for pattern in patterns {
        match pattern.strip_prefix('!') {
            Some(negated) if glob_match(negated, name) => return false,
            Some(_) => {}
            None if glob_match(pattern, name) => matched = true,
            None => {}
        }
    }
    matched
}

// ─────────────────────────────────────────────────────────── locations

/// Every plausible `.ssh` directory for this OS, most relevant first.
///
/// The first entry is the conventional per-user directory and is what easySSH
/// selects unless the user picks another.
pub fn discover_locations() -> Vec<SshLocation> {
    let mut candidates: Vec<(PathBuf, String, String)> = Vec::new();
    let mut push = |dir: PathBuf, label: &str, scope: &str| {
        candidates.push((dir, label.to_string(), scope.to_string()));
    };

    if let Some(home) = dirs::home_dir() {
        push(home.join(".ssh"), "Personal", "user");
    }

    #[cfg(target_os = "windows")]
    {
        // Windows has three common homes for SSH material, and which one is in
        // play depends on whether you use OpenSSH for Windows, Git Bash, or WSL.
        if let Ok(profile) = std::env::var("USERPROFILE") {
            push(PathBuf::from(&profile).join(".ssh"), "User profile", "user");
        }
        if let Ok(data) = std::env::var("ProgramData") {
            push(
                PathBuf::from(&data).join("ssh"),
                "System (OpenSSH)",
                "system",
            );
        }
        for git in [
            "C:\\Program Files\\Git\\etc\\ssh",
            "C:\\Program Files (x86)\\Git\\etc\\ssh",
        ] {
            push(PathBuf::from(git), "Git for Windows", "system");
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        push(PathBuf::from("/etc/ssh"), "System", "system");
    }

    // An explicit override always wins and is listed first.
    if let Ok(custom) = std::env::var("EASYSSH_SSH_DIR") {
        if !custom.is_empty() {
            candidates.insert(
                0,
                (
                    PathBuf::from(custom),
                    "Custom (EASYSSH_SSH_DIR)".into(),
                    "user".into(),
                ),
            );
        }
    }

    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for (dir, label, scope) in candidates {
        let canonical = dir.canonicalize().unwrap_or_else(|_| dir.clone());
        if !seen.insert(canonical) {
            continue; // e.g. HOME and USERPROFILE pointing at the same place
        }
        out.push(describe(&dir, &label, &scope, out.is_empty()));
    }
    out
}

/// Build the `SshLocation` for a directory, counting what is inside it.
pub fn describe(dir: &Path, label: &str, scope: &str, is_default: bool) -> SshLocation {
    let config_path = config_path_for(dir);
    let dir_exists = dir.is_dir();
    let config_exists = config_path.is_file();

    let key_count = if dir_exists {
        crate::keys::list_keys_in(dir).map(|k| k.len()).unwrap_or(0)
    } else {
        0
    };
    let host_count = if config_exists {
        parse_config(&config_path).map(|h| h.len()).unwrap_or(0)
    } else {
        0
    };

    let display = dir.display().to_string();
    let short = shorten(&display);

    SshLocation {
        id: display.clone(),
        label: format!("{label} ({short})"),
        dir: display,
        config_path: config_path.display().to_string(),
        dir_exists,
        config_exists,
        key_count,
        host_count,
        is_default,
        scope: scope.to_string(),
        added: false,
    }
}

/// System directories hold `ssh_config`; user directories hold `config`.
pub fn config_path_for(dir: &Path) -> PathBuf {
    let user = dir.join("config");
    if user.is_file() {
        return user;
    }
    let system = dir.join("ssh_config");
    if system.is_file() {
        return system;
    }
    user
}

/// Replace the home prefix with `~` so labels stay readable.
fn shorten(path: &str) -> String {
    if let Some(home) = dirs::home_dir() {
        let home = home.display().to_string();
        if let Some(rest) = path.strip_prefix(&home) {
            return format!("~{rest}");
        }
    }
    path.to_string()
}

/// Look up one location by its directory, for when the user has pinned a choice.
pub fn location_for_dir(dir: &Path) -> SshLocation {
    let known = discover_locations();
    if let Some(found) = known.iter().find(|l| Path::new(&l.dir) == dir) {
        return found.clone();
    }
    describe(dir, "Custom", "user", false)
}

// ─────────────────────────────────────────────────────────── parsing

/// Parse a config file into host entries, following `Include` directives.
pub fn parse_config(path: &Path) -> Result<Vec<SshHostEntry>> {
    let mut blocks: Vec<(Vec<String>, Block)> = Vec::new();
    let mut visited = Vec::new();
    collect(path, &mut blocks, &mut visited, 0);

    let mut out: Vec<SshHostEntry> = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for (patterns, block) in &blocks {
        for pattern in patterns {
            // Patterns and negations are matching rules, not hosts you can dial.
            if pattern.contains('*') || pattern.contains('?') || pattern.starts_with('!') {
                continue;
            }
            if !seen.insert(pattern.clone()) {
                continue; // listed once, from the first block that names it
            }

            // Every block that selects this alias contributes, in file order,
            // the first value winning — `Host *` and friends included.
            let mut resolved = Block::default();
            for (other_patterns, other) in &blocks {
                if host_matches(other_patterns, pattern) {
                    resolved.inherit(other);
                }
            }

            out.push(SshHostEntry {
                alias: pattern.clone(),
                // With no explicit HostName, `ssh myalias` connects to "myalias".
                hostname: resolved.hostname.clone().unwrap_or_else(|| pattern.clone()),
                user: resolved.user.clone(),
                port: resolved.port.unwrap_or(22),
                identity_file: resolved.identity_file.clone().map(|p| expand(&p)),
                source: block.source.clone(),
                already_imported: false,
                auto_auth: false,
                auth_note: String::new(),
            });
        }
    }

    Ok(out)
}

/// Read one file into `blocks`, recursing through `Include`.
fn collect(
    path: &Path,
    blocks: &mut Vec<(Vec<String>, Block)>,
    visited: &mut Vec<PathBuf>,
    depth: usize,
) {
    // OpenSSH caps Include nesting; so do we, and a cycle would otherwise hang.
    if depth > 8 {
        return;
    }
    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if visited.contains(&canonical) {
        return;
    }
    visited.push(canonical);

    // Lossy rather than strict: one byte in another encoding, in a comment
    // say, should not hide every host in the file.
    let Ok(bytes) = fs::read(path) else {
        return;
    };
    let text = String::from_utf8_lossy(&bytes);
    let source = path.display().to_string();
    let mut current: Option<(Vec<String>, Block)> = None;

    for raw in text.lines() {
        let Some((keyword, args)) = split_directive(raw) else {
            continue;
        };
        let key = keyword.to_ascii_lowercase();

        match key.as_str() {
            "host" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
                current = Some((
                    args,
                    Block {
                        source: source.clone(),
                        ..Default::default()
                    },
                ));
            }
            // A `Match` block's conditions are evaluated at connect time; we cannot
            // resolve them here, so we simply stop attributing lines to a Host.
            "match" => {
                if let Some(block) = current.take() {
                    blocks.push(block);
                }
            }
            "include" => {
                for pattern in &args {
                    for included in resolve_include(pattern, path) {
                        // easySSH's own file is included from the user's config
                        // so that `ssh <alias>` works, but its hosts are already
                        // connections in the app. Following it here would list
                        // every one of them a second time as a config host.
                        if crate::ezconfig::is_managed(&included) {
                            continue;
                        }
                        collect(&included, blocks, visited, depth + 1);
                    }
                }
            }
            _ => {
                let Some((_, block)) = current.as_mut() else {
                    continue; // a directive before any Host is a global default we ignore
                };
                // Single-value directives: ssh takes the first argument, and
                // within a block, as across blocks, the first line wins.
                let value = args[0].clone();
                match key.as_str() {
                    "hostname" if block.hostname.is_none() => block.hostname = Some(value),
                    "user" if block.user.is_none() => block.user = Some(value),
                    "port" if block.port.is_none() => block.port = value.parse().ok(),
                    // Only the first IdentityFile is offered in the UI; ssh would try all.
                    "identityfile" if block.identity_file.is_none() => {
                        block.identity_file = Some(value);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(block) = current.take() {
        blocks.push(block);
    }
}

/// Split one config line the way OpenSSH reads it: the keyword, then its
/// arguments. Returns `None` for a blank line, a comment, or a keyword with
/// no argument.
///
/// `Key value`, `Key = value` and `Key=value` are all legal: the keyword ends
/// at whitespace or `=`, and one `=` may follow it. The rest is split as
/// OpenSSH's `argv_split` does (since 8.7): whitespace separates arguments,
/// `"…"` and `'…'` group them, a backslash escapes a quote, a backslash or
/// (outside quotes) a space, and an argument that *begins* with `#` ends the
/// line — so `Port 2222 # alt` is port 2222 and `Host web # prod box` names
/// one host, not four. An unclosed quote makes ssh refuse the whole file;
/// here it simply runs to the end of the line.
pub(crate) fn split_directive(line: &str) -> Option<(String, Vec<String>)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let end = line
        .find(|c: char| c.is_ascii_whitespace() || c == '=')
        .unwrap_or(line.len());
    let keyword = &line[..end];
    let mut rest = line[end..].trim_start_matches([' ', '\t']);
    if let Some(after) = rest.strip_prefix('=') {
        rest = after.trim_start_matches([' ', '\t']);
    }
    let args = split_args(rest);
    if keyword.is_empty() || args.is_empty() {
        return None;
    }
    Some((keyword.to_string(), args))
}

/// OpenSSH's `argv_split` with comments ending the line; see `split_directive`.
fn split_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(' ' | '\t')) {
            chars.next();
        }
        match chars.peek() {
            None | Some('#') => break,
            _ => {}
        }
        let mut arg = String::new();
        let mut quote: Option<char> = None;
        while let Some(c) = chars.next() {
            match (c, quote) {
                ('\\', _) => match chars.peek() {
                    Some(&next)
                        if matches!(next, '\'' | '"' | '\\')
                            || (quote.is_none() && next == ' ') =>
                    {
                        arg.push(next);
                        chars.next();
                    }
                    // Anything else is not an escape, and the backslash
                    // stays: `C:\Users\me` reads as written.
                    _ => arg.push('\\'),
                },
                (' ' | '\t', None) => break,
                ('"' | '\'', None) => quote = Some(c),
                (c, Some(q)) if c == q => quote = None,
                (c, _) => arg.push(c),
            }
        }
        out.push(arg);
    }
    out
}

/// A directive value as ssh config must see it, quoted when ssh would
/// otherwise misread it. A wrong guess here is not one bad host: ssh refuses
/// the whole file, and every file that includes it, so nothing on the
/// machine connects. Quoting is needed for
///
/// - whitespace, which splits arguments (`C:\Users\John Doe\.ssh\key`);
/// - a `'` or `"` anywhere, which open a quote (`/tmp/O'Brien/key`
///   unquoted is "invalid quotes");
/// - a leading `#`, which starts a comment (`User #admin` is "Missing
///   argument"), and a leading `=`, which ssh takes for the separator;
/// - `\\`, which ssh reads as one backslash, so a UNC path keeps both.
///
/// Inside the quotes a `"` is escaped, and so is a backslash ssh would
/// otherwise read as an escape (before a quote, a backslash, or the closing
/// quote). Other backslashes, as in every Windows path, stay as they are,
/// which also keeps the line readable by OpenSSH older than 8.7.
pub fn quote_value(s: &str) -> String {
    let needs_quotes = s.is_empty()
        || s.contains(|c: char| c.is_whitespace() || c == '\'' || c == '"')
        || s.starts_with(['#', '='])
        || s.contains("\\\\");
    if !needs_quotes {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::from('"');
    for (i, &c) in chars.iter().enumerate() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' if matches!(chars.get(i + 1), None | Some('\\' | '"' | '\'')) => {
                out.push_str("\\\\")
            }
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Expand `~` and, on Windows, `%USERPROFILE%`-style paths.
fn expand(path: &str) -> String {
    let path = path.to_string();
    if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).display().to_string();
        }
    }
    path
}

/// Resolve an `Include` pattern, which may be relative to the config's directory
/// and may end in a `*` glob.
fn resolve_include(pattern: &str, from: &Path) -> Vec<PathBuf> {
    let expanded = expand(pattern);
    let candidate = Path::new(&expanded);

    let absolute = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        from.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(candidate)
    };

    let name = absolute
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    if !name.contains('*') && !name.contains('?') {
        return if absolute.is_file() {
            vec![absolute]
        } else {
            Vec::new()
        };
    }

    // Shallow glob on the last path segment — the only form seen in practice.
    let dir = absolute.parent().unwrap_or_else(|| Path::new("."));
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .filter(|p| {
            p.file_name()
                .map(|n| glob_match(&name, &n.to_string_lossy()))
                .unwrap_or(false)
        })
        .collect();
    out.sort();
    out
}

/// `*` and `?` matching, which is all ssh config globs use.
fn glob_match(pattern: &str, text: &str) -> bool {
    fn go(p: &[char], t: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('*') => go(&p[1..], t) || (!t.is_empty() && go(p, &t[1..])),
            Some('?') => !t.is_empty() && go(&p[1..], &t[1..]),
            Some(c) => t.first() == Some(c) && go(&p[1..], &t[1..]),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    go(&p, &t)
}

/// Host entries for a location, marking the ones easySSH already knows about.
pub fn hosts_for(dir: &Path, existing: &[crate::model::Profile]) -> Result<Vec<SshHostEntry>> {
    let path = config_path_for(dir);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let mut hosts = parse_config(&path)?;

    let known: HashMap<(String, u16), ()> = existing
        .iter()
        .map(|p| ((p.host.to_ascii_lowercase(), p.port), ()))
        .collect();

    for h in &mut hosts {
        h.already_imported = known.contains_key(&(h.hostname.to_ascii_lowercase(), h.port));
        let (auto, note) = auth_status(h, dir);
        h.auto_auth = auto;
        h.auth_note = note;
    }
    Ok(hosts)
}

// ─────────────────────────────────────── auth status and writing back

/// Key names OpenSSH tries by default when a Host block names no IdentityFile.
const DEFAULT_IDENTITIES: &[&str] = &[
    "id_ed25519",
    "id_ecdsa",
    "id_rsa",
    crate::keys::DEFAULT_KEY_NAME,
];

/// Decide whether a config host would log in without a password prompt.
///
/// This is a best-effort read of the local side only — we cannot know what is
/// in the server's `authorized_keys` without connecting — so the note says
/// which key ssh would offer rather than promising it will be accepted.
fn auth_status(entry: &SshHostEntry, dir: &Path) -> (bool, String) {
    if let Some(identity) = &entry.identity_file {
        let path = Path::new(identity);
        return if path.is_file() {
            (true, format!("IdentityFile {}", file_label(path)))
        } else {
            (
                false,
                format!("IdentityFile {} is missing", file_label(path)),
            )
        };
    }

    for name in DEFAULT_IDENTITIES {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return (true, format!("default key {name}"));
        }
    }
    (false, "no key configured — password login".to_string())
}

fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| path.display().to_string())
}

/// Does this config already have a `Host` block with this alias?
pub fn has_host(dir: &Path, alias: &str) -> bool {
    let path = config_path_for(dir);
    let in_config = parse_config(&path)
        .map(|hosts| hosts.iter().any(|h| h.alias.eq_ignore_ascii_case(alias)))
        .unwrap_or(false);
    // easySSH's own file is not followed when the config is parsed, but its
    // aliases are just as taken: ssh resolves them from the same namespace.
    in_config
        || crate::ezconfig::aliases(dir)
            .iter()
            .any(|a| a.eq_ignore_ascii_case(alias))
}

/// Add a `Host` block for a profile so plain `ssh <alias>` works from any
/// terminal from now on. Returns the block that was written.
///
/// Refuses rather than edits when the alias is already present: rewriting a
/// user's existing block is not something to do behind their back.
pub fn append_host(
    dir: &Path,
    alias: &str,
    profile: &crate::model::Profile,
    include_tunnels: bool,
) -> Result<String> {
    let alias = alias.trim();
    if alias.is_empty() {
        return Err(anyhow::anyhow!("the ssh alias cannot be empty"));
    }
    if alias.split_whitespace().count() != 1 {
        return Err(anyhow::anyhow!("the ssh alias cannot contain spaces"));
    }
    // A quote or `#` on the Host line makes ssh refuse the whole file, and a
    // `*`, `?` or `!` turns the alias into a pattern no one can dial.
    if alias.contains(|c: char| c.is_control() || "\"'\\#*?!=".contains(c)) {
        return Err(anyhow::anyhow!(
            "the ssh alias cannot contain quotes, backslashes or any of # * ? ! ="
        ));
    }
    if has_host(dir, alias) {
        return Err(anyhow::anyhow!(
            "'{alias}' is already in {}. Pick another alias, or edit that block by hand.",
            config_path_for(dir).display()
        ));
    }

    let mut block = String::new();
    block.push_str(&format!("# Added by easySSH\nHost {alias}\n"));
    block.push_str(&format!("    HostName {}\n", quote_value(&profile.host)));
    block.push_str(&format!("    User {}\n", quote_value(&profile.username)));
    if profile.port != 22 {
        block.push_str(&format!("    Port {}\n", profile.port));
    }
    if profile.auth == crate::model::AuthMethod::Key {
        if let Some(key) = &profile.key_path {
            block.push_str(&format!("    IdentityFile {}\n", quote_value(key)));
            // Without this ssh offers every agent key first and may hit MaxAuthTries.
            block.push_str("    IdentitiesOnly yes\n");
        }
    }
    if include_tunnels {
        for t in &profile.tunnels {
            block.push_str(&format!(
                "    LocalForward 127.0.0.1:{} {}:{}\n",
                t.local_port, t.remote_host, t.remote_port
            ));
        }
    }

    crate::keys::ensure_dir(dir)?;
    let path = config_path_for(dir);
    // Write through a symlinked config (stow, chezmoi…) rather than replacing
    // the link with a plain file.
    let path = fs::canonicalize(&path).unwrap_or(path);
    // Only a missing file counts as empty: one that exists but cannot be read
    // must not be replaced by a file holding just this block.
    let raw = match fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let body = insert_host_block(&raw, &block);
    // Write-then-rename (0600) so an interrupted write cannot truncate the
    // user's config.
    crate::store::write_atomic(&path, &body)
        .with_context(|| format!("writing {}", path.display()))?;

    Ok(block)
}

/// The config with `block` added where ssh will actually use it.
///
/// OpenSSH keeps the first value it sees for each directive, so a block
/// appended below `Host *` (or any wildcard, or a `Match`) would have its
/// User and Port silently overridden by that catch-all. It goes just above
/// the first such line instead — above any comment directly over it, which
/// belongs to that block — and at the end only when there is none. The
/// rest of the file is kept byte for byte.
fn insert_host_block(raw: &[u8], block: &str) -> Vec<u8> {
    // Byte offset where each line starts, and whether it is a comment.
    let mut lines: Vec<(usize, &[u8])> = Vec::new();
    let mut start = 0;
    for piece in raw.split_inclusive(|b| *b == b'\n') {
        lines.push((start, piece));
        start += piece.len();
    }

    let catch_all = lines.iter().position(|(_, line)| {
        let Some((keyword, args)) = split_directive(&String::from_utf8_lossy(line)) else {
            return false;
        };
        keyword.eq_ignore_ascii_case("match")
            || (keyword.eq_ignore_ascii_case("host") && args.iter().any(|p| p.contains(['*', '?'])))
    });

    let mut out = Vec::with_capacity(raw.len() + block.len() + 2);
    match catch_all {
        Some(mut index) => {
            while index > 0 && lines[index - 1].1.trim_ascii_start().starts_with(b"#") {
                index -= 1;
            }
            let at = lines[index].0;
            out.extend_from_slice(&raw[..at]);
            out.extend_from_slice(block.as_bytes());
            out.push(b'\n');
            out.extend_from_slice(&raw[at..]);
        }
        None => {
            out.extend_from_slice(raw);
            if !raw.is_empty() {
                if !raw.ends_with(b"\n") {
                    out.push(b'\n');
                }
                out.push(b'\n');
            }
            out.extend_from_slice(block.as_bytes());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
        let p = dir.join(name);
        let mut f = fs::File::create(&p).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        p
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("easyssh-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parses_hosts_and_applies_wildcard_defaults() {
        let dir = tmpdir("basic");
        let cfg = write(
            &dir,
            "config",
            "\
Host web
    HostName 10.0.0.5
    User deploy

Host bare

Host db
    Hostname=db.internal
    Port 5432
    IdentityFile ~/.ssh/id_db

Host *
    User fallback
    Port 2200
",
        );
        let hosts = parse_config(&cfg).unwrap();
        let get = |a: &str| hosts.iter().find(|h| h.alias == a).unwrap().clone();

        // Explicit values win; unset ones fall back to the `Host *` below.
        let web = get("web");
        assert_eq!(web.hostname, "10.0.0.5");
        assert_eq!(web.user.as_deref(), Some("deploy"));
        assert_eq!(web.port, 2200);

        // No HostName: the alias itself is the host.
        assert_eq!(get("bare").hostname, "bare");
        assert_eq!(get("bare").user.as_deref(), Some("fallback"));

        // `Key=value` form, and ~ expansion on IdentityFile.
        let db = get("db");
        assert_eq!(db.hostname, "db.internal");
        assert_eq!(db.port, 5432);
        assert!(db.identity_file.unwrap().ends_with("id_db"));

        // The wildcard pattern is not itself a connectable host.
        assert!(!hosts.iter().any(|h| h.alias == "*"));
    }

    /// OpenSSH keeps the first value it sees, so a `Host *` *above* a host
    /// overrides it (`ssh -G web` says `user fallback`), and a host matched
    /// by a pattern or ruled out by a `!pattern` follows suit.
    #[test]
    fn the_first_matching_value_wins_as_in_openssh() {
        let dir = tmpdir("first-wins");
        let cfg = write(
            &dir,
            "config",
            "\
Host *
    User fallback

Host web
    HostName 10.0.0.5
    User deploy
    Port 2222
    Port 3333

Host web?
    Port 7

Host !db *
    IdentityFile ~/.ssh/not_for_db

Host db webx
",
        );
        let hosts = parse_config(&cfg).unwrap();
        let get = |a: &str| hosts.iter().find(|h| h.alias == a).unwrap().clone();

        let web = get("web");
        assert_eq!(web.user.as_deref(), Some("fallback"));
        assert_eq!(web.port, 2222, "the first Port line in the block wins");
        assert!(web.identity_file.unwrap().ends_with("not_for_db"));

        assert_eq!(get("webx").port, 7);
        assert_eq!(get("db").port, 22);
        assert_eq!(get("db").identity_file, None);
    }

    fn args(line: &str) -> Vec<String> {
        split_directive(line).map(|(_, a)| a).unwrap_or_default()
    }

    /// Lines are split as OpenSSH's `argv_split` splits them.
    #[test]
    fn directives_split_like_openssh() {
        assert_eq!(args("Host web # prod box"), ["web"]);
        assert_eq!(args("HostName 10.0.0.5 # staging"), ["10.0.0.5"]);
        assert_eq!(args("Port 2222 # alt"), ["2222"]);
        assert_eq!(args("IdentityFile '~/.ssh/my key'"), ["~/.ssh/my key"]);
        assert_eq!(
            args(r#"IdentityFile "C:\Users\John Doe\key""#),
            [r"C:\Users\John Doe\key"]
        );
        assert_eq!(args(r"IdentityFile C:\Users\me\key"), [r"C:\Users\me\key"]);
        assert_eq!(args(r#"User "a\"b""#), ["a\"b"]);
        assert_eq!(args(r"User a\ b"), ["a b"]);
        assert_eq!(args(r"IdentityFile /tmp/a\'b"), ["/tmp/a'b"]);
        assert_eq!(args(r#"User a"b c"d"#), ["ab cd"]);
        // A `#` inside an argument is not a comment.
        assert_eq!(args("User a#b"), ["a#b"]);
        assert_eq!(args("User \"#admin\""), ["#admin"]);
        // One `=` may separate the keyword; a second one is the value's.
        assert_eq!(
            split_directive("Hostname=db.internal").unwrap().1,
            ["db.internal"]
        );
        assert_eq!(args("User = foo"), ["foo"]);
        assert_eq!(args("User==x"), ["=x"]);
        assert_eq!(args("Host a b\tc"), ["a", "b", "c"]);
        assert_eq!(
            args("LocalForward 127.0.0.1:80 h:80"),
            ["127.0.0.1:80", "h:80"]
        );
        // Nothing to read.
        assert!(split_directive("  # a comment").is_none());
        assert!(split_directive("").is_none());
        assert!(split_directive("User # nothing").is_none());
    }

    /// Whatever `quote_value` writes, ssh — and so our own reader — reads
    /// back as the original value.
    #[test]
    fn quoted_values_read_back_as_written() {
        for value in [
            "plain",
            "John Doe",
            "/tmp/OBrien's/key",
            "#admin",
            "=odd",
            "a#b",
            r"C:\Users\John Doe\.ssh\id_ed25519",
            r"C:\Users\me\.ssh\key",
            r"\\server\share\key",
            r"C:\dir with space\",
            r"O\'Brien",
            "say \"hi\"",
            "",
        ] {
            let line = format!("User {}", quote_value(value));
            assert_eq!(args(&line), [value], "{line}");
        }
        // Values that need nothing are left exactly as they were.
        assert_eq!(
            quote_value(r"C:\Users\me\.ssh\key"),
            r"C:\Users\me\.ssh\key"
        );
        assert_eq!(quote_value("a#b"), "a#b");
        assert_eq!(quote_value("/tmp/OBrien's/key"), "\"/tmp/OBrien's/key\"");
        assert_eq!(quote_value("#admin"), "\"#admin\"");
    }

    fn profile(host: &str, user: &str, port: u16) -> crate::model::Profile {
        crate::model::Profile {
            id: "id".into(),
            name: "n".into(),
            host: host.into(),
            port,
            username: user.into(),
            auth: crate::model::AuthMethod::Password,
            key_path: None,
            tunnels: Vec::new(),
            last_connected: None,
            color: None,
            key_installed: false,
            from_config: false,
            config_alias: None,
            customized: true,
            group: None,
            added_by: None,
        }
    }

    /// Found in review: the new block was appended below `Host *`, whose
    /// User then won (`ssh -G myalias` said `user fallback`). It now goes
    /// above the first wildcard, with that block's comment left on it.
    #[test]
    fn a_new_host_goes_above_the_catch_all() {
        let dir = tmpdir("append-wild");
        let original =
            "Host old\n    HostName old.example\n\n# defaults\nHost *\n    User fallback\n";
        write(&dir, "config", original);

        append_host(&dir, "myalias", &profile("10.0.0.7", "deploy", 2222), false).unwrap();

        let text = fs::read_to_string(dir.join("config")).unwrap();
        assert_eq!(
            text,
            "Host old\n    HostName old.example\n\n\
             # Added by easySSH\nHost myalias\n    HostName 10.0.0.7\n    User deploy\n    Port 2222\n\n\
             # defaults\nHost *\n    User fallback\n"
        );
        let hosts = parse_config(&dir.join("config")).unwrap();
        let mine = hosts.iter().find(|h| h.alias == "myalias").unwrap();
        assert_eq!(mine.user.as_deref(), Some("deploy"));
        assert_eq!(mine.port, 2222);
    }

    #[test]
    fn a_new_host_goes_above_a_match_block_and_otherwise_at_the_end() {
        let dir = tmpdir("append-match");
        write(&dir, "config", "Host a\nMatch host *.corp\n    User corp\n");
        append_host(&dir, "b", &profile("b.example", "me", 22), false).unwrap();
        let text = fs::read_to_string(dir.join("config")).unwrap();
        assert!(
            text.find("Host b").unwrap() < text.find("Match").unwrap(),
            "{text}"
        );

        // No catch-all: appended, the existing bytes untouched — even
        // without a final newline, and not valid UTF-8.
        let dir = tmpdir("append-end");
        let original: &[u8] = b"# caf\xe9\nHost a\n    User x";
        fs::write(dir.join("config"), original).unwrap();
        let block = append_host(&dir, "b", &profile("b.example", "me", 22), false).unwrap();
        let after = fs::read(dir.join("config")).unwrap();
        assert!(after.starts_with(original));
        assert!(after.ends_with(format!("\n\n{block}").as_bytes()));
    }

    #[cfg(unix)]
    #[test]
    fn a_new_host_is_written_through_a_symlinked_config() {
        let dir = tmpdir("append-link");
        let real = write(&dir, "real_config", "Host a\n");
        std::os::unix::fs::symlink(&real, dir.join("config")).unwrap();
        append_host(&dir, "b", &profile("b.example", "me", 22), false).unwrap();
        assert!(fs::symlink_metadata(dir.join("config"))
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(fs::read_to_string(&real).unwrap().contains("Host b"));
    }

    #[test]
    fn an_alias_ssh_would_misread_is_refused() {
        let dir = tmpdir("append-bad-alias");
        for alias in ["o'brien", "#x", "web*", "!web", "a\"b"] {
            assert!(
                append_host(&dir, alias, &profile("h", "u", 22), false).is_err(),
                "{alias}"
            );
        }
        assert!(!dir.join("config").exists());
    }

    #[test]
    fn follows_include_globs_without_looping() {
        let dir = tmpdir("include");
        fs::create_dir_all(dir.join("conf.d")).unwrap();
        write(
            &dir,
            "config",
            "Include conf.d/*.conf\nInclude config\n\nHost main\n  HostName main.example\n",
        );
        write(
            &dir.join("conf.d"),
            "a.conf",
            "Host alpha\n  HostName alpha.example\n",
        );
        write(
            &dir.join("conf.d"),
            "b.conf",
            "Host beta\n  HostName beta.example\n",
        );
        write(
            &dir.join("conf.d"),
            "skip.txt",
            "Host ignored\n  HostName no.example\n",
        );

        let hosts = parse_config(&dir.join("config")).unwrap();
        let aliases: Vec<_> = hosts.iter().map(|h| h.alias.as_str()).collect();

        assert!(aliases.contains(&"alpha"));
        assert!(aliases.contains(&"beta"));
        assert!(aliases.contains(&"main"));
        // Only *.conf matched the glob.
        assert!(!aliases.contains(&"ignored"));
    }

    #[test]
    fn match_block_does_not_leak_into_the_previous_host() {
        let dir = tmpdir("match");
        let cfg = write(
            &dir,
            "config",
            "\
Host web
    HostName web.example
Match host nothing
    User sneaky
",
        );
        let hosts = parse_config(&cfg).unwrap();
        let web = hosts.iter().find(|h| h.alias == "web").unwrap();
        assert_eq!(web.user, None);
    }

    #[test]
    fn glob_matches_stars_and_question_marks() {
        assert!(glob_match("*.conf", "a.conf"));
        assert!(!glob_match("*.conf", "a.txt"));
        assert!(glob_match("id_?", "id_a"));
        assert!(!glob_match("id_?", "id_ab"));
        assert!(glob_match("*", "anything"));
    }
}
