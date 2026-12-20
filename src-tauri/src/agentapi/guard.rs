//! What the agent API refuses, and the checks behind it.
//!
//! Two kinds of rule live here. Some are boundaries: an agent cannot read or
//! send anything out of a `.ssh` folder (or a folder holding one), cannot
//! write into one, and cannot use a key file that is not one of the user's
//! listed keys. Others are guard rails — the `run` check below is a pattern
//! match on the command text, there to stop an honest mistake (an agent
//! "cleaning up" authorized_keys), not a determined attacker who can always
//! encode a command. The help text says so.

use std::path::{Component, Path, PathBuf};

/// Expand a leading `~` and insist on an absolute path. Agents work in their
/// own directory, so a relative path would mean something different to them
/// than to easySSH.
pub fn local_path(raw: &str) -> Result<PathBuf, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("give a path on this computer".into());
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err("the path contains control characters".into());
    }
    let path = if raw == "~" {
        dirs::home_dir().ok_or("no home folder")?
    } else if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        dirs::home_dir().ok_or("no home folder")?.join(rest)
    } else {
        PathBuf::from(raw)
    };
    if !path.is_absolute() {
        return Err(format!(
            "{raw:?} is not an absolute path; give the full path (or start it with ~/)"
        ));
    }
    Ok(path)
}

/// Folders an agent may not read from, send, share, or write into: every
/// `.ssh` folder easySSH knows, the folder holding the API's own key, and a
/// few other well-known homes of credentials.
pub fn protected_dirs(ssh_dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![ssh_dir.to_path_buf()];
    if let Some(home) = dirs::home_dir() {
        for rel in [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config/gcloud",
            "Library/Keychains",
        ] {
            out.push(home.join(rel));
        }
    }
    if let Ok(app) = crate::store::app_dir() {
        out.push(app);
    }
    out
}

/// A path resolved as far as it exists: links and `..` in the part that is on
/// disk are resolved, the rest is appended as written (refusing `..`).
fn resolve(path: &Path) -> Result<PathBuf, String> {
    let mut existing = path.to_path_buf();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = std::fs::canonicalize(&existing) {
            let mut out = c;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return Ok(out);
        }
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => break,
        }
    }
    if path.components().any(|c| c == Component::ParentDir) {
        return Err("the path may not contain '..'".into());
    }
    Ok(path.to_path_buf())
}

/// Path comparison that ignores case where the file system usually does.
fn key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    let s = s.trim_end_matches('/').to_string();
    if cfg!(any(windows, target_os = "macos")) {
        s.to_lowercase()
    } else {
        s
    }
}

fn inside(child: &str, parent: &str) -> bool {
    child == parent || child.starts_with(&format!("{parent}/"))
}

/// For something an agent wants sent to a server or shared by link: refused
/// when it is inside a protected folder *or contains one* — sending `~` would
/// carry `~/.ssh` along with it.
pub fn readable(path: &Path, protected: &[PathBuf]) -> Result<PathBuf, String> {
    let real = resolve(path)?;
    let k = key(&real);
    for p in protected {
        let pk = key(&resolve(p).unwrap_or_else(|_| p.clone()));
        if inside(&k, &pk) || inside(&pk, &k) {
            return Err(format!(
                "{} is, or holds, {} — keys and credentials never leave this computer through an agent",
                path.display(),
                p.display()
            ));
        }
    }
    if real
        .components()
        .any(|c| matches!(c, Component::Normal(n) if n == ".ssh"))
    {
        return Err(format!("{} is inside a .ssh folder", path.display()));
    }
    Ok(real)
}

/// For a folder an agent wants to save into: refused when it is inside a
/// protected folder. Saving into home itself is fine.
pub fn writable(dir: &Path, protected: &[PathBuf]) -> Result<PathBuf, String> {
    let real = resolve(dir)?;
    let k = key(&real);
    for p in protected {
        let pk = key(&resolve(p).unwrap_or_else(|_| p.clone()));
        if inside(&k, &pk) {
            return Err(format!(
                "{} is inside {} — agents can't write there",
                dir.display(),
                p.display()
            ));
        }
    }
    if real
        .components()
        .any(|c| matches!(c, Component::Normal(n) if n == ".ssh"))
    {
        return Err(format!("{} is inside a .ssh folder", dir.display()));
    }
    Ok(real)
}

/// Whether a remote path names a `.ssh` folder or something in one.
pub fn remote_touches_ssh(path: &str) -> bool {
    path.split('/').any(|part| part == ".ssh")
}

/// Whether a command an agent wants to run could lock the user out or change
/// who can log in. A guard rail against mistakes, not a security boundary.
pub fn risky_command(command: &str) -> Option<&'static str> {
    let c = command.to_ascii_lowercase();
    let words: Vec<&str> = c
        .split(|ch: char| ch.is_whitespace() || ";|&()`".contains(ch))
        .filter(|w| !w.is_empty())
        .collect();
    let has_word = |w: &str| words.contains(&w);

    const SENSITIVE: &[&str] = &[
        "authorized_keys",
        ".ssh/",
        "/.ssh",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "ssh_host_",
        "sshd_config",
    ];
    const WRITERS: &[&str] = &[
        "rm",
        "shred",
        "unlink",
        "truncate",
        "mv",
        "cp",
        "dd",
        "tee",
        "chmod",
        "chown",
        "chattr",
        "ssh-keygen",
        "install",
        "ln",
        "rsync",
        "scp",
    ];
    let touches = SENSITIVE.iter().any(|s| c.contains(s));
    let writes = WRITERS.iter().any(|w| has_word(w))
        || c.contains('>')
        || c.contains("sed -i")
        || c.contains("perl -i")
        || c.contains("-delete")
        || c.contains("--in-place");
    if touches && writes {
        return Some(
            "that command would change SSH keys, authorized_keys or the SSH server's settings",
        );
    }

    // `rm -r` aimed at home or the root.
    if has_word("rm") && (c.contains(" -r") || c.contains(" -f") || c.contains(" --rec")) {
        let targets = [
            "~", "~/", "$home", "${home}", "/", "/*", "~/*", "$home/", "$home/*",
        ];
        if words.iter().any(|w| targets.contains(w)) {
            return Some("that command would delete a home folder or the whole disk");
        }
    }
    // Stopping or removing the SSH server cuts off every way back in.
    let ssh_service = words.iter().any(|w| {
        matches!(
            *w,
            "ssh" | "sshd" | "ssh.service" | "sshd.service" | "openssh-server"
        )
    });
    if ssh_service
        && ["stop", "disable", "mask", "remove", "purge", "erase"]
            .iter()
            .any(|w| has_word(w))
    {
        return Some("that command would stop or remove the SSH server");
    }
    if has_word("passwd") || has_word("usermod") || has_word("userdel") || has_word("deluser") {
        return Some("that command changes user accounts or passwords");
    }
    None
}

/// The ssh alias a connection an agent creates answers to: `agent-` and its
/// name, with nothing but letters, digits, `-` and `_`.
///
/// The alias goes into ez_config, which the user's ssh config includes
/// first, so whatever name it takes wins for the whole machine. A fixed,
/// dot-free `agent-` prefix can never be `github.com`, a host reached through
/// a wildcard `Host prod-*` block, or a short name DNS would complete — and
/// it stays the same when the agent later changes the host or the name.
pub fn agent_alias(name: &str) -> String {
    let slug: String = name
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    let slug: String = slug.chars().take(48).collect();
    if slug.is_empty() {
        "agent-connection".into()
    } else {
        format!("agent-{slug}")
    }
}

/// Most entries a scan for credentials walks before giving up.
const SCAN_MAX_ENTRIES: usize = 200_000;

/// For something an agent wants to send or share: refuse it when anything
/// inside is a `.ssh` folder or looks like a private key, wherever it sits —
/// a backup of an old home folder carries one, as can a project. Links are
/// not followed (they travel as links), except the item itself.
pub fn scan_tree(root: &Path) -> Result<(), String> {
    let mut stack = vec![(root.to_path_buf(), true)];
    let mut seen = 0usize;
    while let Some((p, is_root)) = stack.pop() {
        seen += 1;
        if seen > SCAN_MAX_ENTRIES {
            return Err(format!(
                "{} holds more than {SCAN_MAX_ENTRIES} entries, too many to check for keys",
                root.display()
            ));
        }
        let meta = if is_root {
            std::fs::metadata(&p)
        } else {
            std::fs::symlink_metadata(&p)
        };
        let Ok(meta) = meta else { continue };
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name == ".ssh" {
            return Err(format!(
                "{} contains a .ssh folder ({})",
                root.display(),
                p.display()
            ));
        }
        if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| (e.path(), false)));
            }
        } else if meta.is_file() && meta.len() < 32 * 1024 && looks_like_private_key(&p) {
            return Err(format!(
                "{} is, or contains, a private key ({})",
                root.display(),
                p.display()
            ));
        }
    }
    Ok(())
}

/// Whether a small file starts like a private key, in any of the formats
/// easySSH reads.
fn looks_like_private_key(path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 128];
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let n = f.read(&mut head).unwrap_or(0);
    let text = String::from_utf8_lossy(&head[..n]);
    text.contains("PRIVATE KEY-----") || text.starts_with("PuTTY-User-Key-File")
}

/// Whether a remote path an agent gave climbs with `..`. Refused, because
/// `~/..` would unpack beside — and merge into — other people's home folders,
/// out of reach of the `.ssh` check.
pub fn remote_climbs(path: &str) -> bool {
    path.split('/').any(|part| part == "..")
}

/// An agent's name for itself, as sent in `X-Agent-Name`: one short line of
/// printable text, or a generic label. Only ever shown as text.
pub fn agent_label(raw: Option<&str>) -> String {
    let cleaned: String = raw
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        "An agent".into()
    } else {
        cleaned.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_that_touch_keys_or_lock_you_out_are_refused() {
        for bad in [
            "echo 'ssh-ed25519 AAA' >> ~/.ssh/authorized_keys",
            "rm ~/.ssh/id_ed25519",
            "sed -i 's/yes/no/' /etc/ssh/sshd_config",
            "rm -rf ~",
            "rm -rf /",
            "sudo systemctl stop sshd",
            "systemctl disable ssh",
            "cat key.pub | tee -a .ssh/authorized_keys",
            "truncate -s0 /home/u/.ssh/authorized_keys",
            "sudo passwd root",
        ] {
            assert!(risky_command(bad).is_some(), "should refuse: {bad}");
        }
        for fine in [
            "cat ~/.ssh/authorized_keys",
            "ls -la ~/.ssh",
            "ls -la /",
            "df -h",
            "systemctl status sshd",
            "rm -rf ./build",
            "grep -r TODO src",
            "echo hi > /tmp/x",
        ] {
            assert!(risky_command(fine).is_none(), "should allow: {fine}");
        }
    }

    #[test]
    fn agent_aliases_can_never_be_a_real_host_name() {
        assert_eq!(agent_alias("github.com"), "agent-github-com");
        assert_eq!(agent_alias("Prod DB"), "agent-prod-db");
        assert_eq!(agent_alias("..."), "agent-connection");
        assert!(!agent_alias("a.b.c").contains('.'));
    }

    #[test]
    fn keys_and_ssh_folders_anywhere_inside_are_found() {
        let root = std::env::temp_dir().join(format!("easyssh-scan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("backup/old-home/.SSH")).unwrap();
        std::fs::create_dir_all(root.join("project/src")).unwrap();
        std::fs::write(root.join("project/src/main.rs"), "fn main() {}").unwrap();
        assert!(scan_tree(&root.join("backup")).is_err(), ".ssh in any case");
        assert!(scan_tree(&root.join("project")).is_ok());
        std::fs::write(
            root.join("project/deploy.pem"),
            "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n",
        )
        .unwrap();
        assert!(
            scan_tree(&root.join("project")).is_err(),
            "a key by its content"
        );
        assert!(remote_climbs("~/../u"));
        assert!(!remote_climbs("~/a..b"));
    }

    #[test]
    fn agent_labels_are_one_short_line() {
        assert_eq!(agent_label(None), "An agent");
        assert_eq!(agent_label(Some("Claude\nCode")), "ClaudeCode");
        assert_eq!(agent_label(Some(&"x".repeat(100))).len(), 40);
        // Markup is kept as text; the window only ever sets it as text.
        assert_eq!(
            agent_label(Some("<img src=x onerror=1>")),
            "<img src=x onerror=1>"
        );
    }

    #[cfg(unix)]
    #[test]
    fn credential_folders_and_their_parents_cannot_be_sent() {
        let root = std::env::temp_dir().join(format!("easyssh-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let ssh = root.join("home/.ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::create_dir_all(root.join("home/project")).unwrap();
        std::os::unix::fs::symlink(&ssh, root.join("home/project/link")).unwrap();
        let protected = vec![ssh.clone()];

        assert!(readable(&ssh.join("id_rsa"), &protected).is_err());
        assert!(
            readable(&root.join("home"), &protected).is_err(),
            "home holds .ssh"
        );
        assert!(
            readable(&root.join("home/project/link"), &protected).is_err(),
            "through a link"
        );
        assert!(readable(&root.join("home/project"), &protected).is_ok());

        assert!(writable(&ssh, &protected).is_err());
        assert!(writable(&root.join("home"), &protected).is_ok());
        assert!(writable(&root.join("home/project/link/sub"), &protected).is_err());
        assert!(remote_touches_ssh("~/.ssh/authorized_keys"));
        assert!(!remote_touches_ssh("~/sshfiles"));
    }

    #[test]
    fn local_paths_must_be_absolute() {
        assert!(local_path("relative/file").is_err());
        assert!(local_path("~/x").unwrap().is_absolute());
        assert!(local_path("").is_err());
    }
}
