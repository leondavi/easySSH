//! Deciding what `known_hosts` says about the key a server presents.
//!
//! easySSH used russh's `check_known_hosts_path` for this. A second review
//! found it treats several pinned hosts as never seen before, and easySSH
//! trusts a never-seen host on first use, so each gap let a changed key in:
//!
//! * a host recorded under one key type that presents another (an ed25519
//!   pin, and a man in the middle offering RSA) read as unknown;
//! * wildcard and negated patterns (`*.corp.example.com`, `!bastion`) were
//!   not understood, so hosts pinned that way read as unknown;
//! * `@revoked` lines were read as a host called "@revoked", so a key the
//!   user revoked was learned and accepted;
//! * host names were compared case-sensitively, where ssh does not.
//!
//! This module reads the file the way OpenSSH does for those cases. It only
//! decides; recording a newly trusted key is still russh's
//! `learn_known_hosts_path`, which writes the usual format.

use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use ssh_key::PublicKey;

/// What `known_hosts` says about a presented key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pin {
    /// No line names this host: a first contact.
    Unpinned,
    /// A line for this host records exactly this key.
    Matches,
    /// Lines name this host, but none with this key, whatever its type.
    /// The case to refuse and show the user.
    Differs,
    /// The key is on an `@revoked` line. Never accepted, whatever else the
    /// file says.
    Revoked,
}

/// Look up `presented` for `host:port` in the known_hosts file at `path`.
/// A missing file pins nothing. Lines that cannot be read are skipped, as
/// ssh skips them.
pub fn pin_for(path: &Path, host: &str, port: u16, presented: &PublicKey) -> std::io::Result<Pin> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Pin::Unpinned),
        Err(e) => return Err(e),
    };
    Ok(pin_in(&text, host, port, presented))
}

/// Whether any plain line in the known_hosts file at `path` names
/// `host:port` — that is, whether connecting would be a first contact. For
/// the agent API, which leaves first contacts to the user.
pub fn is_pinned(path: &Path, host: &str, port: u16) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    text.lines()
        .filter_map(Line::parse)
        .any(|line| line.marker.is_none() && host_matches(line.hosts, host, port))
}

/// The key types the known_hosts file at `path` records for `host:port`, in
/// file order without repeats (`ssh-ed25519`, `ecdsa-sha2-nistp256`, ...).
/// Only plain lines count: a revoked key or a certificate authority says
/// nothing about which key the host itself was pinned with.
///
/// The connection asks for these key types first. A server offers one host
/// key per type and the client picks; left to russh's own order (ed25519
/// first), a host pinned only by its ECDSA key would present its ed25519 key
/// instead, which reads as a changed key and is refused. OpenSSH prefers
/// the recorded types for the same reason.
pub fn pinned_algorithms(path: &Path, host: &str, port: u16) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    pinned_algorithms_in(&text, host, port)
}

/// `pinned_algorithms` on the file's text.
pub fn pinned_algorithms_in(text: &str, host: &str, port: u16) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in text.lines().filter_map(Line::parse) {
        if line.marker.is_some() || !host_matches(line.hosts, host, port) {
            continue;
        }
        if !out.iter().any(|a| a == line.algorithm) {
            out.push(line.algorithm.to_string());
        }
    }
    out
}

/// `pin_for` on the file's text.
pub fn pin_in(text: &str, host: &str, port: u16, presented: &PublicKey) -> Pin {
    let mut matched = false;
    let mut differs = false;
    for raw in text.lines() {
        let Some(line) = Line::parse(raw) else {
            continue;
        };
        let Ok(key) = PublicKey::from_openssh(&format!("{} {}", line.algorithm, line.key)) else {
            continue;
        };
        let same = same_key(&key, presented);
        match line.marker {
            // ssh applies a revocation to the key wherever it appears.
            Some("@revoked") if same => return Pin::Revoked,
            // Certificate authorities vouch for certificates, which easySSH
            // refuses outright; they pin no plain key.
            Some(_) => continue,
            None => {}
        }
        if !host_matches(line.hosts, host, port) {
            continue;
        }
        if same {
            matched = true;
        } else {
            differs = true;
        }
    }
    if matched {
        Pin::Matches
    } else if differs {
        Pin::Differs
    } else {
        Pin::Unpinned
    }
}

/// The lines that pin `host:port` to a key, by exact name or hashed name,
/// as (1-based line number, key). Wildcard and negated patterns are left
/// out on purpose: they speak for other hosts too, so replacing one host's
/// key must never delete them. Marked lines (`@revoked`, `@cert-authority`)
/// are deliberate and never listed.
pub fn exact_pins(text: &str, host: &str, port: u16) -> Vec<(usize, PublicKey)> {
    let target = if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{port}", host.to_ascii_lowercase())
    };
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let Some(line) = Line::parse(raw) else {
            continue;
        };
        if line.marker.is_some() {
            continue;
        }
        let named = line.hosts.split(',').any(|p| {
            if p.starts_with("|1|") {
                hashed_matches(p, &target)
            } else {
                !p.contains(['*', '?', '!']) && p.to_ascii_lowercase() == target
            }
        });
        if !named {
            continue;
        }
        if let Ok(key) = PublicKey::from_openssh(&format!("{} {}", line.algorithm, line.key)) {
            out.push((index + 1, key));
        }
    }
    out
}

/// Keys compare by their public data; a comment is not part of the key.
fn same_key(a: &PublicKey, b: &PublicKey) -> bool {
    a.key_data() == b.key_data()
}

/// One known_hosts line, split into its fields.
struct Line<'a> {
    marker: Option<&'a str>,
    hosts: &'a str,
    algorithm: &'a str,
    key: &'a str,
}

impl<'a> Line<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            return None;
        }
        let mut fields = raw.split_whitespace().peekable();
        let marker = match fields.peek() {
            Some(first) if first.starts_with('@') => fields.next(),
            _ => None,
        };
        Some(Line {
            marker,
            hosts: fields.next()?,
            algorithm: fields.next()?,
            key: fields.next()?,
        })
    }
}

/// Whether a line's host field covers `host:port`, as ssh decides it: any
/// pattern may match, but a matching negated pattern (`!name`) rules the
/// line out. Names compare case-insensitively; a non-standard port is
/// written `[host]:port`.
pub fn host_matches(field: &str, host: &str, port: u16) -> bool {
    let target = if port == 22 {
        host.to_ascii_lowercase()
    } else {
        format!("[{}]:{port}", host.to_ascii_lowercase())
    };
    let mut any = false;
    for pattern in field.split(',') {
        let (negated, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern),
        };
        let hit = if pattern.starts_with("|1|") {
            hashed_matches(pattern, &target)
        } else {
            glob(&pattern.to_ascii_lowercase(), &target)
        };
        if hit && negated {
            return false;
        }
        any |= hit;
    }
    any
}

/// `|1|salt|hash`, as `HashKnownHosts yes` writes: HMAC-SHA1 of the name,
/// keyed with the salt, both base64.
fn hashed_matches(pattern: &str, target: &str) -> bool {
    let mut parts = pattern.split('|').skip(2);
    let (Some(salt), Some(hash)) = (parts.next(), parts.next()) else {
        return false;
    };
    let decode = |s: &str| data_encoding::BASE64.decode(s.as_bytes()).ok();
    let (Some(salt), Some(hash)) = (decode(salt), decode(hash)) else {
        return false;
    };
    let Ok(mac) = Hmac::<Sha1>::new_from_slice(&salt) else {
        return false;
    };
    mac.chain_update(target.as_bytes())
        .verify_slice(&hash)
        .is_ok()
}

/// ssh's host patterns: `*` for any run of characters, `?` for one.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    // Iterative matcher with one backtrack point for the last `*`, so a
    // pattern of many stars cannot take exponential time.
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PublicKey {
        let mut rng = rand::rng();
        ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone()
    }

    fn line(hosts: &str, k: &PublicKey) -> String {
        format!("{hosts} {}\n", k.to_openssh().unwrap())
    }

    #[test]
    fn an_exact_entry_matches_and_another_key_differs() {
        let (k, other) = (key(), key());
        let file = line("prod.example", &k);
        assert_eq!(pin_in(&file, "prod.example", 22, &k), Pin::Matches);
        assert_eq!(pin_in(&file, "prod.example", 22, &other), Pin::Differs);
        assert_eq!(pin_in(&file, "dev.example", 22, &other), Pin::Unpinned);
    }

    /// The downgrade the review described: pinned as ed25519, a man in the
    /// middle presents another key type. It must read as changed, not new.
    #[test]
    fn a_key_of_another_type_for_a_pinned_host_differs() {
        let pinned = key();
        // A real RSA public key (from `ssh-keygen -t rsa -b 1024`), so the
        // presented key is truly of another type.
        let presented = PublicKey::from_openssh(
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDBVDjVe8rX5V3M+nl1brGb2MfgcRXlzYxPq0MS7A4m8HG9du+EWVtU0goJdYc1Nm49CUFuTft8FeZua1cehhtBzSQWtSXka/spog6PSY8AheqJXW53ctBFZlCybv2d5l57fL4kr/C3LlPSFI0XYjySfoCN142pOV9NS6FoJhN+dw==",
        )
        .unwrap();
        assert_ne!(presented.algorithm(), pinned.algorithm());
        let file = line("prod.example", &pinned);
        assert_eq!(pin_in(&file, "prod.example", 22, &presented), Pin::Differs);
    }

    #[test]
    fn ports_brackets_and_case_follow_ssh() {
        let k = key();
        let file = line("[Prod.Example]:2222", &k);
        assert_eq!(pin_in(&file, "prod.example", 2222, &k), Pin::Matches);
        assert_eq!(pin_in(&file, "prod.example", 22, &k), Pin::Unpinned);
    }

    #[test]
    fn wildcards_and_negation_are_understood() {
        let (k, other) = (key(), key());
        let file = line("*.corp.example,!bastion.corp.example", &k);
        assert_eq!(pin_in(&file, "app.corp.example", 22, &other), Pin::Differs);
        assert_eq!(pin_in(&file, "app.corp.example", 22, &k), Pin::Matches);
        assert_eq!(
            pin_in(&file, "bastion.corp.example", 22, &other),
            Pin::Unpinned
        );
        assert!(host_matches("web-?.example", "web-1.example", 22));
        assert!(!host_matches("web-?.example", "web-10.example", 22));
    }

    #[test]
    fn a_revoked_key_is_refused_even_where_it_is_also_pinned() {
        let k = key();
        let file = format!(
            "@revoked * {}\n{}",
            k.to_openssh().unwrap(),
            line("prod.example", &k)
        );
        assert_eq!(pin_in(&file, "prod.example", 22, &k), Pin::Revoked);
        assert_eq!(pin_in(&file, "anything.else", 22, &k), Pin::Revoked);
    }

    #[test]
    fn a_cert_authority_line_pins_no_plain_key() {
        let k = key();
        let file = format!("@cert-authority *.example {}\n", k.to_openssh().unwrap());
        assert_eq!(pin_in(&file, "prod.example", 22, &k), Pin::Unpinned);
    }

    /// Computed with HMAC-SHA1 over "hashed.example", salt bytes 0..19.
    const HASHED: &str = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|fdLE3hXPaTAOXV+bPV77OkdsKnU=";

    #[test]
    fn hashed_entries_match_only_their_own_host() {
        let (k, other) = (key(), key());
        let file = line(HASHED, &k);
        assert_eq!(pin_in(&file, "hashed.example", 22, &k), Pin::Matches);
        assert_eq!(pin_in(&file, "hashed.example", 22, &other), Pin::Differs);
        assert_eq!(pin_in(&file, "other.example", 22, &other), Pin::Unpinned);
    }

    #[test]
    fn comments_blank_and_broken_lines_are_skipped() {
        let k = key();
        let file = format!(
            "# note\n\nprod.example ssh-ed25519 not-base64\n{}",
            line("prod.example", &k)
        );
        assert_eq!(pin_in(&file, "prod.example", 22, &k), Pin::Matches);
    }

    #[test]
    fn a_missing_file_pins_nothing() {
        let k = key();
        let path = std::env::temp_dir().join("easyssh-no-such-known-hosts");
        assert_eq!(
            pin_for(&path, "prod.example", 22, &k).unwrap(),
            Pin::Unpinned
        );
    }

    #[test]
    fn only_exact_and_hashed_lines_are_offered_for_replacement() {
        let k = key();
        let file = format!(
            "{}{}{}",
            line("*.example", &k),
            line("prod.example,other", &k),
            line(HASHED, &k)
        );
        let lines: Vec<usize> = exact_pins(&file, "prod.example", 22)
            .iter()
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(lines, [2], "the wildcard line speaks for other hosts too");
        let lines: Vec<usize> = exact_pins(&file, "hashed.example", 22)
            .iter()
            .map(|(n, _)| *n)
            .collect();
        assert_eq!(lines, [3]);
    }

    #[test]
    fn pinned_algorithms_lists_the_types_recorded_for_the_host() {
        let k = key();
        let file = format!(
            "prod.example ecdsa-sha2-nistp256 AAAA\n\
             other.example ssh-rsa AAAA\n\
             *.example ssh-rsa AAAA\n\
             [prod.example]:2222 ssh-dss AAAA\n\
             @revoked prod.example ssh-ed25519 AAAA\n\
             @cert-authority prod.example ssh-ed25519 AAAA\n\
             prod.example ecdsa-sha2-nistp256 BBBB\n\
             {}",
            line(HASHED, &k)
        );
        assert_eq!(
            pinned_algorithms_in(&file, "prod.example", 22),
            ["ecdsa-sha2-nistp256", "ssh-rsa"],
            "markers and other ports say nothing about the host's own key"
        );
        // The wildcard line covers this host too.
        assert_eq!(
            pinned_algorithms_in(&file, "hashed.example", 22),
            ["ssh-rsa", "ssh-ed25519"]
        );
        assert_eq!(
            pinned_algorithms_in(&file, "prod.example", 2222),
            ["ssh-dss"]
        );
        assert!(pinned_algorithms_in(&file, "elsewhere.test", 22).is_empty());
        let missing = std::env::temp_dir().join("easyssh-no-such-known-hosts-algs");
        assert!(pinned_algorithms(&missing, "prod.example", 22).is_empty());
    }

    #[test]
    fn many_stars_do_not_blow_up() {
        let pattern = "*".repeat(64) + "x";
        assert!(!glob(&pattern, &"a".repeat(200)));
    }
}
