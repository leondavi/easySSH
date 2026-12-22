//! Tests for the managed config file and its sidecar.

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
        group: None,
        added_by: None,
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
    save(&dir, std::slice::from_ref(&p), &SidebarLayout::default()).unwrap();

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
    assert!(has_include(&String::from_utf8_lossy(&after)));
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
    assert!(has_include(&fs::read_to_string(&real).unwrap()));
}

#[test]
fn an_unreadable_sidecar_is_kept_as_a_backup() {
    let dir = tmpdir("badmeta");
    fs::write(meta_path_for(&dir), "{ not json").unwrap();
    assert!(sidecar::load(&dir).0.is_empty());
    let backup = PathBuf::from(format!("{}.bak", meta_path_for(&dir).display()));
    assert_eq!(fs::read_to_string(backup).unwrap(), "{ not json");
}

/// Sorting the hosts from your own ssh config is not a reason for easySSH
/// to create ez_config, or to add an Include line to your config.
#[test]
fn a_layout_alone_touches_neither_ez_config_nor_the_users_config() {
    let dir = tmpdir("layout-only");
    let layout = SidebarLayout {
        sort: crate::model::SortMode::Name,
        order: vec!["cfg-a".into()],
        ..Default::default()
    };
    save(&dir, &[], &layout).unwrap();

    assert!(!path_for(&dir).exists(), "ez_config was created");
    assert!(
        !dir.join("config").exists(),
        "the user's config was touched"
    );
    assert_eq!(load_layout(&dir), layout);
}

/// Once ez_config exists the layout is saved with it, and loading the
/// connections is unaffected by the layout entry.
#[test]
fn the_layout_is_saved_beside_the_connections() {
    let dir = tmpdir("layout-with");
    let layout = SidebarLayout {
        sort: crate::model::SortMode::Recent,
        order: vec!["x".into()],
        ..Default::default()
    };
    let p = profile("serv", "10.0.0.4");
    save(&dir, std::slice::from_ref(&p), &layout).unwrap();
    assert_eq!(load_layout(&dir), layout);
    let back = load(&dir);
    assert_eq!(back.len(), 1);
    assert_eq!(back[0].id, p.id);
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
    p.group = Some("cells prod".into());

    save(&dir, std::slice::from_ref(&p), &SidebarLayout::default()).unwrap();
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
    // The group lives in the sidecar only.
    assert_eq!(got.group.as_deref(), Some("cells prod"));
}

#[test]
fn the_managed_file_is_real_ssh_config() {
    let dir = tmpdir("syntax");
    let mut p = profile("serv", "10.0.0.4");
    p.tunnels.push(tunnel(4000, 4000));
    save(&dir, &[p], &SidebarLayout::default()).unwrap();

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

/// Groups are easySSH's own idea. Writing one into `ez_config`, even as
/// a comment, would put app state in a file ssh reads, so it stays in the
/// sidecar, and an older sidecar without groups still loads.
#[test]
fn a_group_stays_out_of_the_ssh_config() {
    let dir = tmpdir("group");
    let mut p = profile("serv", "10.0.0.4");
    p.group = Some("staging".into());
    save(&dir, &[p], &SidebarLayout::default()).unwrap();

    let text = fs::read_to_string(path_for(&dir)).unwrap();
    assert!(!text.contains("staging"), "{text}");
    let meta = fs::read_to_string(meta_path_for(&dir)).unwrap();
    assert!(meta.contains("\"group\": \"staging\""), "{meta}");

    // As written by 1.6.7 and earlier: no group key at all.
    fs::write(
        meta_path_for(&dir),
        meta.replace(",\n    \"group\": \"staging\"", ""),
    )
    .unwrap();
    let back = load(&dir);
    assert_eq!(back[0].name, "serv");
    assert_eq!(back[0].group, None);
}

#[test]
fn the_users_config_gains_one_include_and_keeps_its_content() {
    let dir = tmpdir("include");
    fs::write(dir.join("config"), "Host mine\n    HostName example.com\n").unwrap();

    save(&dir, &[profile("a", "1.1.1.1")], &SidebarLayout::default()).unwrap();
    save(
        &dir,
        &[profile("a", "1.1.1.1"), profile("b", "2.2.2.2")],
        &SidebarLayout::default(),
    )
    .unwrap();

    let text = fs::read_to_string(dir.join("config")).unwrap();
    assert_eq!(
        text.lines().filter(|l| is_include_line(l)).count(),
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
        &SidebarLayout::default(),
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
    save(
        &dir,
        &[profile("serv", "1.1.1.1")],
        &SidebarLayout::default(),
    )
    .unwrap();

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
    save(
        &dir,
        &[profile("serv", "1.1.1.1")],
        &SidebarLayout::default(),
    )
    .unwrap();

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
    save(
        &dir,
        &[profile("owned", "1.1.1.1"), derived],
        &SidebarLayout::default(),
    )
    .unwrap();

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

    save(&dir, &[p], &SidebarLayout::default()).unwrap();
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
    let args = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
    assert!(parse_forward(&args("127.0.0.1:4200 http://localhost:4200/access:4200")).is_none());
    assert_eq!(
        parse_forward(&args("127.0.0.1:4200 localhost:4200")),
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
    save(&dir, &[bad_key, bad_host], &SidebarLayout::default()).unwrap();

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
    save(
        &dir,
        &[profile("work", "10.0.0.4")],
        &SidebarLayout::default(),
    )
    .unwrap();
    let text = fs::read_to_string(path_for(&dir)).unwrap();
    assert!(text.contains("Host work-2\n"), "{text}");

    // A host adopted from that config keeps answering to its alias.
    let mut adopted = profile("work", "10.9.9.9");
    adopted.config_alias = Some("work".into());
    save(&dir, &[adopted], &SidebarLayout::default()).unwrap();
    let text = fs::read_to_string(path_for(&dir)).unwrap();
    assert!(text.contains("Host work\n"), "{text}");
}

/// An `Include` line naming ez_config, relative or in full.
fn is_include_line(line: &str) -> bool {
    line.starts_with("Include ") && line.trim_end().trim_matches('"').ends_with("ez_config")
}

fn has_include(text: &str) -> bool {
    text.lines().any(is_include_line)
}

/// Found in review: ssh resolves a relative Include against ~/.ssh, so in
/// any other folder the line must name that folder's own ez_config.
#[test]
fn an_added_folder_includes_its_own_ez_config_by_full_path() {
    let dir = tmpdir("abs-include");
    fs::write(dir.join("config"), "Host mine\n    HostName example.com\n").unwrap();
    save(&dir, &[profile("a", "1.1.1.1")], &SidebarLayout::default()).unwrap();
    let text = fs::read_to_string(dir.join("config")).unwrap();
    let want = super::plain_path(&fs::canonicalize(&dir).unwrap().join("ez_config"));
    assert!(
        text.lines()
            .any(|l| l.trim_matches('"') == format!("Include {want}")
                || l == format!("Include \"{want}\"")),
        "{text}"
    );
    assert!(
        !text.lines().any(|l| l.trim() == "Include ez_config"),
        "{text}"
    );
}

/// The relative line an earlier version wrote in such a folder is pointed
/// at the folder's own file, not left beside a second Include.
#[test]
fn an_old_relative_include_in_an_added_folder_is_corrected() {
    let dir = tmpdir("fix-include");
    fs::write(
        dir.join("config"),
        "# easySSH keeps its own connections in ez_config, beside this file.\nInclude ez_config\n\nHost mine\n",
    )
    .unwrap();
    ensure_include(&dir).unwrap();
    let text = fs::read_to_string(dir.join("config")).unwrap();
    assert_eq!(
        text.lines().filter(|l| is_include_line(l)).count(),
        1,
        "{text}"
    );
    assert!(
        !text.lines().any(|l| l.trim() == "Include ez_config"),
        "{text}"
    );
    assert!(text.contains("Host mine"));
}

/// Found in review: sorting chmod-ed the folder to 0700 on every save.
#[cfg(unix)]
#[test]
fn saving_leaves_an_existing_folders_permissions_alone() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("perms");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    let layout = SidebarLayout {
        sort: crate::model::SortMode::Name,
        order: Vec::new(),
        ..Default::default()
    };
    save(&dir, &[], &layout).unwrap();
    let mode = fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o750, "got {mode:o}");
}

/// Found in review: an ez_config that exists but cannot be read loaded as
/// empty, and the next save wrote the empty list over it.
#[cfg(unix)]
#[test]
fn an_unreadable_ez_config_is_never_overwritten() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmpdir("unreadable");
    save(
        &dir,
        &[profile("keep", "1.1.1.1")],
        &SidebarLayout::default(),
    )
    .unwrap();
    let before = fs::read_to_string(path_for(&dir)).unwrap();
    fs::set_permissions(path_for(&dir), fs::Permissions::from_mode(0o000)).unwrap();
    // Running as root reads anything; the guard cannot be observed then.
    if fs::File::open(path_for(&dir)).is_ok() {
        return;
    }
    let err = save(&dir, &[], &SidebarLayout::default()).unwrap_err();
    assert!(err.to_string().contains("cannot be read"), "{err}");
    fs::set_permissions(path_for(&dir), fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(fs::read_to_string(path_for(&dir)).unwrap(), before);
}

/// A host from the ssh config is grouped in the layout, without a Host
/// block of its own; once adopted, its group moves onto its entry.
#[test]
fn a_config_hosts_group_lives_in_the_layout_until_it_is_adopted() {
    let dir = tmpdir("cfg-group");
    let mut layout = SidebarLayout::default();
    layout.config_groups.insert("cfg-1".into(), "prod".into());
    let mut host = profile("web", "10.0.0.9");
    host.id = "cfg-1".into();
    host.from_config = true;

    save(&dir, std::slice::from_ref(&host), &layout).unwrap();
    assert!(!path_for(&dir).exists(), "no Host block for a config host");
    assert_eq!(load_layout(&dir).config_groups["cfg-1"], "prod");

    host.from_config = false; // adopted by an edit
    save(&dir, std::slice::from_ref(&host), &layout).unwrap();
    assert_eq!(load(&dir)[0].group.as_deref(), Some("prod"));
    assert!(load_layout(&dir).config_groups.is_empty());
}

/// Found in review: only whitespace was quoted, so a key path with a `'`
/// or a user name starting with `#` made ssh refuse ez_config ("invalid
/// quotes", "Missing argument") and with it every config including it.
#[test]
fn quotes_and_a_leading_hash_are_quoted_and_read_back() {
    let dir = tmpdir("quote-chars");
    let mut p = profile("work", "10.0.0.5");
    p.username = "#admin".into();
    p.key_path = Some("/tmp/OBrien's/key".into());
    save(&dir, std::slice::from_ref(&p), &SidebarLayout::default()).unwrap();

    let text = fs::read_to_string(path_for(&dir)).unwrap();
    assert!(text.contains("User \"#admin\"\n"), "{text}");
    assert!(
        text.contains("IdentityFile \"/tmp/OBrien's/key\"\n"),
        "{text}"
    );

    let back = load(&dir);
    assert_eq!(back[0].username, "#admin");
    assert_eq!(back[0].key_path, p.key_path);
}

/// A hand edit is read as ssh reads it: a trailing comment is not part of
/// the value, and single quotes group like double ones.
#[test]
fn hand_edits_with_comments_and_single_quotes_read_as_ssh_reads_them() {
    let dir = tmpdir("hand-comments");
    fs::write(
        path_for(&dir),
        "Host web # prod box\n\
         \x20   HostName 10.0.0.5 # staging\n\
         \x20   Port 2222 # alt\n\
         \x20   User 'John Doe'\n\
         \x20   IdentityFile '~/.ssh/my key'\n\
         \x20   LocalForward 127.0.0.1:8080 localhost:80 # web ui\n",
    )
    .unwrap();
    let back = load(&dir);
    assert_eq!(back.len(), 1);
    let web = &back[0];
    assert_eq!(web.name, "web");
    assert_eq!(web.host, "10.0.0.5");
    assert_eq!(web.port, 2222);
    assert_eq!(web.username, "John Doe");
    assert_eq!(web.key_path.as_deref(), Some("~/.ssh/my key"));
    assert_eq!(web.tunnels.len(), 1);
    assert_eq!(web.tunnels[0].remote_port, 80);
}

/// An ordinary save, loaded and saved again, writes the same bytes.
#[test]
fn a_normal_file_round_trips_unchanged() {
    let dir = tmpdir("round-trip");
    let mut a = profile("alpha", "10.0.0.1");
    a.port = 2200;
    a.tunnels = vec![tunnel(8080, 80)];
    let mut b = profile("beta", "beta.example");
    b.auth = AuthMethod::Password;
    b.key_path = None;
    save(&dir, &[a, b], &SidebarLayout::default()).unwrap();
    let first = fs::read(path_for(&dir)).unwrap();
    let config_first = fs::read(dir.join("config")).unwrap();

    save(&dir, &load(&dir), &SidebarLayout::default()).unwrap();
    assert_eq!(fs::read(path_for(&dir)).unwrap(), first);
    assert_eq!(fs::read(dir.join("config")).unwrap(), config_first);
}

/// Found in review: correcting an old relative Include rebuilt the whole
/// config from lossy text (destroying bytes in other encodings) and
/// replaced the first *substring* match, which could sit inside an earlier
/// line such as `#Include ez_config_old`.
#[test]
fn correcting_an_old_include_changes_only_that_line() {
    let dir = tmpdir("fix-include-bytes");
    let before: &[u8] =
        b"# caf\xe9\n#Include ez_config_old\r\nInclude ez_config\r\n\r\nHost mine\r\n";
    fs::write(dir.join("config"), before).unwrap();

    ensure_include(&dir).unwrap();

    let after = fs::read(dir.join("config")).unwrap();
    let want = format!(
        "Include {}\r\n",
        quote_value(
            &fs::canonicalize(&dir)
                .unwrap()
                .join("ez_config")
                .display()
                .to_string()
        )
    );
    let mut expected = b"# caf\xe9\n#Include ez_config_old\r\n".to_vec();
    expected.extend_from_slice(want.as_bytes());
    expected.extend_from_slice(b"\r\nHost mine\r\n");
    assert_eq!(after, expected, "{}", String::from_utf8_lossy(&after));

    // And it is now recognised: a second call changes nothing.
    ensure_include(&dir).unwrap();
    assert_eq!(fs::read(dir.join("config")).unwrap(), expected);
}

/// A folder whose path holds a space gets a quoted Include line, and that
/// line is recognised on the next save rather than added again each time.
#[test]
fn a_quoted_include_line_is_recognised() {
    let dir = tmpdir("include space");
    save(&dir, &[profile("a", "1.1.1.1")], &SidebarLayout::default()).unwrap();
    let once = fs::read_to_string(dir.join("config")).unwrap();
    assert!(once.contains("Include \""), "{once}");
    save(&dir, &[profile("a", "1.1.1.1")], &SidebarLayout::default()).unwrap();
    assert_eq!(fs::read_to_string(dir.join("config")).unwrap(), once);
}

/// ez_config and its sidecar kept by a dotfiles manager stay symlinks.
#[cfg(unix)]
#[test]
fn ez_config_is_written_through_a_symlink() {
    let dir = tmpdir("ez-symlink");
    let real = dir.join("dotfiles-ez");
    let real_meta = dir.join("dotfiles-ez-json");
    fs::write(&real, "").unwrap();
    fs::write(&real_meta, "").unwrap();
    std::os::unix::fs::symlink(&real, path_for(&dir)).unwrap();
    std::os::unix::fs::symlink(&real_meta, meta_path_for(&dir)).unwrap();

    save(&dir, &[profile("a", "1.1.1.1")], &SidebarLayout::default()).unwrap();

    for link in [path_for(&dir), meta_path_for(&dir)] {
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
    }
    assert!(fs::read_to_string(&real).unwrap().contains("Host a\n"));
    assert!(!fs::read_to_string(&real_meta).unwrap().is_empty());
}

/// Found in CI: on Windows the Include line named the verbatim `\\?\C:\…`
/// path, which the quoting then escaped as if it were a network path.
#[test]
fn include_paths_drop_the_windows_verbatim_prefix() {
    use std::path::Path;
    assert_eq!(
        super::plain_path(Path::new(r"\\?\C:\Users\me\x\ez_config")),
        r"C:\Users\me\x\ez_config"
    );
    assert_eq!(
        super::plain_path(Path::new(r"\\?\UNC\srv\share\ez_config")),
        r"\\srv\share\ez_config"
    );
    assert_eq!(
        super::plain_path(Path::new("/home/me/x/ez_config")),
        "/home/me/x/ez_config"
    );
}
