//! What the russh features in Cargo.toml must keep working.
//!
//! russh 0.66 moved most algorithms behind features, and easySSH builds it
//! without the defaults. Upgrading from 0.63 with the old feature list built
//! fine and passed every other test, while quietly dropping passphrase
//! protected keys, hashed known_hosts entries, ECDSA and the NIST and AES-CTR
//! algorithms some servers still need. These tests fail if any of that is
//! switched off again.

use super::*;

#[test]
fn a_passphrase_protected_key_can_be_loaded() {
    let dir = std::env::temp_dir().join(format!("easyssh-compat-key-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Passphrases made up per run, like the test server's passwords.
    let passphrase = crate::testserver::password();
    let info = crate::keys::generate(&dir, "locked", "ed25519", "test", Some(passphrase)).unwrap();

    let key = load_secret_key(&info.path, Some(passphrase))
        .expect("russh must be built with `key-encryption` to read this key");
    assert_eq!(key.algorithm(), russh::keys::Algorithm::Ed25519);
    let wrong = crate::testserver::wrong_password();
    assert!(load_secret_key(&info.path, Some(wrong.as_str())).is_err());
}

/// Servers with only an ECDSA host key (common on older images and some
/// appliances) need it offered during the handshake.
#[test]
fn ecdsa_host_keys_are_accepted() {
    let keys: Vec<String> = config(&[])
        .preferred
        .key
        .iter()
        .map(|a| a.to_string())
        .collect();
    assert!(
        keys.iter().any(|k| k.starts_with("ecdsa-sha2-nistp256")),
        "russh must be built with `key-ecdsa`: {keys:?}"
    );
}

/// A `HashKnownHosts yes` line for `hashed.example`, salt 0..19, computed
/// with HMAC-SHA1 as OpenSSH does.
const HASHED_HOST: &str = "|1|AAECAwQFBgcICQoLDA0ODxAREhM=|fdLE3hXPaTAOXV+bPV77OkdsKnU=";

#[test]
fn a_hashed_known_hosts_entry_is_recognised() {
    let dir = std::env::temp_dir().join(format!("easyssh-compat-kh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("known_hosts");
    let mut rng = rand::rng();
    let key = ssh_key::PrivateKey::random(&mut rng, ssh_key::Algorithm::Ed25519).unwrap();
    let public = key.public_key();
    std::fs::write(
        &path,
        format!("{HASHED_HOST} {}\n", public.to_openssh().unwrap()),
    )
    .unwrap();

    let known = russh::keys::check_known_hosts_path("hashed.example", 22, public, &path)
        .expect("a matching hashed entry is not an error");
    assert!(
        known,
        "russh must be built with `hash-sha1`, or every hashed host looks new"
    );
}

#[test]
fn the_algorithms_real_servers_use_are_offered() {
    let preferred = &config(&[]).preferred;
    let kex: Vec<&str> = preferred.kex.iter().map(|k| k.as_ref()).collect();
    let cipher: Vec<&str> = preferred.cipher.iter().map(|c| c.as_ref()).collect();
    // The key exchanges 0.63 offered by default: post-quantum hybrid,
    // curve25519, and Diffie-Hellman for servers that allow nothing newer.
    for want in [
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "diffie-hellman-group14-sha256",
    ] {
        assert!(kex.contains(&want), "kex {want} missing from {kex:?}");
    }
    for want in [
        "aes256-ctr",
        "aes256-gcm@openssh.com",
        "chacha20-poly1305@openssh.com",
    ] {
        assert!(
            cipher.contains(&want),
            "cipher {want} missing from {cipher:?}"
        );
    }
}
