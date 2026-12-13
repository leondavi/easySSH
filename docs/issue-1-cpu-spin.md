# Issue #1: two cores pinned at 100% for 33 hours

[Issue #1](https://github.com/leondavi/easySSH/issues/1) reported easySSH holding
two CPU cores at 100% for 33 hours. This note records what caused it, how it
was confirmed, what changed, and the smaller efficiency fixes that went in
beside it (release 1.6.9; 1.6.8 was never published).

## Root cause

The busy loop was in **russh's client session loop** (russh 0.63,
`client/mod.rs`, `run_inner`), and easySSH's login code made it reachable.

The loop `select!`s over the socket, outgoing messages, a keepalive timer
and an inactivity timer. When the keepalive timer fired, russh only *sent* a
keepalive, and only re-armed the timer, if the session was already
authenticated:

```rust
() = &mut keepalive_timer => {
    if let Some(ref mut enc) = self.common.encrypted {
        if matches!(enc.state, EncryptedState::Authenticated) {
            ...
            sent_keepalive = true;          // only here
            self.send_keepalive(true)?;
        }
    }
}
...
if self.common.received_data || sent_keepalive {
    keepalive_timer.reset(now + interval);   // never reached pre-auth
}
if !sent_keepalive {
    inactivity_timer.reset(now + timeout);   // reset on every pass
}
```

Before authentication, an elapsed `Sleep` is never reset, so it is `Ready` on
every poll. `select!` completes at once, loops, and completes again: **one core
at 100%**. The inactivity timer is reset on each of those passes, so the one
mechanism that could have ended the session never fires.

That pre-auth state only lasts if a login never finishes. easySSH's logins
(`authenticate_password`, `authenticate_publickey`, keyboard-interactive,
`best_supported_rsa_hash`) had **no deadline**. A server that went quiet
between the key exchange and the auth reply left the login awaiting forever:

- a half-open TCP connection after the laptop slept or the network changed;
- `sshd` stuck in PAM, LDAP or a slow `nss` lookup;
- a NAT or VPN that dropped the flow mid-login.

Thirty seconds later (`keepalive_interval`) the keepalive timer fired and the
spin began. Tunnel restores, background key probes and user connects all log
in, so two stuck logins (for example two reconnects after waking from sleep)
give exactly two pinned cores, for as long as the app runs.

## How it was confirmed

A test connected to the in-process test server through a proxy, went silent
right after the handshake, and measured process CPU time while the login was
stuck (keepalive set to 300 ms so the timer fired quickly):

| russh  | CPU used in 4 s of wall time | login finished |
|--------|------------------------------|----------------|
| 0.63.2 | **4.11 s** (one full core)   | never          |
| 0.66.1 | 0.01 s                       | never          |

The upgrade stops the spin, but the login still hangs, which is why the
deadline below matters too.

## The fix

1. **russh 0.63 → 0.66.1** (and `ssh-key` rc.11 → rc.13, which it requires).
   Upstream now re-arms the keepalive timer whenever it fires
   (`keepalive_elapsed`), whether or not a keepalive was sent. The only API
   change easySSH needed was in the test server (`auth_publickey` now takes a
   `VerifiedPublicKey`).
   russh 0.66 also moved most algorithms behind cargo features, and easySSH
   builds it without the defaults. Keeping 0.63's feature list compiled and
   passed every test while dropping passphrase-protected keys
   (`key-encryption`), hashed known_hosts entries (`hash-sha1`), ECDSA keys
   (`key-ecdsa`), Diffie-Hellman and ML-KEM key exchange and AES-CTR/GCM.
   `Cargo.toml` now enables what 0.63 built in, and
   `src-tauri/src/ssh/compat_tests.rs` fails if any of it is switched off.
2. **A deadline on every login**: `AUTH_TIMEOUT` (20 s) wraps all the steps
   after the handshake, in `ssh::logging_in`. It is kept below the 30 s
   keepalive interval, so a stalled login is dropped before that timer could
   ever fire on it. This also defends against any future regression of the
   same kind, and stops connects and tunnel restores from hanging silently.
3. **Regression tests** (`src-tauri/src/ssh/stalled_login_tests.rs`):
   - `a_login_the_server_never_answers_is_abandoned` uses a test-server
     password that never gets a reply (`STALL_PASSWORD`) and asserts the login
     fails within the deadline with a readable error.
   - `a_stalled_login_does_not_spin_the_session_loop` measures the CPU, as
     above. It is `#[ignore]`d because it measures the whole process. Run it
     alone:
     `cargo test stalled_login -- --ignored --test-threads=1`.

## Other efficiency fixes in this release

These came out of a wider review. None of them caused the CPU issue, but each
was work done for nothing:

| Where | Before | After |
|-------|--------|-------|
| Key-login probe (`main.rs`, `probe.rs`) | A key that already logs in was re-tested with a full SSH login **every 5 minutes, forever**, filling the server's auth log | Re-tested after 6 h (`RECHECK_PROVEN`); failures keep their own backoff |
| Background probes | Config-only hosts were probed even while hidden from the sidebar | Only shown hosts are probed (`Inner::is_shown`) |
| File actions (`restore::usable_handle`) | A health-check channel was opened before **every** click in the remote browser | A passed check vouches for 10 s (`PROVEN_FOR`) |
| Publishing (`publish.rs`) | The folder listing walked the disk synchronously on an async worker, with no limit on directories | Runs on the blocking pool and caps entries visited |
| Sending (`transfer::pack`) | gzip at the default level ran single-core before the first byte went out | Level 1: several times faster, slightly larger |
| UI (`ui/js/events.js`) | The 2.5 s session-status poll ran while the window was hidden | Paused while hidden, and catches up when shown |

## Code layout

As part of this work, every source file over 1000 lines was split by
feature, with code moved as-is:

- `commands.rs` → `commands/` (one file per area of the UI);
- `ssh.rs` → `ssh/` (`mod.rs` login, `handler.rs` host keys, `remote.rs`
  commands, `health.rs` liveness);
- `restore.rs` tests → `restore/tests.rs`;
- `ui/app.js` → `ui/js/*.js` and `ui/styles.css` → `ui/css/*.css`, loaded in
  order by `ui/index.html`;
- `site/index.html` → `site/index.html`, `site/styles.css` and `site/site.js`.
