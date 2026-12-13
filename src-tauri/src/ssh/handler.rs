//! The russh client handler: host key checks against `known_hosts`, and
//! answering connections the server forwards back for publishing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use russh::client::{self};

use super::HostKeyPolicy;
use crate::hostpin::Pin;

/// Host key policy. easySSH uses trust-on-first-use against `~/.ssh/known_hosts`:
/// an unknown host is accepted and recorded, but a host whose key *changed*
/// is refused, because that is what a man-in-the-middle looks like.
pub struct Client {
    pub(super) host: String,
    pub(super) port: u16,
    /// The `known_hosts` file for the `.ssh` location the user has selected.
    /// russh's convenience helpers assume `~/.ssh/known_hosts`, which would
    /// disagree with the rest of the app once another location is chosen.
    pub(super) known_hosts: std::path::PathBuf,
    pub(super) policy: HostKeyPolicy,
    /// Filled in during the handshake so the UI can show the fingerprint.
    pub(super) fingerprint: Arc<Mutex<Option<String>>>,
    /// Set when we accepted a host we had never seen before.
    pub(super) first_contact: Arc<AtomicBool>,
    /// The key the server presented, when it differs from the one recorded
    /// for it. Kept so the user can be offered exactly this key as the fix.
    pub(super) changed: Arc<Mutex<Option<russh::keys::PublicKey>>>,
    /// What to answer connections the server forwards back to us with — the
    /// file or folder this connection is publishing, if any.
    pub(super) publish: crate::publish::Slot,
}

impl client::Handler for Client {
    type Error = russh::Error;

    /// A program on the server fetched a published URL. The server's remote
    /// forward hands that connection to us as a channel, and it is answered
    /// right here — nothing listens on this machine's network.
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let shared = self.publish.read().ok().and_then(|slot| slot.clone());
        match shared {
            Some(shared) => {
                reply.accept().await;
                tokio::spawn(crate::publish::serve(channel.into_stream(), shared));
            }
            // Nothing published: dropping the handle refuses the channel, so
            // the client on the server sees its connection close.
            None => drop(reply),
        }
        Ok(())
    }

    // Channels the server opens on its own initiative. easySSH asks for none
    // of these (no agent or X11 forwarding, nothing served to the server
    // beyond the published link above), yet russh's defaults accept every
    // one and then drop it unread. A hostile server could open thousands,
    // each kept in russh's channel table with window granted for data
    // nobody reads. Dropping `reply` refuses the channel instead.

    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: russh::client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        drop(reply);
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // We pin the plain host key. A host certificate is refused: trusting
        // one means checking it was signed by a CA the user listed with
        // `@cert-authority` in known_hosts, which easySSH does not do — and
        // accepting any certificate unchecked would let anyone in the middle
        // present a self-signed one and be believed. russh does not offer
        // certificate host key algorithms unless asked to, so this only guards
        // against that being switched on later.
        let server_public_key = match server_public_key {
            russh::keys::PublicKeyOrCertificate::PublicKey { key, .. } => key,
            russh::keys::PublicKeyOrCertificate::Certificate(_) => {
                log::warn!(
                    "{}:{} presented a host certificate; refusing it, as no CA is checked",
                    self.host,
                    self.port
                );
                return Ok(false);
            }
        };
        let fp = server_public_key
            .fingerprint(Default::default())
            .to_string();
        if let Ok(mut slot) = self.fingerprint.lock() {
            *slot = Some(fp);
        }

        // `hostpin` reads known_hosts the way OpenSSH does: patterns,
        // hashed names, markers, and a pin of another key type counting as a
        // changed key rather than an unknown host (see its module notes).
        match crate::hostpin::pin_for(&self.known_hosts, &self.host, self.port, server_public_key) {
            Ok(Pin::Matches) => Ok(true),
            Ok(Pin::Revoked) => {
                log::error!(
                    "{}:{} presented a key listed as @revoked in known_hosts; refusing it",
                    self.host,
                    self.port
                );
                Ok(false)
            }
            // The host is known under a different key. Refuse: this is the
            // case worth being loud about. Remember what it presented so the
            // user can review it and, if the change was legitimate, trust it.
            Ok(Pin::Differs) => {
                log::error!(
                    "host key for {}:{} does not match known_hosts",
                    self.host,
                    self.port
                );
                if let Ok(mut slot) = self.changed.lock() {
                    *slot = Some(server_public_key.clone());
                }
                Ok(false)
            }
            // Never seen. Background checks never trust a new host.
            Ok(Pin::Unpinned) if self.policy == HostKeyPolicy::RequireKnown => Ok(false),
            Ok(Pin::Unpinned) => {
                // Trust on first use and remember it.
                self.first_contact.store(true, Ordering::Relaxed);
                if let Err(e) = russh::keys::known_hosts::learn_known_hosts_path(
                    &self.host,
                    self.port,
                    server_public_key,
                    &self.known_hosts,
                ) {
                    log::warn!("could not record host key in known_hosts: {e}");
                }
                Ok(true)
            }
            Err(e) => {
                log::error!(
                    "could not read {} for {}:{} — {e}",
                    self.known_hosts.display(),
                    self.host,
                    self.port
                );
                Ok(false)
            }
        }
    }
}

/// The server presented a different host key from the one `known_hosts` has
/// for it. Either the server was rebuilt or reinstalled — common with cloud
/// VMs, which get a fresh key when recreated — or someone is in the middle.
///
/// Carried as a typed error so callers can tell it apart from every other
/// failure and offer the fix instead of a dead end.
#[derive(Debug, Clone)]
pub struct HostKeyChanged {
    pub host: String,
    pub port: u16,
    /// The key the server presented this time.
    pub presented: russh::keys::PublicKey,
}

impl HostKeyChanged {
    pub fn fingerprint(&self) -> String {
        self.presented.fingerprint(Default::default()).to_string()
    }
}

impl std::fmt::Display for HostKeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the host key for {}:{} has changed — the server now presents {}, \
             which does not match known_hosts",
            self.host,
            self.port,
            self.fingerprint()
        )
    }
}

impl std::error::Error for HostKeyChanged {}
