//! Telling a live session from a half-open one, and hanging up without
//! waiting forever on a connection that may be wedged.

use std::time::Duration;

use russh::client::Handle;
use russh::Disconnect;

use super::Client;

/// How long a health probe waits for the server to open a channel. A forward
/// that takes longer than this is already useless to a browser.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(8);

/// Is this session still able to carry a forward?
///
/// `is_closed` alone is not enough. It reports a transport whose task has
/// already exited, and a session can stop carrying traffic long before that:
/// after the laptop sleeps, or a NAT table drops the flow, the socket lingers
/// half-open, russh has noticed nothing, and every channel opened on it hangs
/// instead of failing. That is exactly the state in which easySSH's tunnels
/// look alive in the UI while the browser gets nothing — the bug this exists
/// to detect. Opening one real channel and closing it is the only check that
/// distinguishes the two, so that is what this does.
pub async fn healthy(handle: &Handle<Client>) -> bool {
    healthy_within(handle, HEALTH_TIMEOUT).await
}

/// `healthy` with an explicit deadline, so tests need not wait out the one the
/// app uses.
pub async fn healthy_within(handle: &Handle<Client>, patience: Duration) -> bool {
    if handle.is_closed() {
        return false;
    }
    match tokio::time::timeout(patience, handle.channel_open_session()).await {
        Ok(Ok(channel)) => {
            // Close it politely; a server that refuses is still reachable, and
            // the channel would be dropped anyway.
            let _ = channel.close().await;
            true
        }
        // The server said no. That is still an answer, and an answer can only
        // arrive over a working transport: a host that refuses session
        // channels — a forced command, a restricted account, `MaxSessions`
        // reached — while forwarding happily is healthy for our purposes, and
        // tearing it down every sweep would break exactly the tunnels we are
        // trying to keep.
        Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
            log::debug!("session health probe refused ({reason:?}); the session is alive");
            true
        }
        Ok(Err(e)) => {
            log::debug!("session health probe failed: {e}");
            false
        }
        Err(_) => {
            log::debug!("session health probe timed out after {patience:?}");
            false
        }
    }
}

/// Hang up, without waiting indefinitely on a connection that may be wedged.
///
/// The bound matters because this is called on connections already known to be
/// broken — a session being replaced after it stopped relaying. A polite
/// goodbye down a socket nothing is reading must not hold up the caller.
pub async fn disconnect(handle: &Handle<Client>) {
    let goodbye = handle.disconnect(Disconnect::ByApplication, "easySSH closing", "en");
    if tokio::time::timeout(Duration::from_secs(5), goodbye)
        .await
        .is_err()
    {
        log::debug!("gave up waiting for a disconnect to be acknowledged");
    }
}
