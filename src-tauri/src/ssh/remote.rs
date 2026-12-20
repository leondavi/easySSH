//! Running commands on a connected server: one-off commands with bounded
//! output, installing our public key, and describing the remote system.

use std::time::Duration;

use anyhow::{anyhow, Result};
use russh::client::Handle;
use russh::ChannelMsg;

use super::{Client, Output};

/// Marker the remote echoes so we can tell "command ran" from "shell printed noise".
const OK_MARKER: &str = "__EASYSSH_OK__";
const PRESENT_MARKER: &str = "__EASYSSH_ALREADY_PRESENT__";

/// Most output `exec` collects. Generous for a directory listing, and a cap
/// all the same: a server streaming output without end would otherwise grow
/// the buffer until the app runs out of memory.
const EXEC_MAX_BYTES: usize = 16 * 1024 * 1024;

/// How long `exec` waits for a command to finish. A host whose login shell
/// blocks (a `ForceCommand` menu, a prompt in `.bashrc`) would otherwise hold
/// the caller until the session's one-hour inactivity timeout.
const EXEC_TIMEOUT: Duration = Duration::from_secs(60);

/// Run one of easySSH's own commands on the remote and collect its output,
/// within `EXEC_MAX_BYTES` and `EXEC_TIMEOUT`.
pub async fn exec(handle: &Handle<Client>, command: &str) -> Result<Output> {
    exec_limited(handle, command, EXEC_MAX_BYTES, Some(EXEC_TIMEOUT)).await
}

/// Like [`exec`], for commands typed by the user: output beyond `max_bytes`
/// is dropped and the command is hung up on after `timeout`, so `tail -f`,
/// `yes` or a huge `cat` cannot hold a channel open forever or eat the app's
/// memory. What arrived until then is still returned, with a note saying why
/// it stops.
pub async fn exec_limited(
    handle: &Handle<Client>,
    command: &str,
    max_bytes: usize,
    timeout: Option<Duration>,
) -> Result<Output> {
    // The deadline covers opening the channel too: on a half-open socket that
    // is where the wait is, and it used to sit outside the timeout entirely.
    let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
    let open = async {
        let channel = handle.channel_open_session().await?;
        channel.exec(true, command).await?;
        anyhow::Ok(channel)
    };
    let mut channel = match deadline {
        Some(d) => tokio::time::timeout_at(d, open)
            .await
            .map_err(|_| anyhow::anyhow!("the server did not start the command in time"))??,
        None => open.await?,
    };
    // Nothing will be written to the command's stdin, so say so. A command
    // that reads stdin would otherwise wait for input that never comes.
    let _ = channel.eof().await;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut code = None;
    let mut signal = None;
    let mut cut_short = None;

    loop {
        let msg = match deadline {
            Some(d) => match tokio::time::timeout_at(d, channel.wait()).await {
                Ok(msg) => msg,
                Err(_) => {
                    cut_short = Some(format!(
                        "[stopped after {}s — easySSH does not wait longer for a command]",
                        timeout.unwrap_or_default().as_secs()
                    ));
                    break;
                }
            },
            None => channel.wait().await,
        };
        let Some(msg) = msg else { break };
        match msg {
            ChannelMsg::Data { ref data } => stdout.extend_from_slice(data),
            ChannelMsg::ExtendedData { ref data, ext } => {
                // ext == 1 is stderr; anything else is not something we asked for.
                if ext == 1 {
                    stderr.extend_from_slice(data);
                }
            }
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            ChannelMsg::ExitSignal { signal_name, .. } => signal = Some(signal_name),
            _ => {}
        }
        if stdout.len() + stderr.len() > max_bytes {
            cut_short = Some(format!(
                "[output cut off after {} MiB]",
                max_bytes / (1024 * 1024)
            ));
            break;
        }
    }
    if cut_short.is_some() {
        // Hang up without waiting on it: a stuck peer is the reason we are
        // here, and the result is ready now.
        tokio::spawn(async move {
            let _ = channel.close().await;
        });
    }

    let mut stderr = String::from_utf8_lossy(&stderr).into_owned();
    let mut note = |line: String| {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&line);
    };
    // No exit status means the command did not finish normally. Reporting 0
    // would pass off partial output — a cut-off directory listing, say — as
    // complete and successful.
    let code = match (code, signal, cut_short) {
        (_, _, Some(why)) => {
            note(why);
            code.unwrap_or(255)
        }
        (Some(c), _, None) => c,
        (None, Some(sig), None) => {
            note(format!("[killed by signal {sig:?}]"));
            255
        }
        (None, None, None) => {
            note("[the connection closed before the command reported an exit status]".into());
            255
        }
    };

    Ok(Output {
        code,
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr,
    })
}

/// Append `public_key` to the remote's `~/.ssh/authorized_keys`, idempotently.
///
/// Returns `true` if the key was already there before we ran.
pub async fn install_public_key(
    handle: &Handle<Client>,
    public_key: &str,
) -> Result<(bool, String)> {
    let key = sanitize_public_key(public_key)?;
    let key = key.as_str();

    // umask 077 so a freshly created authorized_keys is private from the start.
    // `restorecon` fixes the SELinux label on RHEL-family hosts and is ignored elsewhere.
    let script = format!(
        r#"umask 077
mkdir -p ~/.ssh || exit 11
touch ~/.ssh/authorized_keys || exit 12
chmod 700 ~/.ssh || exit 13
chmod 600 ~/.ssh/authorized_keys || exit 14
if grep -qxF '{key}' ~/.ssh/authorized_keys 2>/dev/null; then
  printf '%s\n' '{present}'
else
  printf '%s\n' '{key}' >> ~/.ssh/authorized_keys || exit 15
fi
command -v restorecon >/dev/null 2>&1 && restorecon -F ~/.ssh ~/.ssh/authorized_keys >/dev/null 2>&1
printf '%s\n' '{ok}'
"#,
        key = key,
        present = PRESENT_MARKER,
        ok = OK_MARKER,
    );

    let out = exec(handle, &script).await?;
    let already_present = out.stdout.contains(PRESENT_MARKER);

    if !out.stdout.contains(OK_MARKER) {
        let reason = match out.code {
            11 => "could not create ~/.ssh on the remote".to_string(),
            12 | 15 => "could not write ~/.ssh/authorized_keys on the remote".to_string(),
            13 | 14 => "could not set permissions on the remote's ~/.ssh".to_string(),
            other => format!("the remote command exited with status {other}"),
        };
        let detail = out.combined();
        return Err(if detail.is_empty() {
            anyhow!("{reason}")
        } else {
            anyhow!("{reason}: {detail}")
        });
    }

    // Strip our markers so the UI shows only what the remote genuinely said.
    let message = out
        .combined()
        .lines()
        .filter(|l| !l.contains(OK_MARKER) && !l.contains(PRESENT_MARKER))
        .collect::<Vec<_>>()
        .join("\n");

    Ok((already_present, message))
}

/// Make a public key line safe to embed in a single-quoted shell string.
///
/// The algorithm and base64 fields can only contain characters that are already
/// safe. The trailing comment is free-form and belongs to whoever made the key,
/// so a quote or a control character there is stripped rather than treated as
/// an error — the comment carries no meaning to `sshd`.
pub(super) fn sanitize_public_key(line: &str) -> Result<String> {
    let line = line.trim();
    if line.is_empty() {
        return Err(anyhow!("the public key is empty"));
    }
    if line.contains('\n') || line.contains('\r') {
        return Err(anyhow!("a public key must be a single line"));
    }

    let mut parts = line.splitn(3, ' ');
    let algorithm = parts.next().unwrap_or_default();
    let body = parts.next().unwrap_or_default();
    let comment = parts.next().unwrap_or_default();

    if algorithm.is_empty() || body.is_empty() {
        return Err(anyhow!("'{line}' is not an OpenSSH public key"));
    }
    if !algorithm
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '@' || c == '.')
    {
        return Err(anyhow!("the public key's algorithm field looks malformed"));
    }
    if !body
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "+/=".contains(c))
    {
        return Err(anyhow!("the public key's body is not valid base64"));
    }

    let comment: String = comment
        .chars()
        .filter(|c| !c.is_control() && *c != '\'' && *c != '\\')
        .collect();

    Ok(if comment.trim().is_empty() {
        format!("{algorithm} {body}")
    } else {
        format!("{algorithm} {body} {}", comment.trim())
    })
}

/// Ask the remote for a one-line description of itself, for the session header.
pub async fn describe_remote(handle: &Handle<Client>) -> String {
    // Runs on every connect, which waits for it: a one-line answer, quickly,
    // or "connected".
    let quick = Some(Duration::from_secs(10));
    match exec_limited(handle, "uname -sr 2>/dev/null || ver", 64 * 1024, quick).await {
        Ok(out) => {
            let s = out.combined();
            let line = s.lines().next().unwrap_or("").trim();
            if line.is_empty() {
                "connected".into()
            } else {
                line.to_string()
            }
        }
        Err(_) => "connected".into(),
    }
}
