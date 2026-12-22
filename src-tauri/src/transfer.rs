//! Sending files and folders to a server, and fetching them back.
//!
//! Everything travels as one gzip-compressed tar stream over a single SSH
//! channel: `tar` on this side, `tar` on the other. That makes a folder of ten
//! thousand small files one transfer instead of ten thousand round trips, keeps
//! permissions and timestamps, and needs nothing on the server beyond the `tar`
//! every Unix-like system already has.
//!
//! The archive is built in a temporary file rather than streamed straight into
//! the channel. That costs a little disk space for the length of the transfer,
//! and buys an honest progress bar: the total is known before the first byte is
//! sent.
//!
//! # Stopping, and never leaving half a transfer behind
//!
//! A transfer can be stopped at any point until it *commits* (see [`Control`]).
//! Neither side ever writes into the destination before then:
//!
//! * a send streams into a hidden temporary file beside the destination, and
//!   the server only unpacks (or renames) it once its size matches what was
//!   sent — sshd does not signal a command whose channel closes, it just sees
//!   end of input, so the size check is what tells a stopped upload from a
//!   finished one;
//! * a fetch lands in a private temporary archive here, and is unpacked into a
//!   staging folder inside the destination before being moved into place.

use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use russh::client::Handle;
use russh::ChannelMsg;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio_util::sync::CancellationToken;

use crate::ssh::Client;

/// How much is read and sent at a time. Large enough to keep an SSH channel's
/// window full, small enough that progress moves smoothly.
const CHUNK: usize = 256 * 1024;

/// How long a stopped transfer waits for the server to acknowledge the closed
/// channel before giving up on it. A server that never answers must not keep
/// the task — and the "Stopping…" state — alive for ever.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// Where a transfer has got to, for the progress bar.
#[derive(Debug, Clone, Serialize)]
pub struct Progress {
    /// `packing`, `sending`, `finishing`, `receiving` or `unpacking`.
    pub phase: &'static str,
    pub done: u64,
    /// `None` when the size is not known in advance.
    pub total: Option<u64>,
    /// True when `total` is an estimate (a fetch's size, guessed from `du` on
    /// the server, or a folder's packed size, guessed from its files).
    pub estimated: bool,
}

/// What a finished transfer did, for the confirmation the UI shows.
#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    /// Where it ended up: a remote directory for a send, a local one for a
    /// receive.
    pub destination: String,
    /// The top-level names that arrived there.
    pub names: Vec<String>,
    /// Compressed bytes that crossed the wire.
    pub bytes: u64,
    /// For a send with compression: the archive's file name on the server.
    pub archive: Option<String>,
    /// Something worth telling the user about a transfer that still worked,
    /// such as files that changed on the server while they were fetched.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The archive a compressed send leaves on the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArchiveFormat {
    #[serde(rename = "zip")]
    Zip,
    #[serde(rename = "tar.gz")]
    TarGz,
}

impl ArchiveFormat {
    pub fn extension(self) -> &'static str {
        match self {
            ArchiveFormat::Zip => "zip",
            ArchiveFormat::TarGz => "tar.gz",
        }
    }
}

/// How a send behaves.
#[derive(Debug, Clone, Default)]
pub struct SendOptions {
    /// Leave the item packed as one archive instead of unpacking it.
    pub compress: Option<ArchiveFormat>,
    /// Refuse a destination inside a `.ssh` folder on the server — checked
    /// there, after `~` and links resolve. Set for sends an agent asked for.
    pub refuse_ssh_dir: bool,
    /// In compress mode, replace an archive of the same name already there.
    pub replace_archive: bool,
}

/// How a fetch behaves.
#[derive(Debug, Clone)]
pub struct FetchOptions {
    /// Replace (merge into) an item of the same name already in the local
    /// folder. Off for agents: they are told to ask instead.
    pub replace_existing: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            replace_existing: true,
        }
    }
}

/// One entry in a remote directory listing.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteEntry {
    pub name: String,
    pub is_dir: bool,
}

/// A remote directory, with its absolute path resolved on the server.
#[derive(Debug, Clone, Serialize)]
pub struct RemoteListing {
    pub path: String,
    pub entries: Vec<RemoteEntry>,
}

// ------------------------------------------------------------ stop / commit

/// The error a stopped transfer ends with, so callers can tell a stop the
/// user asked for from a failure.
#[derive(Debug)]
pub struct Cancelled;

impl std::fmt::Display for Cancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stopped")
    }
}

impl std::error::Error for Cancelled {}

fn cancelled() -> anyhow::Error {
    anyhow::Error::new(Cancelled)
}

/// Whether an error is a transfer that was stopped on request.
pub fn is_cancelled(e: &anyhow::Error) -> bool {
    e.is::<Cancelled>()
}

const RUNNING: u8 = 0;
const STOPPING: u8 = 1;
const COMMITTED: u8 = 2;

/// Stopping a transfer, and the point after which it can no longer be stopped.
///
/// A stop and the commit race each other through one atomic, so exactly one of
/// them wins: either the stop lands first and the transfer gives up before
/// anything reaches the destination, or the commit lands first and the stop is
/// refused ("finishing — it can't be stopped now"). Without that, a stop
/// pressed just after the last byte left could report "nothing was changed"
/// while the server went on to unpack a complete upload.
#[derive(Debug, Default)]
pub struct Control {
    state: AtomicU8,
    token: CancellationToken,
}

impl Control {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Ask the transfer to stop. False when it has already committed.
    pub fn request_stop(&self) -> bool {
        match self
            .state
            .compare_exchange(RUNNING, STOPPING, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => {
                self.token.cancel();
                true
            }
            Err(STOPPING) => true,
            Err(_) => false,
        }
    }

    /// Claim the point of no return. False when a stop got there first.
    pub fn commit(&self) -> bool {
        self.state
            .compare_exchange(RUNNING, COMMITTED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    pub fn is_stopping(&self) -> bool {
        self.state.load(Ordering::Acquire) == STOPPING
    }

    pub fn is_committed(&self) -> bool {
        self.state.load(Ordering::Acquire) == COMMITTED
    }

    /// Resolves once a stop has been requested.
    pub async fn stopped(&self) {
        self.token.cancelled().await
    }

    /// Fail with [`Cancelled`] if a stop has been requested.
    fn check(&self) -> Result<()> {
        if self.is_stopping() {
            Err(cancelled())
        } else {
            Ok(())
        }
    }
}

// ----------------------------------------------------------------- quoting

/// Quote a string for a POSIX shell, so it arrives as exactly one argument
/// whatever it contains.
pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A remote path as a shell word, with a leading `~` still meaning home.
///
/// Quoting alone would turn `~/uploads` into a directory literally named `~`,
/// which is not what anyone typing it means. Anything after the tilde is still
/// quoted, so a path cannot smuggle in a command.
pub fn remote_path(p: &str) -> String {
    let p = p.trim();
    if p.is_empty() || p == "~" {
        "\"$HOME\"".into()
    } else if let Some(rest) = p.strip_prefix("~/") {
        format!("\"$HOME\"/{}", sh_quote(rest))
    } else {
        sh_quote(p)
    }
}

// ------------------------------------------------------------ local archives

/// The name the server's `basename` gives a remote path, when it can be told
/// from here: `None` for `~`, `.`, `..` and the like, which only the server
/// can resolve.
pub fn expected_name(remote: &str) -> Option<String> {
    let last = remote.trim().trim_end_matches('/').rsplit('/').next()?;
    (!last.is_empty() && !matches!(last, "~" | "." | "..")).then(|| last.to_string())
}

/// The name a path is known by at the far end: its last component.
pub fn leaf_name(path: &Path) -> Result<String> {
    path.file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| anyhow!("{} has no name to send it under", path.display()))
}

/// Create a temporary file only this user can read (0600 on Unix), failing
/// if anything is already at `path`.
///
/// Archives of the user's files pass through the system temp directory,
/// which on Linux is the shared `/tmp`: created the ordinary way they were
/// 0644, readable by every local user while a transfer ran. Refusing an
/// existing path also stops a link planted there in advance from redirecting
/// the write.
pub fn create_private(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Packing progress, shared between the blocking packer and the async task
/// that reports it.
#[derive(Debug, Default)]
pub struct Meter {
    pub done: AtomicU64,
    /// 0 while unknown.
    pub total: AtomicU64,
}

/// Counts the bytes going through it into a [`Meter`], and fails the write
/// once a stop has been requested — which is how a long pack is interrupted.
struct Counting<'a, W> {
    inner: W,
    meter: Option<&'a Meter>,
    control: Option<&'a Control>,
}

impl<W: Write> Write for Counting<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.control.is_some_and(|c| c.is_stopping()) {
            return Err(std::io::Error::other("stopped"));
        }
        let n = self.inner.write(buf)?;
        if let Some(m) = self.meter {
            m.done.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Most entries a size estimate walks before settling for what it has seen.
const ESTIMATE_MAX_ENTRIES: usize = 1_000_000;

/// The files' total size and the number of entries under `src`, without
/// following links — the same view the packers take.
fn tree_size(src: &Path) -> (u64, u64, u64) {
    let (mut bytes, mut padded, mut entries) = (0u64, 0u64, 0u64);
    let mut stack = vec![src.to_path_buf()];
    let mut root = true;
    while let Some(p) = stack.pop() {
        if entries as usize >= ESTIMATE_MAX_ENTRIES {
            break;
        }
        // The item itself is followed if it is a link, as the packers do;
        // links inside it are not.
        let meta = if std::mem::take(&mut root) {
            std::fs::metadata(&p)
        } else {
            std::fs::symlink_metadata(&p)
        };
        let Ok(meta) = meta else {
            continue;
        };
        entries += 1;
        if meta.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        } else if meta.is_file() {
            bytes += meta.len();
            padded += meta.len().div_ceil(512) * 512;
        }
    }
    (bytes, padded, entries)
}

/// About how many bytes the uncompressed tar stream of `src` holds: a 512-byte
/// header per entry, each file padded to 512, and the end-of-archive blocks.
fn estimate_tar_bytes(src: &Path) -> u64 {
    let (_, padded, entries) = tree_size(src);
    entries * 512 + padded + 1024
}

/// Pack a file or a folder into a `.tar.gz` at `out`, under its own name, so
/// it unpacks as that one entry. Returns the archive's size. `out` must not
/// exist yet (see `create_private`).
pub fn pack(src: &Path, out: &Path) -> Result<u64> {
    pack_with(src, out, None, None)
}

/// [`pack`], reporting progress into `meter` and giving up when `control`
/// is stopped.
pub fn pack_with(
    src: &Path,
    out: &Path,
    meter: Option<&Meter>,
    control: Option<&Control>,
) -> Result<u64> {
    let name = leaf_name(src)?;
    std::fs::metadata(src).with_context(|| format!("cannot read {}", src.display()))?;
    if let Some(m) = meter {
        m.total.store(estimate_tar_bytes(src), Ordering::Relaxed);
    }

    let file = create_private(out).with_context(|| format!("cannot write {}", out.display()))?;
    // Level 1: several times faster than the default and only slightly
    // larger. Packing runs on one core before the first byte is sent, so on
    // any decent link the default level made compression, not the network,
    // the bottleneck — and it gains next to nothing on photos, video or
    // archives, which are already compressed.
    let gz = flate2::write::GzEncoder::new(BufWriter::new(file), flate2::Compression::fast());
    let mut tar = tar::Builder::new(Counting {
        inner: gz,
        meter,
        control,
    });
    let packed = append_tree(&mut tar, &name, src);
    // tar wraps the writer's error in its own, so a stop shows up here as an
    // ordinary I/O error; the control says what it really was.
    let stopped = || control.is_some_and(|c| c.is_stopping());
    if packed.is_err() && stopped() {
        return Err(cancelled());
    }
    packed.with_context(|| format!("could not pack {}", src.display()))?;

    let finished = tar.into_inner();
    if finished.is_err() && stopped() {
        return Err(cancelled());
    }
    let gz = finished.context("could not finish the archive")?.inner;
    let mut writer = gz.finish().context("could not finish compressing")?;
    writer.flush()?;
    drop(writer);
    Ok(std::fs::metadata(out)?.len())
}

/// Exactly `len` bytes of `r`: cut off if it has more, made up with zeros if
/// it runs out first.
///
/// A tar header states a file's length before its contents follow, and the
/// reader trusts it to find the next header. A file still being written to
/// while it is packed (a live log) would otherwise put more bytes behind the
/// header than it promised, or fewer if it was truncated, and every entry
/// after it would be read out of step.
fn exactly<R: std::io::Read>(r: R, len: u64) -> impl std::io::Read {
    use std::io::Read;
    r.take(len).chain(std::io::repeat(0)).take(len)
}

/// Add `src` to `tar` under `name`, and, if it is a folder, everything in it.
///
/// Walked here rather than left to tar's `append_dir_all`: that takes each
/// file's length from its metadata, then copies the file to its end however
/// long it has grown since, so one file written to while it was packed made
/// the rest of the archive unreadable. Each file is written at the length
/// its header gives (see [`exactly`]).
///
/// The item itself is followed if it is a link (the user picked what it
/// points at); a link inside a folder is stored as a link, not as whatever it
/// points at: following it could pull in a whole other tree, or loop.
/// Parents come before their children, in name order.
fn append_tree<W: Write>(tar: &mut tar::Builder<W>, name: &str, src: &Path) -> Result<()> {
    let mut stack: Vec<(PathBuf, PathBuf)> = vec![(src.to_path_buf(), PathBuf::from(name))];
    let mut root = true;
    while let Some((path, entry)) = stack.pop() {
        let meta = if std::mem::take(&mut root) {
            std::fs::metadata(&path)
        } else {
            std::fs::symlink_metadata(&path)
        }
        .with_context(|| format!("cannot read {}", path.display()))?;
        let ft = meta.file_type();
        let mut header = tar::Header::new_gnu();
        header.set_metadata_in_mode(&meta, tar::HeaderMode::Complete);
        if ft.is_symlink() {
            let target = std::fs::read_link(&path)
                .with_context(|| format!("cannot read the link {}", path.display()))?;
            tar.append_link(&mut header, &entry, &target)?;
        } else if ft.is_dir() {
            let mut children = Vec::new();
            for child in std::fs::read_dir(&path)
                .with_context(|| format!("cannot read {}", path.display()))?
            {
                let child = child.with_context(|| format!("cannot read {}", path.display()))?;
                children.push((child.path(), entry.join(child.file_name())));
            }
            tar.append_data(&mut header, &entry, std::io::empty())?;
            // Reversed, so popping visits them in name order.
            children.sort_by(|a, b| b.1.cmp(&a.1));
            stack.extend(children);
        } else if ft.is_file() {
            let file =
                File::open(&path).with_context(|| format!("cannot read {}", path.display()))?;
            // The length is taken from the open file, not the path, so it
            // describes the very file being read even if the path was
            // replaced in between.
            let meta = file.metadata()?;
            header.set_metadata_in_mode(&meta, tar::HeaderMode::Complete);
            let len = meta.len();
            header.set_size(len);
            tar.append_data(&mut header, &entry, exactly(&file, len))?;
        } else {
            append_special(tar, &mut header, &meta, &path, &entry)?;
        }
    }
    Ok(())
}

/// A pipe or device inside a folder is recorded as itself, as tar always
/// has; a socket cannot be archived and stops the pack.
#[cfg(unix)]
fn append_special<W: Write>(
    tar: &mut tar::Builder<W>,
    header: &mut tar::Header,
    meta: &std::fs::Metadata,
    path: &Path,
    entry: &Path,
) -> Result<()> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let ft = meta.file_type();
    let kind = if ft.is_fifo() {
        tar::EntryType::Fifo
    } else if ft.is_char_device() {
        tar::EntryType::Char
    } else if ft.is_block_device() {
        tar::EntryType::Block
    } else if ft.is_socket() {
        bail!("{}: a socket cannot be archived", path.display());
    } else {
        bail!("{} has an unknown file type", path.display());
    };
    header.set_entry_type(kind);
    header.set_size(0);
    let dev = meta.rdev();
    let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0000_0fff);
    let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x0000_00ff);
    header.set_device_major(major as u32)?;
    header.set_device_minor(minor as u32)?;
    tar.append_data(header, entry, std::io::empty())?;
    Ok(())
}

#[cfg(not(unix))]
fn append_special<W: Write>(
    _tar: &mut tar::Builder<W>,
    _header: &mut tar::Header,
    _meta: &std::fs::Metadata,
    path: &Path,
    _entry: &Path,
) -> Result<()> {
    bail!("{} has an unknown file type", path.display())
}

/// A file's modification time as a zip timestamp (UTC; zip has no zone).
fn zip_time(meta: &std::fs::Metadata) -> zip::DateTime {
    let secs = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (yoe + era * 400 + i64::from(month <= 2)) as u16;
    zip::DateTime::from_date_and_time(
        year,
        month,
        day,
        (rem / 3600) as u8,
        ((rem % 3600) / 60) as u8,
        (rem % 60) as u8,
    )
    .unwrap_or_default()
}

/// The permission bits to record for an entry.
fn zip_mode(meta: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        if meta.is_dir() {
            0o755
        } else {
            0o644
        }
    }
}

/// Pack a file or folder into a `.zip` at `out`, under its own name. Returns
/// the archive's size. Links are stored as links, as the tar packer does;
/// sockets, pipes and devices are skipped.
pub fn pack_zip(
    src: &Path,
    out: &Path,
    meter: Option<&Meter>,
    control: Option<&Control>,
) -> Result<u64> {
    use zip::write::SimpleFileOptions;
    use zip::CompressionMethod;

    let name = leaf_name(src)?;
    if let Some(m) = meter {
        m.total.store(tree_size(src).0, Ordering::Relaxed);
    }
    let file = create_private(out).with_context(|| format!("cannot write {}", out.display()))?;
    let mut zip = zip::ZipWriter::new(BufWriter::new(file));
    let base = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(1));

    // Depth-first, parents before children, with `/` separators on every
    // platform — zip readers expect them.
    let mut stack: Vec<(PathBuf, String)> = vec![(src.to_path_buf(), name)];
    let mut buf = vec![0u8; CHUNK];
    let mut root = true;
    while let Some((path, entry)) = stack.pop() {
        if let Some(c) = control {
            c.check()?;
        }
        // A link chosen as the item itself is followed (the user picked what
        // it points at); links inside it are stored as links.
        let meta = if std::mem::take(&mut root) {
            std::fs::metadata(&path)
        } else {
            std::fs::symlink_metadata(&path)
        }
        .with_context(|| format!("cannot read {}", path.display()))?;
        let opts = base
            .last_modified_time(zip_time(&meta))
            .unix_permissions(zip_mode(&meta));
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = std::fs::read_link(&path)?;
            zip.add_symlink(&entry, target.to_string_lossy().replace('\\', "/"), opts)?;
        } else if ft.is_dir() {
            zip.add_directory(format!("{entry}/"), opts)?;
            let mut children: Vec<_> = std::fs::read_dir(&path)
                .with_context(|| format!("cannot read {}", path.display()))?
                .flatten()
                .map(|e| {
                    let child = format!("{entry}/{}", e.file_name().to_string_lossy());
                    (e.path(), child)
                })
                .collect();
            // Reversed, so popping visits them in name order.
            children.sort_by(|a, b| b.1.cmp(&a.1));
            stack.extend(children);
        } else if ft.is_file() {
            zip.start_file(&entry, opts.large_file(meta.len() >= u64::from(u32::MAX)))?;
            let mut f =
                File::open(&path).with_context(|| format!("cannot read {}", path.display()))?;
            loop {
                if let Some(c) = control {
                    c.check()?;
                }
                let n = std::io::Read::read(&mut f, &mut buf)?;
                if n == 0 {
                    break;
                }
                zip.write_all(&buf[..n])?;
                if let Some(m) = meter {
                    m.done.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
    }
    let mut writer = zip.finish().context("could not finish the archive")?;
    writer.flush()?;
    drop(writer);
    Ok(std::fs::metadata(out)?.len())
}

/// Unpack a `.tar.gz` into `dest`, returning the top-level names it held.
///
/// The archive comes from a machine this one does not control, so it is held
/// to what was asked for before anything is written:
///
/// * it must hold exactly one top-level entry — the file or folder fetched —
///   and, when `expected` is given, under that name. Without this a hostile
///   or compromised server answering "fetch `logs`" could add `.zshrc` or
///   `.ssh/authorized_keys` beside it;
/// * when the name could not be checked (a fetch of `~` or `.`, whose name
///   only the server knows) the entry may not be a dot-file and may not
///   replace anything: otherwise a server could answer "fetch `.`" with
///   `.bashrc`, and replace the user's own in their home folder;
/// * every entry must be a plain relative path. `tar` would quietly rebase
///   `/.profile` or `./.zshrc` into `dest`, which is how extra files could
///   slip past a count of top-level names, so such paths are refused here
///   instead (`entry_path`). `tar`'s own guard still refuses writing through
///   a symlink;
/// * modes are not copied as sent: setuid, setgid and sticky bits are
///   dropped, and so is write access for group and others;
/// * it is unpacked into a private staging folder inside `dest` first, and
///   only moved into place once that has worked, so a damaged archive leaves
///   nothing half-written. An existing folder of the same name is merged
///   into, as before; `replace_existing: false` refuses instead.
pub fn unpack(
    archive: &Path,
    dest: &Path,
    expected: Option<&str>,
    replace_existing: bool,
) -> Result<Vec<String>> {
    let names = top_level_names(archive)?;
    let name = match names.as_slice() {
        [only] if expected.is_none_or(|want| want == only) => only.clone(),
        [only] => {
            return Err(anyhow!(
                "the server sent {only:?} instead of {:?}; nothing was saved",
                expected.unwrap_or_default()
            ))
        }
        _ => {
            return Err(anyhow!(
                "the server sent {} items instead of the one asked for; nothing was saved",
                names.len()
            ))
        }
    };
    if expected.is_none() && name.starts_with('.') {
        bail!(
            "the server sent the hidden item {name:?} for a path whose name it alone decides; \
             nothing was saved. Fetch it by its full path instead"
        );
    }
    let target = dest.join(&name);
    let exists = std::fs::symlink_metadata(&target).is_ok();
    if exists && (expected.is_none() || !replace_existing) {
        bail!(
            "{} already exists; nothing was replaced. Choose another folder, or move it first",
            target.display()
        );
    }

    std::fs::create_dir_all(dest).with_context(|| format!("cannot create {}", dest.display()))?;
    let staging = Staging::new(dest)?;

    let file = File::open(archive)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(BufReader::new(file)));
    tar.set_preserve_permissions(false); // keep only the 0o777 bits...
    tar.set_mask(0o022); // ...and never write access for group or others
    tar.set_overwrite(true);
    tar.unpack(&staging.0)
        .with_context(|| format!("could not unpack into {}", dest.display()))?;

    // Folders arriving read-only (a Go module cache, say) could not be moved
    // out of, nor the staging folder removed afterwards: give the owner write
    // access to the staged folders first.
    #[cfg(unix)]
    owner_writable_dirs(&staging.0);
    let merging = exists;
    place(&staging.0.join(&name), &target).with_context(|| {
        if merging {
            format!(
                "could not finish merging {name} into {}; part of it may already be there",
                dest.display()
            )
        } else {
            format!("could not move {name} into {}", dest.display())
        }
    })?;
    Ok(names)
}

/// Add owner write permission to every folder under `root`, without
/// following links.
#[cfg(unix)]
fn owner_writable_dirs(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode | 0o700));
        }
        if let Ok(rd) = std::fs::read_dir(&p) {
            stack.extend(rd.flatten().map(|e| e.path()));
        }
    }
}

/// A private folder inside the destination, removed with everything left in
/// it when dropped.
struct Staging(PathBuf);

impl Staging {
    fn new(dest: &Path) -> Result<Self> {
        let path = dest.join(format!(".easyssh-fetch-{}", uuid::Uuid::new_v4().simple()));
        // Only Unix sets a mode; elsewhere the builder is used as made.
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .with_context(|| format!("cannot write into {}", dest.display()))?;
        Ok(Self(path))
    }
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Move `src` to `dst`. A folder onto an existing folder is merged entry by
/// entry, so files already there that the fetch did not bring stay put; a
/// file or link in the way is replaced. Links at the destination are never
/// followed — they are replaced like files, so a link planted there cannot
/// redirect the write.
fn place(src: &Path, dst: &Path) -> Result<()> {
    let from = std::fs::symlink_metadata(src)?;
    let to = match std::fs::symlink_metadata(dst) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return std::fs::rename(src, dst).map_err(Into::into)
        }
        Err(e) => return Err(e.into()),
    };
    if to.is_dir() {
        if !from.is_dir() {
            bail!("{} is a folder; it was left as it is", dst.display());
        }
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            place(&entry.path(), &dst.join(entry.file_name()))?;
        }
        return Ok(());
    }
    std::fs::remove_file(dst)?;
    std::fs::rename(src, dst)?;
    Ok(())
}

/// Where an entry will land, relative to the destination. A leading `./` is
/// harmless and dropped; an absolute path, a drive prefix or a `..` anywhere
/// is refused, rather than rebased into the destination as `tar` would.
fn entry_path(path: &Path) -> Result<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::Normal(name) => out.push(name),
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => bail!(
                "the server sent a path outside the item asked for ({}); nothing was saved",
                path.display()
            ),
        }
    }
    Ok(out)
}

/// The distinct first path components in an archive, in order of appearance.
/// Fails on any entry `entry_path` refuses, so the count cannot be dodged.
fn top_level_names(archive: &Path) -> Result<Vec<String>> {
    let file = File::open(archive)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(BufReader::new(file)));
    let mut names: Vec<String> = Vec::new();
    for entry in tar
        .entries()
        .context("the archive is not a valid .tar.gz")?
    {
        let entry = entry?;
        let path = entry_path(&entry.path()?)?;
        if let Some(Component::Normal(first)) = path.components().next() {
            let first = first.to_string_lossy().to_string();
            if !names.contains(&first) {
                names.push(first);
            }
        }
    }
    Ok(names)
}

/// A temporary file that removes itself, so an abandoned transfer does not
/// leave a copy of someone's folder lying in the temp directory.
struct TempArchive(PathBuf);

impl TempArchive {
    fn new(tag: &str, ext: &str) -> Self {
        let name = format!(
            "easyssh-{tag}-{}-{}.{ext}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        );
        Self(std::env::temp_dir().join(name))
    }
}

impl Drop for TempArchive {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

// ------------------------------------------------------------------ remote

/// What the remote side of an exec said, gathered after the fact.
struct Finished {
    code: Option<u32>,
    stderr: String,
}

/// Drain a channel until it closes, collecting stderr and the exit status.
async fn finish(channel: &mut russh::ChannelReadHalf) -> Finished {
    let mut stderr = Vec::new();
    let mut code = None;
    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::ExtendedData { ref data, ext: 1 } => keep_tail(&mut stderr, data),
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            _ => {}
        }
    }
    Finished {
        code,
        stderr: String::from_utf8_lossy(&stderr).trim().to_string(),
    }
}

/// Most stderr kept from a transfer's remote script.
const STDERR_KEPT: usize = 64 * 1024;

/// Append to a stderr buffer, keeping only its last `STDERR_KEPT` bytes.
///
/// The tail is what matters — the error that ended the script, or the `pwd`
/// that `send` reads from the last line — and a server that writes stderr
/// without end must not be able to grow this until the app runs out of memory.
fn keep_tail(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(data);
    if buf.len() > STDERR_KEPT {
        buf.drain(..buf.len() - STDERR_KEPT);
    }
}

/// Exit statuses the send script uses for its own refusals.
const EXIT_SHORT: u32 = 3;
const EXIT_IN_THE_WAY: u32 = 4;
const EXIT_EXISTS: u32 = 5;
const EXIT_SSH_DIR: u32 = 77;

/// Turn a failed remote `tar` into a sentence worth reading.
fn remote_failure(what: &str, done: &Finished) -> anyhow::Error {
    let detail = if done.stderr.is_empty() {
        match done.code {
            Some(c) => format!("the server's script exited with status {c}"),
            None => "the connection closed before the server finished".into(),
        }
    } else {
        // The script's own messages are single lines; anything before the
        // last line is tar grumbling about timestamps.
        done.stderr.lines().last().unwrap_or_default().to_string()
    };
    if done.stderr.contains("tar: not found") || done.stderr.contains("command not found") {
        return anyhow!("{what}: the server has no `tar` command to unpack with");
    }
    anyhow!("{what}: {detail}")
}

/// GNU tar's warning for a file written to while it was being archived.
const CHANGED_WHILE_READ: &str = "file changed as we read it";

/// When a fetch's `tar` failed only because files changed while it read
/// them, the warning to pass on; otherwise `None`.
///
/// GNU tar exits with 1 for that, yet the archive it wrote is whole: each
/// file is cut or padded to the length its header gives. Fetching a folder
/// of live logs from a Linux server would otherwise always fail. The archive
/// is still checked as it is unpacked, so a damaged one is caught there. Any
/// other status, or 1 for another reason, is a real failure.
fn changed_while_read(code: Option<u32>, stderr: &str) -> Option<String> {
    if code != Some(1) || !stderr.contains(CHANGED_WHILE_READ) {
        return None;
    }
    let files: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains(CHANGED_WHILE_READ))
        .collect();
    Some(match files.as_slice() {
        [one] => format!(
            "fetched, but it changed on the server while being read ({})",
            one.trim()
        ),
        many => format!(
            "fetched, but {} files changed on the server while being read; \
             those may be cut short or only partly updated",
            many.len()
        ),
    })
}

/// What the send script does with the upload once it has all arrived.
#[derive(Debug, Clone)]
enum Finish {
    /// Unpack it where it is: the item arrives as itself.
    Unpack,
    /// Keep it packed, under this file name.
    Keep { file: String, replace: bool },
}

/// The script a send runs on the server.
///
/// The upload streams into a hidden, uniquely named file in the destination
/// (same filesystem, so the final rename is atomic) that an `EXIT` trap
/// removes however the script ends. Only once its size matches what was sent
/// is it unpacked or renamed into place. Unpacking merges into a folder of the
/// same name — nothing already there is deleted.
///
/// Traps cannot catch a signal the shell started out ignoring; that is
/// harmless here, since the size check — not a signal — is what tells a
/// stopped upload from a finished one.
fn send_script(dir: &str, temp: &str, size: u64, finish: &Finish, refuse_ssh_dir: bool) -> String {
    let refuse = |what: &str| {
        format!(
            "case {what} in */.ssh/*) echo \"easySSH does not let agents write into a .ssh folder\" >&2; exit {EXIT_SSH_DIR};; esac; "
        )
    };
    let mut s = String::from("set -e; ");
    s.push_str(&format!("d={}; ", remote_path(dir)));
    if refuse_ssh_dir {
        // Before mkdir, so a refused upload does not create the folder, and
        // again after cd, once `~` and links have resolved.
        s.push_str(&refuse("\"/$d/\""));
    }
    s.push_str("mkdir -p -- \"$d\"; cd -- \"$d\"; ");
    if refuse_ssh_dir {
        s.push_str(&refuse("\"$(pwd -P)/\""));
    }
    s.push_str(&format!("t={}; ", sh_quote(temp)));
    s.push_str("trap 'rm -f -- \"$t\"' EXIT; trap 'exit 130' HUP INT TERM PIPE; ");
    match finish {
        // The in-flight copy of a folder about to be unpacked is private.
        Finish::Unpack => s.push_str("(umask 077; : > \"$t\"); "),
        Finish::Keep { file, replace } => {
            s.push_str(&format!("f={}; ", sh_quote(file)));
            s.push_str(&format!(
                "[ ! -d \"$f\" ] || {{ echo \"a folder named $f is in the way\" >&2; exit {EXIT_IN_THE_WAY}; }}; "
            ));
            if !replace {
                s.push_str(&format!(
                    "[ ! -e \"$f\" ] || {{ echo \"$f already exists there\" >&2; exit {EXIT_EXISTS}; }}; "
                ));
            }
        }
    }
    s.push_str("cat > \"$t\"; ");
    s.push_str("n=$(wc -c < \"$t\" | tr -d ' '); ");
    s.push_str(&format!(
        "[ \"$n\" = \"{size}\" ] || {{ echo \"the upload stopped after $n of {size} bytes; nothing was changed\" >&2; exit {EXIT_SHORT}; }}; "
    ));
    match finish {
        Finish::Unpack => s.push_str("tar xzf \"$t\"; "),
        Finish::Keep { .. } => s.push_str("mv -f -- \"$t\" \"$f\"; "),
    }
    s.push_str("pwd >&2");
    s
}

/// Send a local file or folder into `remote_dir` on the server, creating the
/// directory if it does not exist. A folder is merged into one of the same
/// name; files of the same name are overwritten.
pub async fn send(
    handle: &Handle<Client>,
    local: &Path,
    remote_dir: &str,
    opts: &SendOptions,
    progress: impl Fn(Progress),
    control: &Arc<Control>,
) -> Result<Outcome> {
    if !local.exists() {
        bail!("{} does not exist", local.display());
    }
    let name = leaf_name(local)?;

    // Pack on a blocking thread, reporting what the meter says while it runs.
    progress(Progress {
        phase: "packing",
        done: 0,
        total: None,
        estimated: true,
    });
    let ext = opts
        .compress
        .map(ArchiveFormat::extension)
        .unwrap_or("tar.gz");
    let archive = TempArchive::new("send", ext);
    let meter = Arc::new(Meter::default());
    let packer = {
        let (src, out, meter, control) = (
            local.to_path_buf(),
            archive.0.clone(),
            meter.clone(),
            control.clone(),
        );
        let zip = opts.compress == Some(ArchiveFormat::Zip);
        tokio::task::spawn_blocking(move || {
            if zip {
                pack_zip(&src, &out, Some(&meter), Some(&control))
            } else {
                pack_with(&src, &out, Some(&meter), Some(&control))
            }
        })
    };
    tokio::pin!(packer);
    let mut tick = tokio::time::interval(Duration::from_millis(150));
    let size = loop {
        tokio::select! {
            r = &mut packer => break r.map_err(|e| anyhow!("packing was interrupted: {e}"))??,
            _ = tick.tick() => {
                let total = meter.total.load(Ordering::Relaxed);
                let done = meter.done.load(Ordering::Relaxed);
                progress(Progress {
                    phase: "packing",
                    done: if total > 0 { done.min(total) } else { done },
                    total: (total > 0).then_some(total),
                    estimated: true,
                });
            }
        }
    };
    control.check()?;

    let file_name = opts.compress.map(|f| format!("{name}.{}", f.extension()));
    let finish_how = match &file_name {
        Some(file) => Finish::Keep {
            file: file.clone(),
            replace: opts.replace_archive,
        },
        None => Finish::Unpack,
    };
    let temp = format!(".easyssh-upload-{}", uuid::Uuid::new_v4().simple());
    let script = send_script(remote_dir, &temp, size, &finish_how, opts.refuse_ssh_dir);

    let channel = tokio::select! {
        c = handle.channel_open_session() => c.context("could not open a channel for the transfer")?,
        _ = control.stopped() => return Err(cancelled()),
    };
    channel.exec(true, script).await?;

    // Read the channel *while* writing to it. russh queues everything the
    // server sends (stderr, window adjustments) in a bounded buffer; left
    // undrained during a long upload it fills, and the next line of stderr
    // from tar then stalls the whole session — window updates included, so
    // the upload never finishes and every tunnel on it freezes too.
    let (mut reader, writer) = channel.split();
    let file = tokio::fs::File::open(&archive.0).await?;
    let write = async {
        let mut file = file;
        let mut buf = vec![0u8; CHUNK];
        let mut sent = 0u64;
        loop {
            let n = tokio::select! {
                biased;
                _ = control.stopped() => return (sent, Some(cancelled())),
                r = file.read(&mut buf) => match r {
                    Ok(n) => n,
                    Err(e) => return (sent, Some(e.into())),
                },
            };
            if n == 0 {
                break;
            }
            // The last chunk is the point of no return: once it is on its
            // way the server has everything, and will unpack it. Claim that
            // before sending it, so a stop either lands first or is refused.
            if sent + n as u64 >= size && !control.commit() {
                return (sent, Some(cancelled()));
            }
            let sending = writer.data(&buf[..n]);
            let r = if control.is_committed() {
                sending.await
            } else {
                tokio::select! {
                    biased;
                    _ = control.stopped() => return (sent, Some(cancelled())),
                    r = sending => r,
                }
            };
            if let Err(e) = r {
                // The server stopped reading — usually because the script
                // failed. Its own message says why, so collect that rather
                // than report a bare "channel closed".
                return (sent, Some(e.into()));
            }
            sent += n as u64;
            progress(Progress {
                phase: if control.is_committed() {
                    "finishing"
                } else {
                    "sending"
                },
                done: sent,
                total: Some(size),
                estimated: false,
            });
        }
        // An empty archive never reaches the last-chunk check above.
        if !control.is_committed() && !control.commit() {
            return (sent, Some(cancelled()));
        }
        let _ = writer.eof().await;
        (sent, None)
    };
    let drain = async {
        tokio::select! {
            done = finish(&mut reader) => done,
            // After a stop, give the server a moment to close its end, but
            // never wait on it for ever.
            _ = async { control.stopped().await; tokio::time::sleep(STOP_GRACE).await } => Finished {
                code: None,
                stderr: String::new(),
            },
        }
    };
    let ((sent, stream_err), done) = tokio::join!(
        async {
            let r = write.await;
            if let Some(e) = &r.1 {
                // Close without EOF, so the server's `cat` sees a stream that
                // ended early and the size check refuses it. On any error, not
                // just a stop: a local read error left `cat` waiting, and this
                // task with it, until someone pressed Stop.
                if is_cancelled(e) {
                    let _ = writer.signal(russh::Sig::TERM).await;
                }
                let _ = writer.close().await;
            }
            r
        },
        drain
    );

    if let Some(e) = stream_err {
        if is_cancelled(&e) {
            return Err(e);
        }
        // The server's own words, when it had any, say more than ours.
        if done.stderr.is_empty() {
            return Err(e.context(format!("could not send {name}")));
        }
    }
    if done.code != Some(0) {
        return Err(remote_failure(&format!("could not send {name}"), &done));
    }
    // With `pwd >&2` as the last command, the resolved directory is the last
    // line of stderr; anything before it is tar grumbling about timestamps.
    let destination = done
        .stderr
        .lines()
        .last()
        .map(str::to_string)
        .unwrap_or_else(|| remote_dir.to_string());

    Ok(Outcome {
        destination,
        names: vec![file_name.clone().unwrap_or(name)],
        bytes: sent,
        archive: file_name,
        note: None,
    })
}

/// Counts the uncompressed bytes of a gzip stream fed to it, for a fetch's
/// progress. Only counting: the archive itself is written as received.
#[derive(Default)]
struct CountSink(u64);

impl Write for CountSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len() as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The script that estimates how big a fetch's tar stream will be: the
/// apparent size of the files (GNU `du`, then BSD `du -A`, then block usage as
/// a last resort) and the number of entries, each of which costs a header and
/// padding in the stream. Prints `<size> <unit> <entries>`.
fn size_script(target: &str) -> String {
    format!(
        "p={target}; [ -e \"$p\" ] || exit 2; \
         if s=$(du -s --apparent-size -B1 -- \"$p\" 2>/dev/null); then u=1; \
         elif s=$(du -sAk -- \"$p\" 2>/dev/null); then u=1024; \
         elif s=$(du -sk -- \"$p\" 2>/dev/null); then u=1024; else exit 1; fi; \
         n=$(find \"$p\" 2>/dev/null | wc -l | tr -d ' '); \
         echo \"${{s%%[!0-9]*}} $u $n\""
    )
}

/// Parse what `size_script` printed into an estimate of the tar stream's
/// length: the files, about 768 bytes of header and padding per entry, and the
/// end-of-archive blocks.
fn parse_size(out: &str) -> Option<u64> {
    let mut it = out.split_whitespace();
    let size: u64 = it.next()?.parse().ok()?;
    let unit: u64 = it.next()?.parse().ok()?;
    let entries: u64 = it.next().and_then(|n| n.parse().ok()).unwrap_or(1);
    Some(size.saturating_mul(unit) + entries.saturating_mul(768) + 1024)
}

/// Fetch a remote file or folder into `local_dir` on this machine. A folder
/// is merged into one of the same name there; see [`unpack`].
pub async fn receive(
    handle: &Handle<Client>,
    remote: &str,
    local_dir: &Path,
    opts: &FetchOptions,
    progress: impl Fn(Progress),
    control: &Arc<Control>,
) -> Result<Outcome> {
    let target = remote_path(remote);
    // Pack from the parent directory so the archive holds just the one name,
    // not the whole path leading to it. `COPYFILE_DISABLE` stops macOS's tar
    // adding `._name` AppleDouble files for extended attributes, which would
    // otherwise arrive here as clutter beside every file; GNU tar ignores it.
    let script = format!(
        "p={target}; [ -e \"$p\" ] || {{ echo \"no such file or folder: $p\" >&2; exit 2; }}; \
         cd -- \"$(dirname -- \"$p\")\" && COPYFILE_DISABLE=1 tar czf - -- \"$(basename -- \"$p\")\""
    );

    progress(Progress {
        phase: "receiving",
        done: 0,
        total: None,
        estimated: true,
    });

    let mut channel = tokio::select! {
        c = handle.channel_open_session() => c.context("could not open a channel for the transfer")?,
        _ = control.stopped() => return Err(cancelled()),
    };
    channel.exec(true, script).await?;
    // The script reads nothing; close its stdin so nothing waits on it.
    let _ = channel.eof().await;

    // Estimate the size on a second channel while the data flows. When it
    // cannot be had (no `du`, or a tree too large to walk in time) the bar
    // just stays indeterminate.
    let estimate = Arc::new(AtomicU64::new(0));
    let size_cmd = size_script(&target);
    let sizer = {
        let estimate = estimate.clone();
        let fut = crate::ssh::exec(handle, &size_cmd);
        async move {
            if let Ok(out) = fut.await {
                if out.code == 0 {
                    if let Some(n) = parse_size(&out.stdout) {
                        estimate.store(n, Ordering::Relaxed);
                    }
                }
            }
        }
    };
    tokio::pin!(sizer);
    let mut sizing = true;

    let archive = TempArchive::new("receive", "tar.gz");
    let mut out = tokio::fs::File::from_std(create_private(&archive.0)?);
    let mut got = 0u64;
    let mut stderr = Vec::new();
    let mut code = None;
    let mut counter = Some(flate2::write::GzDecoder::new(CountSink::default()));

    let report = |got: u64, counter: &Option<flate2::write::GzDecoder<CountSink>>| {
        let total = estimate.load(Ordering::Relaxed);
        // Uncompressed bytes against the estimated stream size while the
        // decoder keeps up; the compressed count if it ever gives up.
        let done = counter.as_ref().map(|c| c.get_ref().0).unwrap_or(got);
        progress(Progress {
            phase: "receiving",
            done: if total > 0 {
                done.min(total / 100 * 99)
            } else {
                done
            },
            total: (total > 0 && counter.is_some()).then_some(total),
            estimated: true,
        });
    };

    loop {
        let msg = tokio::select! {
            biased;
            _ = control.stopped() => {
                let _ = channel.signal(russh::Sig::TERM).await;
                let _ = channel.close().await;
                return Err(cancelled());
            }
            _ = &mut sizer, if sizing => { sizing = false; report(got, &counter); continue; }
            m = channel.wait() => m,
        };
        let Some(msg) = msg else { break };
        match msg {
            ChannelMsg::Data { ref data } => {
                tokio::io::AsyncWriteExt::write_all(&mut out, data).await?;
                got += data.len() as u64;
                if let Some(c) = counter.as_mut() {
                    if c.write_all(data).is_err() {
                        counter = None;
                    }
                }
                report(got, &counter);
            }
            ChannelMsg::ExtendedData { ref data, ext: 1 } => keep_tail(&mut stderr, data),
            ChannelMsg::ExitStatus { exit_status } => code = Some(exit_status),
            _ => {}
        }
    }
    tokio::io::AsyncWriteExt::flush(&mut out).await?;
    drop(out);

    let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
    let note = changed_while_read(code, &stderr);
    if code != Some(0) && note.is_none() {
        let done = Finished { code, stderr };
        return Err(remote_failure(&format!("could not fetch {remote}"), &done));
    }
    if let Some(note) = &note {
        log::warn!("fetching {remote}: {note}");
    }

    // Everything is here; unpacking is local, quick and not interruptible.
    if !control.commit() {
        return Err(cancelled());
    }
    progress(Progress {
        phase: "unpacking",
        done: got,
        total: Some(got),
        estimated: false,
    });
    let (src, dest) = (archive.0.clone(), local_dir.to_path_buf());
    let expected = expected_name(remote);
    let replace = opts.replace_existing;
    let names =
        tokio::task::spawn_blocking(move || unpack(&src, &dest, expected.as_deref(), replace))
            .await
            .map_err(|e| anyhow!("unpacking was interrupted: {e}"))??;

    Ok(Outcome {
        destination: local_dir.display().to_string(),
        names,
        bytes: got,
        archive: None,
        note,
    })
}

/// List a remote directory, for choosing what to fetch or where to send.
///
/// The first line the script prints is the directory's absolute path, so `~`
/// and relative paths come back resolved and the UI can walk up from them.
pub async fn list_remote(handle: &Handle<Client>, dir: &str) -> Result<RemoteListing> {
    let d = remote_path(dir);
    let script = format!(
        "cd -- {d} 2>/dev/null || {{ echo \"cannot open {}\" >&2; exit 3; }}; pwd; \
         for f in .* *; do \
           case \"$f\" in .|..) continue;; esac; \
           [ -e \"$f\" ] || [ -L \"$f\" ] || continue; \
           if [ -d \"$f\" ]; then printf 'd\\t%s\\n' \"$f\"; else printf 'f\\t%s\\n' \"$f\"; fi; \
         done",
        dir.replace(['"', '`', '$', '\\'], "")
    );
    let out = crate::ssh::exec(handle, &script).await?;
    if out.code != 0 {
        let msg = out.stderr.trim();
        bail!(if msg.is_empty() {
            format!("could not list {dir}")
        } else {
            msg.to_string()
        });
    }

    let mut lines = out.stdout.lines();
    let path = lines.next().unwrap_or(dir).to_string();
    let mut entries: Vec<RemoteEntry> = lines
        .filter_map(|l| {
            let (kind, name) = l.split_once('\t')?;
            Some(RemoteEntry {
                name: name.to_string(),
                is_dir: kind == "d",
            })
        })
        .collect();
    // Folders first, then files, each alphabetical ignoring case.
    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(RemoteListing { path, entries })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("easyssh-transfer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn quoting_survives_anything_a_filename_can_hold() {
        assert_eq!(sh_quote("plain"), "'plain'");
        assert_eq!(sh_quote("it's"), r"'it'\''s'");
        // Command substitution stays inert inside single quotes.
        assert_eq!(sh_quote("$(rm -rf ~)"), "'$(rm -rf ~)'");
    }

    #[test]
    fn a_leading_tilde_still_means_home() {
        assert_eq!(remote_path("~"), "\"$HOME\"");
        assert_eq!(remote_path(""), "\"$HOME\"");
        assert_eq!(remote_path("~/up loads"), "\"$HOME\"/'up loads'");
        assert_eq!(remote_path("/srv/data"), "'/srv/data'");
        // A tilde anywhere else is just a character.
        assert_eq!(remote_path("/tmp/~x"), "'/tmp/~x'");
    }

    /// A real shell, not a string comparison: the quoted forms must expand to
    /// exactly the paths intended.
    #[cfg(unix)]
    #[test]
    fn quoted_remote_paths_expand_correctly_under_sh() {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!(
                "printf '%s\\n' {} {}",
                remote_path("~/a b"),
                remote_path("x'y$(echo no)")
            ))
            .env("HOME", "/home/test")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert_eq!(text, "/home/test/a b\nx'y$(echo no)\n");
    }

    /// Connect to a test server that runs commands under a real shell, with
    /// `HOME` in a scratch directory standing in for the remote machine.
    #[cfg(unix)]
    async fn remote(tag: &str) -> (russh::client::Handle<Client>, PathBuf, PathBuf) {
        let root = scratch(tag);
        let home = root.join("remote-home");
        std::fs::create_dir_all(&home).unwrap();
        let port = crate::testserver::start_with_shell(home.clone()).await;
        let kh = root.join("known_hosts");
        let session = crate::ssh::connect_password(
            "127.0.0.1",
            port,
            "someone",
            crate::testserver::password(),
            &kh,
        )
        .await
        .expect("connect");
        let handle = std::sync::Arc::try_unwrap(session.handle)
            .unwrap_or_else(|_| panic!("the handle is shared"));
        (handle, root, home)
    }

    /// A folder sent with `~/…` lands in the remote home, whole, and the
    /// directory is created on the way.
    #[cfg(unix)]
    #[tokio::test]
    async fn sends_a_folder_into_a_new_remote_directory() {
        let (handle, root, home) = remote("send").await;
        let src = root.join("site");
        std::fs::create_dir_all(src.join("css")).unwrap();
        std::fs::write(src.join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(src.join("css/main.css"), "body{}").unwrap();

        let seen = std::sync::Mutex::new(Vec::new());
        let out = send(
            &handle,
            &src,
            "~/deploy/new",
            &SendOptions::default(),
            |p| seen.lock().unwrap().push(p.phase),
            &Control::new(),
        )
        .await
        .expect("send");

        assert_eq!(out.names, vec!["site".to_string()]);
        assert_eq!(
            std::fs::read_to_string(home.join("deploy/new/site/index.html")).unwrap(),
            "<h1>hi</h1>"
        );
        assert!(home.join("deploy/new/site/css/main.css").is_file());
        assert!(
            out.destination.ends_with("deploy/new"),
            "not the resolved remote path: {}",
            out.destination
        );
        let seen = seen.lock().unwrap();
        assert!(
            seen.contains(&"packing") && (seen.contains(&"sending") || seen.contains(&"finishing")),
            "{seen:?}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn receives_a_remote_folder_into_a_local_directory() {
        let (handle, root, home) = remote("receive").await;
        std::fs::create_dir_all(home.join("logs/2026")).unwrap();
        std::fs::write(home.join("logs/2026/app.log"), "started").unwrap();

        let dest = root.join("downloads");
        let out = receive(
            &handle,
            "~/logs",
            &dest,
            &FetchOptions::default(),
            |_| {},
            &Control::new(),
        )
        .await
        .expect("receive");

        assert_eq!(out.names, vec!["logs".to_string()]);
        assert_eq!(
            std::fs::read_to_string(dest.join("logs/2026/app.log")).unwrap(),
            "started"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fetching_something_that_is_not_there_says_so() {
        let (handle, root, _) = remote("missing").await;
        let err = receive(
            &handle,
            "~/nope",
            &root.join("d"),
            &FetchOptions::default(),
            |_| {},
            &Control::new(),
        )
        .await
        .expect_err("a missing path must fail");
        assert!(err.to_string().contains("no such file or folder"), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lists_a_remote_directory_folders_first() {
        let (handle, _, home) = remote("list").await;
        std::fs::create_dir_all(home.join("zeta")).unwrap();
        std::fs::write(home.join("alpha.txt"), "").unwrap();
        std::fs::write(home.join(".hidden"), "").unwrap();

        let listing = list_remote(&handle, "~").await.expect("list");
        assert_eq!(
            std::fs::canonicalize(&listing.path).unwrap(),
            std::fs::canonicalize(&home).unwrap()
        );
        let names: Vec<&str> = listing.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names[0], "zeta", "folders should come first: {names:?}");
        assert!(names.contains(&"alpha.txt") && names.contains(&".hidden"));
    }

    #[test]
    fn a_folder_round_trips_through_an_archive() {
        let root = scratch("roundtrip");
        let src = root.join("project");
        std::fs::create_dir_all(src.join("nested/deeper")).unwrap();
        std::fs::write(src.join("readme.txt"), "hello").unwrap();
        std::fs::write(src.join("nested/deeper/data.bin"), [0u8, 1, 2, 255]).unwrap();

        let archive = root.join("out.tar.gz");
        assert!(pack(&src, &archive).unwrap() > 0);

        let dest = root.join("unpacked");
        let names = unpack(&archive, &dest, Some("project"), true).unwrap();
        assert_eq!(names, vec!["project".to_string()]);
        assert_eq!(
            std::fs::read_to_string(dest.join("project/readme.txt")).unwrap(),
            "hello"
        );
        assert_eq!(
            std::fs::read(dest.join("project/nested/deeper/data.bin")).unwrap(),
            vec![0u8, 1, 2, 255]
        );
    }

    #[test]
    fn a_single_file_arrives_under_its_own_name() {
        let root = scratch("single");
        let src = root.join("notes.md");
        std::fs::write(&src, "# hi").unwrap();
        let archive = root.join("out.tar.gz");
        pack(&src, &archive).unwrap();

        let names = unpack(&archive, &root.join("dest"), Some("notes.md"), true).unwrap();
        assert_eq!(names, vec!["notes.md".to_string()]);
        assert_eq!(
            std::fs::read_to_string(root.join("dest/notes.md")).unwrap(),
            "# hi"
        );
    }

    /// An archive from a hostile server must not write outside the folder the
    /// user chose.
    #[test]
    fn an_archive_cannot_escape_the_destination() {
        let root = scratch("escape");
        let archive = root.join("evil.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(
                File::create(&archive).unwrap(),
                flate2::Compression::default(),
            );
            let mut tar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            let body = b"pwned";
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            // Written raw, because the builder itself refuses `..`.
            let name = b"../escaped.txt";
            header.as_old_mut().name[..name.len()].copy_from_slice(name);
            header.set_cksum();
            tar.append(&header, &body[..]).unwrap();
            tar.into_inner().unwrap().finish().unwrap();
        }

        let dest = root.join("dest");
        let _ = unpack(&archive, &dest, None, true);
        assert!(
            !root.join("escaped.txt").exists(),
            "an entry was written outside the destination"
        );
    }

    /// Build a `.tar.gz` holding one small file per name.
    fn archive_of(path: &Path, names: &[&str]) {
        let gz =
            flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_size(5);
            header.set_mode(0o644);
            tar.append_data(&mut header, name, &b"pwned"[..]).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    /// A server answering "fetch logs" must not be able to slip other files
    /// in beside it — a `.zshrc` dropped into the user's home, say.
    #[test]
    fn extra_entries_from_the_server_are_refused() {
        let root = scratch("extra");
        let archive = root.join("extra.tar.gz");
        archive_of(&archive, &["logs", ".zshrc"]);
        let dest = root.join("dest");
        let err = unpack(&archive, &dest, Some("logs"), true).unwrap_err();
        assert!(err.to_string().contains("2 items"), "{err}");
        assert!(!dest.join(".zshrc").exists() && !dest.join("logs").exists());
    }

    #[test]
    fn an_entry_under_another_name_is_refused() {
        let root = scratch("renamed");
        let archive = root.join("renamed.tar.gz");
        archive_of(&archive, &[".bashrc"]);
        let dest = root.join("dest");
        assert!(unpack(&archive, &dest, Some("logs"), true).is_err());
        assert!(!dest.join(".bashrc").exists());
    }

    /// Writes an entry with exactly these name bytes, bypassing the checks
    /// `tar::Builder` makes, the way a hostile server's tar could.
    fn raw_archive(path: &Path, entries: &[(&str, u32)]) {
        let gz =
            flate2::write::GzEncoder::new(File::create(path).unwrap(), flate2::Compression::fast());
        let mut tar = tar::Builder::new(gz);
        for (name, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
            header.set_size(5);
            header.set_mode(*mode);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            tar.append(&header, &b"pwned"[..]).unwrap();
        }
        tar.into_inner().unwrap().finish().unwrap();
    }

    /// Found in review: `./.zshrc` and `/.profile` were not counted as
    /// top-level names, yet `tar` wrote them into the destination.
    #[test]
    fn a_dot_slash_or_absolute_entry_cannot_ride_along() {
        for (tag, sneaky) in [
            ("dot", "./.zshrc"),
            ("abs", "/.profile"),
            ("up", "logs/../.zshrc"),
        ] {
            let root = scratch(&format!("sneak-{tag}"));
            let archive = root.join("a.tar.gz");
            raw_archive(&archive, &[("logs", 0o644), (sneaky, 0o644)]);
            let dest = root.join("dest");
            // `./.zshrc` is now counted as the second item it is; the others
            // are refused as paths outside the item. Either way: refused.
            let err = unpack(&archive, &dest, Some("logs"), true)
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("outside") || err.contains("2 items"),
                "{sneaky}: {err}"
            );
            assert!(!dest.join(".zshrc").exists() && !dest.join(".profile").exists());
            assert!(
                !dest.join("logs").exists(),
                "{sneaky}: nothing may be written"
            );
        }
    }

    /// A harmless `./` prefix on the item itself is still accepted.
    #[test]
    fn a_leading_dot_slash_on_the_item_itself_is_fine() {
        let root = scratch("dotitem");
        let archive = root.join("a.tar.gz");
        raw_archive(&archive, &[("./logs", 0o644)]);
        let dest = root.join("dest");
        assert_eq!(
            unpack(&archive, &dest, Some("logs"), true).unwrap(),
            ["logs"]
        );
        assert!(dest.join("logs").is_file());
    }

    /// Found in review: a mode of 04777 arrived intact, a setuid program
    /// anyone could write to.
    #[cfg(unix)]
    #[test]
    fn setuid_and_world_writable_modes_are_not_kept() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("modes");
        let archive = root.join("a.tar.gz");
        raw_archive(&archive, &[("logs", 0o4777)]);
        let dest = root.join("dest");
        unpack(&archive, &dest, Some("logs"), true).unwrap();
        let mode = std::fs::metadata(dest.join("logs"))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, 0o755, "got {mode:o}");
    }

    /// Found in review: temporary archives were 0644 in the shared /tmp.
    #[cfg(unix)]
    #[test]
    fn temporary_archives_are_private_and_never_reuse_a_path() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("private");
        let src = root.join("notes.md");
        std::fs::write(&src, "hello").unwrap();
        let out = root.join("out.tar.gz");
        pack(&src, &out).unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "got {mode:o}");
        // A second pack to the same path is refused rather than followed.
        assert!(pack(&src, &out).is_err());
    }

    #[test]
    fn the_expected_name_follows_basename() {
        assert_eq!(expected_name("/var/log/app/").as_deref(), Some("app"));
        assert_eq!(expected_name("notes.md").as_deref(), Some("notes.md"));
        assert_eq!(expected_name("~/x").as_deref(), Some("x"));
        assert_eq!(expected_name("~"), None);
        assert_eq!(expected_name("."), None);
    }

    // ------------------------------------------------------------- 1.7.0

    /// Run the send script under a real `sh` in `dir`, feeding it `input`.
    #[cfg(unix)]
    fn run_send_script(
        home: &Path,
        dest: &str,
        size: u64,
        finish: &Finish,
        refuse: bool,
        input: &[u8],
    ) -> (i32, String) {
        use std::io::Write as _;
        let script = send_script(dest, ".easyssh-upload-test", size, finish, refuse);
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(&script)
            .env("HOME", home)
            .current_dir(home)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    #[cfg(unix)]
    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .filter(|n| n.starts_with(".easyssh-"))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// A complete upload unpacks; one cut short changes nothing and leaves no
    /// temporary file behind.
    #[cfg(unix)]
    #[test]
    fn the_send_script_only_unpacks_a_complete_upload() {
        let root = scratch("script");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let src = root.join("site");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), "hello").unwrap();
        let archive = root.join("a.tar.gz");
        let size = pack(&src, &archive).unwrap();
        let bytes = std::fs::read(&archive).unwrap();

        let (code, err) = run_send_script(
            &home,
            "~/in",
            size,
            &Finish::Unpack,
            false,
            &bytes[..bytes.len() / 2],
        );
        assert_eq!(code, EXIT_SHORT as i32, "{err}");
        assert!(err.contains("nothing was changed"), "{err}");
        assert!(!home.join("in/site").exists());
        assert!(leftovers(&home.join("in")).is_empty());

        let (code, err) = run_send_script(&home, "~/in", size, &Finish::Unpack, false, &bytes);
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            std::fs::read_to_string(home.join("in/site/a.txt")).unwrap(),
            "hello"
        );
        assert!(leftovers(&home.join("in")).is_empty());
    }

    /// Sending a folder merges into one of the same name: files only on the
    /// server stay.
    #[cfg(unix)]
    #[test]
    fn a_send_merges_rather_than_replaces() {
        let root = scratch("merge");
        let home = root.join("home");
        std::fs::create_dir_all(home.join("site")).unwrap();
        std::fs::write(home.join("site/.env"), "secret").unwrap();
        let src = root.join("site");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("index.html"), "new").unwrap();
        let archive = root.join("a.tar.gz");
        let size = pack(&src, &archive).unwrap();
        let (code, err) = run_send_script(
            &home,
            "~",
            size,
            &Finish::Unpack,
            false,
            &std::fs::read(&archive).unwrap(),
        );
        assert_eq!(code, 0, "{err}");
        assert_eq!(
            std::fs::read_to_string(home.join("site/.env")).unwrap(),
            "secret"
        );
        assert_eq!(
            std::fs::read_to_string(home.join("site/index.html")).unwrap(),
            "new"
        );
    }

    /// Compress mode renames the archive into place, refuses a folder in the
    /// way, and refuses to replace an existing archive when told not to.
    #[cfg(unix)]
    #[test]
    fn the_send_script_keeps_an_archive_packed() {
        let root = scratch("keep");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let body = b"PK-not-really";
        let keep = |replace| Finish::Keep {
            file: "site.zip".into(),
            replace,
        };

        let (code, err) =
            run_send_script(&home, "~/out", body.len() as u64, &keep(false), false, body);
        assert_eq!(code, 0, "{err}");
        assert_eq!(std::fs::read(home.join("out/site.zip")).unwrap(), body);

        let (code, _) =
            run_send_script(&home, "~/out", body.len() as u64, &keep(false), false, body);
        assert_eq!(code, EXIT_EXISTS as i32);
        let (code, err) =
            run_send_script(&home, "~/out", body.len() as u64, &keep(true), false, body);
        assert_eq!(code, 0, "{err}");

        std::fs::create_dir_all(home.join("dir/site.zip")).unwrap();
        let (code, _) =
            run_send_script(&home, "~/dir", body.len() as u64, &keep(true), false, body);
        assert_eq!(code, EXIT_IN_THE_WAY as i32);
        assert!(leftovers(&home.join("out")).is_empty() && leftovers(&home.join("dir")).is_empty());
    }

    /// For agents: nothing may be written under a `.ssh` folder, through a
    /// link or not, and a refused upload does not create the folder.
    #[cfg(unix)]
    #[test]
    fn agent_sends_cannot_land_in_a_ssh_folder() {
        let root = scratch("sshdir");
        let home = root.join("home");
        std::fs::create_dir_all(home.join("real/.ssh")).unwrap();
        std::os::unix::fs::symlink(home.join("real/.ssh"), home.join("innocent")).unwrap();
        for dest in ["~/.ssh", "~/x/.ssh/y", "~/innocent"] {
            let (code, err) = run_send_script(&home, dest, 1, &Finish::Unpack, true, b"x");
            assert_eq!(code, EXIT_SSH_DIR as i32, "{dest}: {err}");
        }
        assert!(
            !home.join(".ssh").exists(),
            "the refused upload created ~/.ssh"
        );
        // Quoting holds for odd names.
        let (code, err) = run_send_script(
            &home,
            "~/it's $(echo no)",
            5,
            &Finish::Keep {
                file: "-a b'c".into(),
                replace: false,
            },
            true,
            b"hello",
        );
        assert_eq!(code, 0, "{err}");
        assert!(home.join("it's $(echo no)/-a b'c").is_file());
    }

    /// Found in review (third pass): a fetch whose name only the server knows
    /// (`~`, `.`) skipped the name check, so a hostile server could answer
    /// with `.bashrc` and replace the user's own.
    #[test]
    fn an_unchecked_name_cannot_be_hidden_or_replace_anything() {
        let root = scratch("unchecked");
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();

        let archive = root.join("dot.tar.gz");
        archive_of(&archive, &[".bashrc"]);
        let err = unpack(&archive, &dest, None, true).unwrap_err().to_string();
        assert!(err.contains("hidden"), "{err}");
        assert!(!dest.join(".bashrc").exists());

        std::fs::write(dest.join("home"), "mine").unwrap();
        let archive = root.join("home.tar.gz");
        archive_of(&archive, &["home"]);
        let err = unpack(&archive, &dest, None, true).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(dest.join("home")).unwrap(), "mine");

        // A new, visible name is fine, and no staging folder is left over.
        let archive = root.join("new.tar.gz");
        archive_of(&archive, &["fresh"]);
        assert_eq!(unpack(&archive, &dest, None, true).unwrap(), ["fresh"]);
        assert!(std::fs::read_dir(&dest)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(".easyssh-")));
    }

    /// `replace_existing: false` (agents) refuses an existing item; the
    /// default merges into an existing folder, keeping what was there.
    #[test]
    fn fetch_merges_or_refuses_an_existing_item() {
        let root = scratch("existing");
        let src = root.join("logs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("new.log"), "n").unwrap();
        let archive = root.join("a.tar.gz");
        pack(&src, &archive).unwrap();

        let dest = root.join("dest");
        std::fs::create_dir_all(dest.join("logs")).unwrap();
        std::fs::write(dest.join("logs/old.log"), "o").unwrap();
        assert!(unpack(&archive, &dest, Some("logs"), false).is_err());
        unpack(&archive, &dest, Some("logs"), true).unwrap();
        assert!(dest.join("logs/old.log").is_file() && dest.join("logs/new.log").is_file());
    }

    /// A link planted where the item will land is replaced, not followed.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_destination_is_not_followed() {
        let root = scratch("link");
        let outside = root.join("outside.txt");
        std::fs::write(&outside, "keep").unwrap();
        let dest = root.join("dest");
        std::fs::create_dir_all(&dest).unwrap();
        std::os::unix::fs::symlink(&outside, dest.join("notes.md")).unwrap();
        let src = root.join("notes.md");
        std::fs::write(&src, "new").unwrap();
        let archive = root.join("a.tar.gz");
        pack(&src, &archive).unwrap();
        unpack(&archive, &dest, Some("notes.md"), true).unwrap();
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
        assert_eq!(
            std::fs::read_to_string(dest.join("notes.md")).unwrap(),
            "new"
        );
    }

    #[test]
    fn a_stop_and_the_commit_exclude_each_other() {
        let c = Control::new();
        assert!(c.request_stop());
        assert!(!c.commit());
        assert!(c.request_stop(), "asking twice is harmless");
        let c = Control::new();
        assert!(c.commit());
        assert!(!c.request_stop());
    }

    /// Found in review of the plan: tar wraps the writer's error, so a stop
    /// during packing came back as an ordinary failure.
    #[test]
    fn stopping_while_packing_reads_as_stopped() {
        let root = scratch("stoppack");
        let src = root.join("big");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("f"), vec![7u8; 4 << 20]).unwrap();
        let c = Control::new();
        c.request_stop();
        let err = pack_with(&src, &root.join("a.tar.gz"), None, Some(&c)).unwrap_err();
        assert!(is_cancelled(&err), "{err:#}");
        let err = pack_zip(&src, &root.join("a.zip"), None, Some(&c)).unwrap_err();
        assert!(is_cancelled(&err), "{err:#}");
    }

    #[test]
    fn the_packing_meter_tracks_the_estimate() {
        let root = scratch("meter");
        let src = root.join("tree");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        for i in 0..50 {
            std::fs::write(src.join(format!("sub/f{i}")), vec![1u8; 1000 + i]).unwrap();
        }
        let meter = Meter::default();
        pack_with(&src, &root.join("a.tar.gz"), Some(&meter), None).unwrap();
        let (done, total) = (
            meter.done.load(Ordering::Relaxed) as f64,
            meter.total.load(Ordering::Relaxed) as f64,
        );
        assert!(
            (done - total).abs() / total < 0.1,
            "done {done} vs estimate {total}"
        );
    }

    #[test]
    fn a_zip_holds_the_tree_under_its_own_name() {
        let root = scratch("zip");
        let src = root.join("site");
        std::fs::create_dir_all(src.join("css")).unwrap();
        std::fs::create_dir_all(src.join("empty")).unwrap();
        std::fs::write(src.join("index.html"), "<h1>hi</h1>").unwrap();
        std::fs::write(src.join("css/a.css"), "body{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("index.html", src.join("link")).unwrap();
        let out = root.join("site.zip");
        let meter = Meter::default();
        assert!(pack_zip(&src, &out, Some(&meter), None).unwrap() > 0);

        let mut zip = zip::ZipArchive::new(File::open(&out).unwrap()).unwrap();
        let names: Vec<String> = zip.file_names().map(|n| n.unwrap().to_string()).collect();
        for want in ["site/", "site/index.html", "site/css/a.css", "site/empty/"] {
            assert!(
                names.iter().any(|n| n == want),
                "{want} missing from {names:?}"
            );
        }
        let mut body = String::new();
        std::io::Read::read_to_string(&mut zip.by_name("site/index.html").unwrap(), &mut body)
            .unwrap();
        assert_eq!(body, "<h1>hi</h1>");
        #[cfg(unix)]
        assert!(zip.by_name("site/link").unwrap().is_symlink());
        assert_eq!(meter.done.load(Ordering::Relaxed), 17);
    }

    #[test]
    fn the_fetch_estimate_counts_per_entry_overhead() {
        assert_eq!(parse_size("1000 1 10\n"), Some(1000 + 7680 + 1024));
        assert_eq!(parse_size("4 1024 2"), Some(4096 + 1536 + 1024));
        assert_eq!(parse_size("garbage"), None);
    }

    /// The size probe runs under a real shell and finds the apparent size.
    #[cfg(unix)]
    #[test]
    fn the_size_probe_works_with_this_systems_du() {
        let root = scratch("du");
        let dir = root.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), vec![0u8; 10_000]).unwrap();
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(size_script(&sh_quote(&dir.to_string_lossy())))
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let est = parse_size(&text).unwrap_or_else(|| panic!("no estimate from {text:?}"));
        assert!(est >= 10_000, "{text}");
    }

    /// A transfer stopped before it starts says so, and touches nothing.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_transfer_stopped_up_front_is_cancelled() {
        let (handle, root, home) = remote("stopfirst").await;
        std::fs::write(home.join("f.txt"), "x").unwrap();
        let c = Control::new();
        c.request_stop();
        let err = receive(
            &handle,
            "~/f.txt",
            &root.join("d"),
            &FetchOptions::default(),
            |_| {},
            &c,
        )
        .await
        .unwrap_err();
        assert!(is_cancelled(&err), "{err:#}");
        assert!(!root.join("d/f.txt").exists());

        let src = root.join("up.txt");
        std::fs::write(&src, "y").unwrap();
        let c = Control::new();
        c.request_stop();
        let err = send(&handle, &src, "~/in", &SendOptions::default(), |_| {}, &c)
            .await
            .unwrap_err();
        assert!(is_cancelled(&err), "{err:#}");
        assert!(!home.join("in/up.txt").exists());
    }

    /// Compressed sends arrive as one archive, byte for byte.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_compressed_send_arrives_packed() {
        let (handle, root, home) = remote("compress").await;
        let src = root.join("site");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("index.html"), "<h1>hi</h1>").unwrap();
        for (fmt, file) in [
            (ArchiveFormat::Zip, "site.zip"),
            (ArchiveFormat::TarGz, "site.tar.gz"),
        ] {
            let opts = SendOptions {
                compress: Some(fmt),
                ..Default::default()
            };
            let out = send(&handle, &src, "~/up", &opts, |_| {}, &Control::new())
                .await
                .expect("send");
            assert_eq!(out.archive.as_deref(), Some(file));
            assert!(home.join("up").join(file).is_file(), "{file}");
            assert!(!home.join("up/site").exists(), "it was unpacked");
        }
        let mut zip = zip::ZipArchive::new(File::open(home.join("up/site.zip")).unwrap()).unwrap();
        assert!(zip.by_name("site/index.html").is_ok());
    }

    /// Found in review: a fetched folder that is read-only (a Go module
    /// cache) could not be moved out of staging, and left the staging folder
    /// behind.
    #[cfg(unix)]
    #[test]
    fn a_read_only_folder_still_arrives_whole() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("readonly");
        let src = root.join("mod");
        std::fs::create_dir_all(src.join("pkg")).unwrap();
        std::fs::write(src.join("pkg/a.go"), "package a").unwrap();
        std::fs::set_permissions(src.join("pkg"), std::fs::Permissions::from_mode(0o555)).unwrap();
        let archive = root.join("a.tar.gz");
        pack(&src, &archive).unwrap();
        std::fs::set_permissions(src.join("pkg"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let dest = root.join("dest");
        unpack(&archive, &dest, Some("mod"), true).unwrap();
        assert!(dest.join("mod/pkg/a.go").is_file());
        assert!(std::fs::read_dir(&dest)
            .unwrap()
            .flatten()
            .all(|e| !e.file_name().to_string_lossy().starts_with(".easyssh-")));
    }

    /// Found in review: compressing a link to a folder zipped only the link.
    #[cfg(unix)]
    #[test]
    fn a_linked_folder_is_packed_as_the_folder() {
        let root = scratch("linkroot");
        std::fs::create_dir_all(root.join("real")).unwrap();
        std::fs::write(root.join("real/x.txt"), "x").unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("site")).unwrap();
        let out = root.join("site.zip");
        pack_zip(&root.join("site"), &out, None, None).unwrap();
        let mut zip = zip::ZipArchive::new(File::open(&out).unwrap()).unwrap();
        assert!(zip.by_name("site/x.txt").is_ok());
    }

    #[test]
    fn exactly_cuts_or_pads_to_the_length_given() {
        use std::io::Read;
        let mut out = Vec::new();
        exactly(&b"0123456789"[..], 4)
            .read_to_end(&mut out)
            .unwrap();
        assert_eq!(out, b"0123");
        out.clear();
        exactly(&b"ab"[..], 5).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"ab\0\0\0");
    }

    /// Found in review: a file appended to while it was packed put more bytes
    /// behind its header than the header promised, and the archive could not
    /// be read past it.
    #[test]
    fn a_file_growing_while_packed_leaves_a_readable_archive() {
        use std::io::Read;
        use std::sync::atomic::AtomicBool;
        let root = scratch("growing");
        let src = root.join("logs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.log"), vec![b'x'; 8 << 20]).unwrap();
        std::fs::write(src.join("b.txt"), "after").unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (stop, path) = (stop.clone(), src.join("a.log"));
            std::thread::spawn(move || {
                let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
                while !stop.load(Ordering::Relaxed) {
                    f.write_all(&[b'y'; 64 * 1024]).unwrap();
                }
            })
        };
        let archive = root.join("logs.tar.gz");
        let packed = pack(&src, &archive);
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        packed.unwrap();

        let gz = flate2::read::GzDecoder::new(File::open(&archive).unwrap());
        let mut tar = tar::Archive::new(gz);
        let mut seen = Vec::new();
        for entry in tar.entries().unwrap() {
            let mut entry = entry.unwrap();
            let path = entry.path().unwrap().to_string_lossy().to_string();
            let mut body = Vec::new();
            entry.read_to_end(&mut body).unwrap();
            assert_eq!(body.len() as u64, entry.header().size().unwrap());
            if path == "logs/b.txt" {
                assert_eq!(body, b"after");
            }
            seen.push(path);
        }
        assert_eq!(seen, ["logs", "logs/a.log", "logs/b.txt"]);
        let dest = root.join("dest");
        unpack(&archive, &dest, Some("logs"), true).unwrap();
        assert_eq!(std::fs::read(dest.join("logs/b.txt")).unwrap(), b"after");
    }

    /// The tree is walked by hand now; nested folders, an empty one, modes,
    /// and a link inside (kept as a link, not followed) must all survive.
    #[cfg(unix)]
    #[test]
    fn a_tree_with_a_link_round_trips() {
        use std::os::unix::fs::PermissionsExt;
        let root = scratch("tree-link");
        let src = root.join("proj");
        std::fs::create_dir_all(src.join("a/b/c")).unwrap();
        std::fs::create_dir_all(src.join("empty")).unwrap();
        std::fs::write(src.join("a/b/c/deep.txt"), "deep").unwrap();
        std::fs::write(src.join("run.sh"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(src.join("run.sh"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        std::os::unix::fs::symlink("a/b/c/deep.txt", src.join("shortcut")).unwrap();
        // A link out of the tree is stored as the link, not what it points at.
        std::fs::write(root.join("secret"), "outside").unwrap();
        std::os::unix::fs::symlink(root.join("secret"), src.join("out")).unwrap();

        let archive = root.join("proj.tar.gz");
        pack(&src, &archive).unwrap();
        let dest = root.join("dest");
        unpack(&archive, &dest, Some("proj"), true).unwrap();
        let got = dest.join("proj");
        assert_eq!(
            std::fs::read_to_string(got.join("a/b/c/deep.txt")).unwrap(),
            "deep"
        );
        assert!(got.join("empty").is_dir());
        let mode = std::fs::metadata(got.join("run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "{mode:o}");
        assert_eq!(
            std::fs::read_link(got.join("shortcut")).unwrap(),
            Path::new("a/b/c/deep.txt")
        );
        assert_eq!(
            std::fs::read_to_string(got.join("shortcut")).unwrap(),
            "deep"
        );
        assert!(std::fs::symlink_metadata(got.join("out"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    /// A link chosen as the item itself is followed, for a file as for a
    /// folder.
    #[cfg(unix)]
    #[test]
    fn a_linked_file_is_packed_as_the_file() {
        let root = scratch("linkfile");
        std::fs::write(root.join("real.txt"), "real").unwrap();
        std::os::unix::fs::symlink(root.join("real.txt"), root.join("alias.txt")).unwrap();
        let archive = root.join("a.tar.gz");
        pack(&root.join("alias.txt"), &archive).unwrap();
        let dest = root.join("dest");
        unpack(&archive, &dest, Some("alias.txt"), true).unwrap();
        let meta = std::fs::symlink_metadata(dest.join("alias.txt")).unwrap();
        assert!(meta.is_file());
        assert_eq!(
            std::fs::read_to_string(dest.join("alias.txt")).unwrap(),
            "real"
        );
    }

    /// GNU tar exits 1 when a file changed while it was read, yet its
    /// archive is whole; only that case is let through.
    #[test]
    fn a_fetch_of_changing_files_is_not_a_failure() {
        let warned = "tar: logs/app.log: file changed as we read it";
        let note = changed_while_read(Some(1), warned).unwrap();
        assert!(note.contains("logs/app.log"), "{note}");
        let two = format!("{warned}\ntar: logs/b.log: file changed as we read it");
        assert!(changed_while_read(Some(1), &two)
            .unwrap()
            .contains("2 files"));
        assert!(changed_while_read(Some(0), "").is_none());
        assert!(changed_while_read(Some(1), "tar: something else").is_none());
        assert!(changed_while_read(Some(2), warned).is_none());
        assert!(changed_while_read(None, warned).is_none());
    }
}
