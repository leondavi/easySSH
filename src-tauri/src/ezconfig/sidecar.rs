//! `ez_config.json`, the sidecar to `ez_config`.
//!
//! It holds what OpenSSH has no directive for: per connection, our profile id,
//! display name, colour, group, whether we installed the key, and tunnel names
//! and schemes (keyed by `Host` alias); and, once per location, how the
//! sidebar is arranged.
//!
//! The file stays a JSON array of per-connection entries, the format every
//! release so far reads. The sidebar layout rides along as one extra entry
//! whose alias is [`LAYOUT_ALIAS`]. Older versions match entries to `Host`
//! blocks by alias, and no `Host` alias can start with `#` (ssh reads that as
//! a comment), so they skip the entry and keep working. A version that
//! rewrites the file drops it, which costs only the sort setting, never a
//! connection's name or tunnels.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::{AuthMethod, SidebarLayout, Tunnel};

/// The reserved alias of the entry that carries the sidebar layout.
const LAYOUT_ALIAS: &str = "#easyssh-sidebar";

/// Everything about a connection that an ssh config cannot express.
#[derive(Serialize, Deserialize, Clone)]
pub(super) struct Meta {
    pub alias: String,
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub auth: AuthMethod,
    #[serde(default)]
    pub color: Option<String>,
    #[serde(default)]
    pub key_installed: bool,
    #[serde(default)]
    pub last_connected: Option<u64>,
    #[serde(default)]
    pub config_alias: Option<String>,
    /// Tunnels, with the names, schemes and auto-start flags that the
    /// `LocalForward` lines in `ez_config` cannot carry.
    #[serde(default)]
    pub tunnels: Vec<Tunnel>,
    /// The sidebar group. OpenSSH has no notion of one, so it lives here only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
}

/// The layout entry as written. `id` and `name` are there, empty, because
/// older versions require every entry to have them.
#[derive(Serialize, Deserialize)]
struct LayoutEntry {
    alias: String,
    id: String,
    name: String,
    sidebar: SidebarLayout,
}

pub(super) fn path_for(dir: &Path) -> PathBuf {
    dir.join("ez_config.json")
}

/// Read the sidecar: the per-connection entries and the sidebar layout.
/// A missing file is an empty one.
pub(super) fn load(dir: &Path) -> (Vec<Meta>, SidebarLayout) {
    let path = path_for(dir);
    let Ok(raw) = fs::read(&path) else {
        return (Vec::new(), SidebarLayout::default());
    };
    match parse(&raw) {
        Ok(parsed) => parsed,
        Err(e) => {
            // The next save rewrites this file from what was understood,
            // which would make the loss of names, tunnels and colours
            // permanent. Keep the original beside it so it can still be
            // recovered by hand.
            let backup = PathBuf::from(format!("{}.bak", path.display()));
            let kept = fs::copy(&path, &backup).is_ok();
            log::warn!(
                "ez_config.json is not readable ({e}); falling back to the config file alone{}",
                if kept {
                    format!(" — the original is kept as {}", backup.display())
                } else {
                    String::new()
                }
            );
            (Vec::new(), SidebarLayout::default())
        }
    }
}

/// Split the array into connection entries and the layout entry. Any
/// connection entry that cannot be read fails the whole file, as before the
/// layout existed, so a damaged file is backed up rather than half-used.
fn parse(raw: &[u8]) -> serde_json::Result<(Vec<Meta>, SidebarLayout)> {
    let entries: Vec<serde_json::Value> = serde_json::from_slice(raw)?;
    let mut metas = Vec::with_capacity(entries.len());
    let mut layout = SidebarLayout::default();
    for entry in entries {
        if entry.get("alias").and_then(|a| a.as_str()) == Some(LAYOUT_ALIAS) {
            // A layout that cannot be read is only a lost sort setting.
            layout = entry
                .get("sidebar")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            continue;
        }
        metas.push(serde_json::from_value(entry)?);
    }
    Ok((metas, layout))
}

/// The sidecar's contents for these entries and this layout. The layout
/// entry is left out while it holds nothing but defaults, so a user who never
/// sorts or arranges gets the same file as before.
pub(super) fn render(metas: &[Meta], layout: &SidebarLayout) -> serde_json::Result<String> {
    let mut entries: Vec<serde_json::Value> = metas
        .iter()
        .map(serde_json::to_value)
        .collect::<serde_json::Result<_>>()?;
    if *layout != SidebarLayout::default() {
        entries.push(serde_json::to_value(LayoutEntry {
            alias: LAYOUT_ALIAS.into(),
            id: String::new(),
            name: String::new(),
            sidebar: layout.clone(),
        })?);
    }
    serde_json::to_string_pretty(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::SortMode;

    fn meta(alias: &str) -> Meta {
        Meta {
            alias: alias.into(),
            id: format!("id-{alias}"),
            name: alias.into(),
            auth: AuthMethod::Password,
            color: None,
            key_installed: false,
            last_connected: None,
            config_alias: None,
            tunnels: Vec::new(),
            group: None,
            added_by: None,
        }
    }

    #[test]
    fn the_layout_round_trips_beside_the_connections() {
        let layout = SidebarLayout {
            sort: SortMode::Name,
            order: vec!["b".into(), "a".into()],
            ..Default::default()
        };
        let text = render(&[meta("a"), meta("b")], &layout).unwrap();
        let (metas, back) = parse(text.as_bytes()).unwrap();
        assert_eq!(metas.len(), 2, "the layout entry is not a connection");
        assert_eq!(back, layout);
    }

    #[test]
    fn a_default_layout_is_not_written() {
        let text = render(&[meta("a")], &SidebarLayout::default()).unwrap();
        assert!(!text.contains(LAYOUT_ALIAS), "{text}");
    }

    /// What 1.6.7 does with the file: read it as a plain array of
    /// connection entries. The layout entry must still parse as one, and its
    /// alias must be one no `Host` block can have.
    #[test]
    fn older_versions_can_still_read_the_file() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OldMeta {
            alias: String,
            id: String,
            name: String,
        }
        let layout = SidebarLayout {
            sort: SortMode::Recent,
            order: Vec::new(),
            ..Default::default()
        };
        let text = render(&[meta("serv")], &layout).unwrap();
        let old: Vec<OldMeta> = serde_json::from_str(&text).expect("an old reader must not fail");
        assert_eq!(old.len(), 2);
        assert!(old[1].alias.starts_with('#'));
    }

    #[test]
    fn a_file_without_a_layout_reads_as_the_default() {
        let (metas, layout) = parse(br#"[{"alias":"a","id":"1","name":"a"}]"#).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(layout, SidebarLayout::default());
    }

    #[test]
    fn an_unreadable_layout_costs_only_the_layout() {
        let raw = br##"[{"alias":"a","id":"1","name":"a"},
                        {"alias":"#easyssh-sidebar","id":"","name":"","sidebar":{"sort":"sideways"}}]"##;
        let (metas, layout) = parse(raw).unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(layout, SidebarLayout::default());
    }
}
