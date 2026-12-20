//! Filing connections into sidebar groups.
//!
//! A group is only a name carried by each of its members
//! (`Profile::group`), so there is no separate list of groups to keep in
//! step: a group exists while some connection is in it, and the sidebar
//! places it where its first member falls in the user's order. That keeps
//! reordering, deleting and renaming connections free of group bookkeeping.
//!
//! Everything is saved in `ez_config.json`, the sidecar to `ez_config`; the
//! user's own ssh config is never touched. A connection easySSH owns carries
//! its group on its own entry. A host read from the ssh config gets its group
//! in the sidebar layout instead (`SidebarLayout::config_groups`): an earlier
//! version adopted it into ez_config, and that copy, included first, quietly
//! took over `ssh <alias>` for the whole machine (found in review).

use tauri::State;

use crate::model::{Profile, SidebarLayout};
use crate::state::AppState;

/// The longest group name the sidebar will take: a header, not a sentence.
const MAX_GROUP: usize = 40;

/// Trim a group name and check it. `None`, or a name that is blank once
/// trimmed, means "no group".
pub(super) fn clean_group(name: Option<&str>) -> Result<Option<String>, String> {
    let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if name.chars().count() > MAX_GROUP {
        return Err(format!("keep the group name under {MAX_GROUP} characters"));
    }
    if name.contains(|c: char| c.is_control()) {
        return Err("the group name cannot contain line breaks".into());
    }
    Ok(Some(name.to_string()))
}

/// File one connection under `group`, or take it out of its group with
/// `None`. A host from the ssh config is filed in the layout and stays the
/// config's; one easySSH owns carries the group itself. Returns the
/// connection as the UI should now show it.
fn assign(
    profiles: &mut [Profile],
    layout: &mut SidebarLayout,
    id: &str,
    group: Option<String>,
) -> Result<Profile, String> {
    let profile = profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("that connection no longer exists")?;
    if profile.from_config {
        match &group {
            Some(name) => layout.config_groups.insert(id.to_string(), name.clone()),
            None => layout.config_groups.remove(id),
        };
        let mut shown = profile.clone();
        shown.group = group;
        return Ok(shown);
    }
    profile.group = group;
    // Adopted before this change: its group may still be in the layout.
    layout.config_groups.remove(id);
    Ok(profile.clone())
}

/// Rename the group `from` on every member; `to = None` dissolves it, leaving
/// its connections ungrouped where they were. Renaming onto a group that
/// already exists merges the two, which is what dragging one name onto
/// another would mean. Returns how many connections changed.
fn rename_in(
    profiles: &mut [Profile],
    layout: &mut SidebarLayout,
    from: &str,
    to: Option<&str>,
) -> usize {
    let mut changed = 0;
    for p in profiles
        .iter_mut()
        .filter(|p| p.group.as_deref() == Some(from))
    {
        p.group = to.map(str::to_string);
        changed += 1;
    }
    let filed: Vec<String> = layout
        .config_groups
        .iter()
        .filter(|(_, g)| g.as_str() == from)
        .map(|(id, _)| id.clone())
        .collect();
    for id in filed {
        match to {
            Some(name) => layout.config_groups.insert(id, name.to_string()),
            None => layout.config_groups.remove(&id),
        };
        changed += 1;
    }
    changed
}

/// Put one connection in a group (creating the group if it is new), or take
/// it out of the one it is in.
#[tauri::command]
pub async fn set_profile_group(
    state: State<'_, AppState>,
    profile_id: String,
    group: Option<String>,
) -> Result<Profile, String> {
    let group = clean_group(group.as_deref())?;
    state.inner.lock().await.change_and_persist(|inner| {
        let crate::state::Inner {
            profiles, layout, ..
        } = inner;
        assign(profiles, layout, &profile_id, group)
    })
}

/// Rename a group, or dissolve it with `to = None`.
#[tauri::command]
pub async fn rename_group(
    state: State<'_, AppState>,
    from: String,
    to: Option<String>,
) -> Result<usize, String> {
    let to = clean_group(to.as_deref())?;
    state.inner.lock().await.change_and_persist(|inner| {
        let crate::state::Inner {
            profiles, layout, ..
        } = inner;
        match rename_in(profiles, layout, &from, to.as_deref()) {
            0 => Err(format!("there is no group called \"{from}\" any more")),
            changed => Ok(changed),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::AuthMethod;

    fn profile(id: &str, group: Option<&str>) -> Profile {
        Profile {
            id: id.into(),
            name: format!("serv-{id}"),
            host: "10.0.0.1".into(),
            port: 22,
            username: "david".into(),
            auth: AuthMethod::Password,
            key_path: None,
            tunnels: Vec::new(),
            last_connected: None,
            color: None,
            key_installed: false,
            from_config: false,
            config_alias: None,
            customized: true,
            group: group.map(str::to_string),
            added_by: None,
        }
    }

    #[test]
    fn group_names_are_trimmed_and_blank_means_none() {
        assert_eq!(clean_group(None), Ok(None));
        assert_eq!(clean_group(Some("   ")), Ok(None));
        assert_eq!(
            clean_group(Some("  cells prod ")),
            Ok(Some("cells prod".into()))
        );
    }

    #[test]
    fn a_group_name_with_a_line_break_or_too_long_is_refused() {
        assert!(clean_group(Some("a\nb")).is_err());
        assert!(clean_group(Some(&"x".repeat(MAX_GROUP + 1))).is_err());
        assert!(clean_group(Some(&"x".repeat(MAX_GROUP))).is_ok());
    }

    /// Found in review: grouping a config host adopted it into ez_config,
    /// and that copy, included first, took over `ssh <alias>`. It is now
    /// filed in the layout and stays the config's own.
    #[test]
    fn filing_a_config_host_leaves_it_the_configs() {
        let mut list = vec![profile("cfg-a", None)];
        list[0].from_config = true;
        list[0].customized = false;
        let mut layout = SidebarLayout::default();

        let shown = assign(&mut list, &mut layout, "cfg-a", Some("prod".into())).unwrap();
        assert_eq!(shown.group.as_deref(), Some("prod"));
        assert!(
            list[0].from_config && list[0].group.is_none(),
            "not adopted"
        );
        assert_eq!(
            layout.config_groups.get("cfg-a").map(String::as_str),
            Some("prod")
        );

        assign(&mut list, &mut layout, "cfg-a", None).unwrap();
        assert!(layout.config_groups.is_empty());
    }

    #[test]
    fn an_owned_connection_carries_its_group_itself() {
        let mut list = vec![profile("a", None)];
        let mut layout = SidebarLayout::default();
        // A group left in the layout from before the host was adopted.
        layout.config_groups.insert("a".into(), "old".into());
        let got = assign(&mut list, &mut layout, "a", Some("prod".into())).unwrap();
        assert_eq!(got.group.as_deref(), Some("prod"));
        assert!(layout.config_groups.is_empty());
    }

    #[test]
    fn filing_an_unknown_connection_fails() {
        let mut list = vec![profile("a", None)];
        let mut layout = SidebarLayout::default();
        assert!(assign(&mut list, &mut layout, "gone", Some("prod".into())).is_err());
    }

    #[test]
    fn renaming_a_group_moves_every_member_and_merges_into_an_existing_one() {
        let mut list = vec![
            profile("a", Some("old")),
            profile("b", Some("old")),
            profile("c", Some("new")),
            profile("d", None),
        ];
        let mut layout = SidebarLayout::default();
        layout.config_groups.insert("cfg-x".into(), "old".into());
        assert_eq!(rename_in(&mut list, &mut layout, "old", Some("new")), 3);
        let groups: Vec<_> = list.iter().map(|p| p.group.as_deref()).collect();
        assert_eq!(groups, [Some("new"), Some("new"), Some("new"), None]);
        assert_eq!(layout.config_groups["cfg-x"], "new");
    }

    #[test]
    fn dissolving_a_group_leaves_its_members_ungrouped() {
        let mut list = vec![profile("a", Some("old")), profile("b", Some("keep"))];
        let mut layout = SidebarLayout::default();
        layout.config_groups.insert("cfg-x".into(), "old".into());
        assert_eq!(rename_in(&mut list, &mut layout, "old", None), 2);
        assert_eq!(list[0].group, None);
        assert_eq!(list[1].group.as_deref(), Some("keep"));
        assert!(layout.config_groups.is_empty());
        assert_eq!(rename_in(&mut list, &mut layout, "missing", None), 0);
    }
}
