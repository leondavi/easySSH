//! Filing connections into sidebar groups.
//!
//! A group is only a name carried by each of its members
//! (`Profile::group`), so there is no separate list of groups to keep in
//! step: a group exists while some connection is in it, and the sidebar
//! places it where its first member falls in the user's order. That keeps
//! reordering, deleting and renaming connections free of group bookkeeping.
//!
//! Groups belong to the connections easySSH owns. The name is saved in
//! `ez_config.json`, the sidecar to `ez_config`; the user's own ssh config is
//! never touched. Filing a host that was read from the ssh config makes it
//! easySSH's own first, exactly as renaming it from the sidebar does.

use tauri::State;

use super::err;
use super::profiles::adopt;
use crate::model::Profile;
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
/// `None`. Returns the connection as it now stands.
fn assign(profiles: &mut [Profile], id: &str, group: Option<String>) -> Result<Profile, String> {
    let profile = profiles
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or("that connection no longer exists")?;
    // Leaving an ssh-config host ungrouped is not an edit, so it is not a
    // reason to copy it into ez_config.
    if profile.group != group {
        adopt(profile);
        profile.group = group;
    }
    Ok(profile.clone())
}

/// Rename the group `from` on every member; `to = None` dissolves it, leaving
/// its connections ungrouped where they were. Renaming onto a group that
/// already exists merges the two, which is what dragging one name onto
/// another would mean. Returns how many connections changed.
fn rename_in(profiles: &mut [Profile], from: &str, to: Option<&str>) -> usize {
    let mut changed = 0;
    for p in profiles
        .iter_mut()
        .filter(|p| p.group.as_deref() == Some(from))
    {
        p.group = to.map(str::to_string);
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
    let mut inner = state.inner.lock().await;
    let updated = assign(&mut inner.profiles, &profile_id, group)?;
    inner.persist().map_err(err)?;
    Ok(updated)
}

/// Rename a group, or dissolve it with `to = None`.
#[tauri::command]
pub async fn rename_group(
    state: State<'_, AppState>,
    from: String,
    to: Option<String>,
) -> Result<usize, String> {
    let to = clean_group(to.as_deref())?;
    let mut inner = state.inner.lock().await;
    let changed = rename_in(&mut inner.profiles, &from, to.as_deref());
    if changed == 0 {
        return Err(format!("there is no group called \"{from}\" any more"));
    }
    inner.persist().map_err(err)?;
    Ok(changed)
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

    #[test]
    fn filing_a_config_host_makes_it_easyssh_s_own() {
        let mut list = vec![profile("a", None)];
        list[0].from_config = true;
        list[0].customized = false;

        let got = assign(&mut list, "a", Some("prod".into())).unwrap();
        assert_eq!(got.group.as_deref(), Some("prod"));
        // Now saved to ez_config, and still reachable by its old alias.
        assert!(!got.from_config && got.customized);
        assert_eq!(got.config_alias.as_deref(), Some("serv-a"));
    }

    #[test]
    fn leaving_a_config_host_ungrouped_does_not_adopt_it() {
        let mut list = vec![profile("a", None)];
        list[0].from_config = true;
        let got = assign(&mut list, "a", None).unwrap();
        assert!(got.from_config, "nothing changed, so nothing to save");
    }

    #[test]
    fn filing_an_unknown_connection_fails() {
        let mut list = vec![profile("a", None)];
        assert!(assign(&mut list, "gone", Some("prod".into())).is_err());
    }

    #[test]
    fn renaming_a_group_moves_every_member_and_merges_into_an_existing_one() {
        let mut list = vec![
            profile("a", Some("old")),
            profile("b", Some("old")),
            profile("c", Some("new")),
            profile("d", None),
        ];
        assert_eq!(rename_in(&mut list, "old", Some("new")), 2);
        let groups: Vec<_> = list.iter().map(|p| p.group.as_deref()).collect();
        assert_eq!(groups, [Some("new"), Some("new"), Some("new"), None]);
    }

    #[test]
    fn dissolving_a_group_leaves_its_members_ungrouped() {
        let mut list = vec![profile("a", Some("old")), profile("b", Some("keep"))];
        assert_eq!(rename_in(&mut list, "old", None), 1);
        assert_eq!(list[0].group, None);
        assert_eq!(list[1].group.as_deref(), Some("keep"));
        assert_eq!(rename_in(&mut list, "missing", None), 0);
    }
}
