use super::*;

/// A member reached through the group's own sub-group path reports that path,
/// not a sibling's: the reported production shape, where `Final` references
/// `ISP-SUB` and an unrelated group that names a front.
#[test]
fn a_direct_member_reports_the_path_through_its_own_group() {
    let hk = make_node(nid("chain-hk"), "hk");
    let isp = make_group("ISP-SUB", GroupPolicy::Selector, vec![hk.id]);
    let mut lianshi = make_group("Lianshi", GroupPolicy::Selector, vec![]);
    lianshi.detour = Some("Qianzhi".into());
    let final_group = make_subgroup("Final", GroupPolicy::Selector, &["ISP-SUB", "Lianshi"]);
    let manager = GroupManager::new(
        &[isp.clone(), lianshi.clone(), final_group],
        std::slice::from_ref(&hk),
    );

    assert_eq!(
        manager.member_detour_chain("Final", GroupMember::Group(&isp), &hk, ProbeDomain::Tcp),
        vec!["Final", "ISP-SUB", "hk"]
    );
    assert_eq!(
        manager.member_detour_chain("Final", GroupMember::Group(&lianshi), &hk, ProbeDomain::Tcp),
        vec!["Final", "Lianshi", "hk"],
        "a sibling's own path is reported for its own member"
    );
}

/// A sub-group member follows the sub-group's current selection down to the
/// leaf, so a front named by that selection is the one the flow rides.
#[test]
fn a_sub_group_member_follows_its_selection_chain() {
    let a = make_node(nid("detour-a"), "a");
    let b = make_node(nid("detour-b"), "b");
    let child = make_group("child", GroupPolicy::Selector, vec![a.id, b.id]);
    let parent = make_subgroup("parent", GroupPolicy::Selector, &["child"]);
    let alive = Arc::new(AliveDialerSet::new());
    let manager = GroupManager::with_alive_set(
        &[child.clone(), parent],
        &[a.clone(), b.clone()],
        Some(Arc::clone(&alive)),
    );
    manager
        .set_selector_choice("child", "b", SelectorNetworks::Tcp)
        .unwrap();

    let member = GroupMember::Group(&child);
    assert_eq!(
        manager.member_detour_chain("parent", member, &b, ProbeDomain::Tcp),
        vec!["parent", "child", "b"]
    );
    // A leaf the sub-group is not currently selecting still resolves along the
    // membership path, so a probe of that specific member reports where its own
    // flow would leave from rather than another member's chain.
    assert_eq!(
        manager.member_detour_chain("parent", member, &a, ProbeDomain::Tcp),
        vec!["parent", "child", "a"]
    );
}

/// An unreachable leaf reports no path rather than a wrong one.
#[test]
fn a_leaf_outside_the_group_has_no_path() {
    let inside = make_node(nid("path-in"), "in");
    let outside = make_node(nid("path-out"), "out");
    let group = make_group("only", GroupPolicy::Selector, vec![inside.id]);
    let manager = GroupManager::new(&[group], &[inside.clone(), outside.clone()]);
    assert!(
        manager
            .membership_chain_to_leaf("only", outside.id)
            .is_none(),
        "a node outside the group must not be given a path through it"
    );
    assert_eq!(
        manager.membership_chain_to_leaf("only", inside.id),
        Some(vec!["only".to_string(), "in".to_string()])
    );
}
