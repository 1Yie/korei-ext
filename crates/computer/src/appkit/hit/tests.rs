use super::*;
use computer_use::{Action, ElementData, Rect};

fn web_row() -> (computer_use::Element, Vec<RawNode<usize>>) {
    let mut group = crate::ui::native::targeting_tests::button();
    group.platform_role = "AXGroup".into();
    group.identifier = Some("content".into());
    let nodes = [
        "AXWebArea",
        "AXGroup",
        "AXTable",
        "AXRow",
        "AXCell",
        "AXGroup",
        "AXLink",
        "AXStaticText",
    ]
    .into_iter()
    .enumerate()
    .map(|(i, role)| {
        let mut data = ElementData::new(role, role);
        data.frame = group.frame;
        if i == 1 {
            data.identifier = group.identifier.clone();
        }
        if i == 1 || role == "AXLink" {
            data.actions.push(Action::new("AXPress", true));
        }
        RawNode {
            handle: i,
            parent: i.checked_sub(1),
            data,
        }
    })
    .collect();
    (group, nodes)
}

fn resolve_row<'a>(
    live: &'a [RawNode<usize>],
    captured: usize,
    hit: usize,
    expected: &computer_use::Element,
) -> anyhow::Result<Option<&'a usize>> {
    let tree = &live[..captured];
    resolve_hit(
        tree,
        Some(hit),
        expected.frame.unwrap().center(),
        Some(expected),
        |handle| tree.iter().position(|n| n.handle == *handle),
        |handle| {
            let n = &live[*handle];
            Ok(n.parent.map(|p| (live[p].handle, n.data.clone())))
        },
        false,
    )
}

#[test]
fn clipped_link_inside_a_clickable_page_uses_the_point_never_the_page_action() {
    let (mut group, mut nodes) = web_row();
    for id in [Some("content".to_string()), None] {
        group.identifier = id.clone();
        nodes[1].data.identifier = id;
        for captured in 2..=nodes.len() {
            assert_eq!(resolve_row(&nodes, captured, 7, &group).unwrap(), None);
        }
    }
    let mut link = group.clone();
    link.platform_role = "AXLink".into();
    assert_eq!(resolve_row(&nodes, 7, 7, &link).unwrap(), Some(&6));
    assert!(resolve_row(&nodes, 6, 7, &link).is_err());
}

#[test]
fn session_81_pressable_rows_and_cells_do_not_steal_a_link_click() {
    let (group, mut nodes) = web_row();
    for i in [3, 4, 5] {
        nodes[i].data.actions.push(Action::new("AXPress", true));
    }
    for captured in 2..=nodes.len() {
        assert_eq!(resolve_row(&nodes, captured, 7, &group).unwrap(), None);
    }
    for i in [3, 4, 5] {
        let mut expected = group.clone();
        expected.platform_role = nodes[i].data.platform_role.clone();
        expected.identifier = None;
        assert_eq!(resolve_row(&nodes, i + 1, 7, &expected).unwrap(), None);
    }
}

#[test]
fn session_81_clickable_label_inside_link_keeps_the_original_point() {
    let (group, mut nodes) = web_row();
    let mut link = group.clone();
    link.platform_role = "AXLink".into();
    link.identifier = None;
    nodes[7].data.actions.push(Action::new("AXPress", true));
    for role in ["AXStaticText", "AXHeading", "AXGroup"] {
        nodes[7].data.platform_role = role.into();
        let mut inner = link.clone();
        inner.platform_role = role.into();
        for captured in 2..=nodes.len() {
            assert_eq!(resolve_row(&nodes, captured, 7, &group).unwrap(), None);
        }
        assert_eq!(resolve_row(&nodes, 7, 7, &link).unwrap(), None);
        assert_eq!(resolve_row(&nodes, 8, 7, &inner).unwrap(), None);
    }
}

#[test]
fn directly_observed_clickable_heading_or_row_does_not_need_an_inner_link() {
    let (mut expected, mut nodes) = web_row();
    expected.identifier = None;
    for role in ["AXHeading", "AXStaticText", "AXRow"] {
        expected.platform_role = role.into();
        nodes[6].data.platform_role = role.into();
        assert_eq!(resolve_row(&nodes, 8, 7, &expected).unwrap(), None);
    }
}

#[test]
fn session_81_rejects_two_controls_or_a_disabled_or_moved_wrapper() {
    let (group, mut nodes) = web_row();
    nodes[3].data.actions.push(Action::new("AXPress", true));
    for captured in 2..=nodes.len() {
        let mut conflict = nodes.clone();
        conflict[3].data.platform_role = "AXButton".into();
        assert!(resolve_row(&conflict, captured, 7, &group).is_err());
        let mut disabled = nodes.clone();
        disabled[3].data.states = ElementStates::DISABLED;
        assert!(resolve_row(&disabled, captured, 7, &group).is_err());
        let mut moved = nodes.clone();
        moved[3].data.frame = Some(Rect::new(0., 0., 2., 2.));
        assert!(resolve_row(&moved, captured, 7, &group).is_err());
    }
}

#[test]
fn missing_or_ambiguous_child_never_authorizes_a_group_click() {
    let (group, nodes) = web_row();
    for hit in 0..=5 {
        assert!(resolve_row(&nodes, 2, hit, &group).is_err());
    }
    for state in [
        ElementStates::DISABLED,
        ElementStates::OFFSCREEN,
        ElementStates::EDITABLE,
    ] {
        let mut blocked = nodes.clone();
        blocked[6].data.states = state;
        for captured in [2, nodes.len()] {
            assert!(resolve_row(&blocked, captured, 7, &group).is_err());
        }
    }
    for role in ["AXTextField", "AXUnknown", "AXButton"] {
        let mut other = nodes.clone();
        other[7].data.platform_role = role.into();
        assert!(resolve_row(&other, 2, 7, &group).is_err());
    }
    let mut other = nodes.clone();
    other[1].data.identifier = Some("replacement".into());
    assert!(resolve_row(&other, 2, 7, &group).is_err());
    let mut moved = nodes.clone();
    moved[6].data.frame = Some(Rect::new(0., 0., 2., 2.));
    assert!(resolve_row(&moved, 2, 7, &group).is_err());
    let mut cycle = nodes.clone();
    cycle[5].parent = Some(5);
    assert!(resolve_row(&cycle, 2, 7, &group).is_err());
    let mut detached = nodes;
    detached[5].parent = None;
    assert!(resolve_row(&detached, 2, 7, &group).is_err());
}

#[test]
fn cannot_reach_a_control_through_an_unbounded_or_missing_path() {
    let (group, nodes) = web_row();
    for hit in [Some(80usize), None] {
        let reads = std::cell::Cell::new(0);
        let result = resolve_hit(
            &nodes,
            hit,
            group.frame.unwrap().center(),
            Some(&group),
            |_| None,
            |i| {
                reads.set(reads.get() + 1);
                Ok(Some((i + 1, ElementData::new("group", "AXGroup"))))
            },
            false,
        );
        assert!(result.is_err());
        assert_eq!(reads.get(), if hit.is_some() { 32 } else { 0 });
    }
}

#[test]
fn direct_native_group_is_still_actionable_and_requires_its_own_identity() {
    let (group, mut nodes) = web_row();
    nodes[0].data.platform_role = "AXWindow".into();
    assert_eq!(resolve_row(&nodes, 2, 1, &group).unwrap(), Some(&1));
    nodes[1].data.identifier = None;
    assert!(resolve_row(&nodes, 2, 1, &group).is_err());
}

#[test]
fn only_verified_container_edges_may_round_by_one_point() {
    let (mut expected, nodes) = web_row();
    let mut raw = nodes[1].data.clone();
    let frame = expected.frame.unwrap();
    let point = frame.center();
    raw.frame = Some(frame.offset(1., -0.5));
    assert!(!matches_anchor(&raw, &expected, point, false));
    assert!(matches_anchor(&raw, &expected, point, true));
    let outside = Point::new(frame.min_x(), point.y);
    assert!(!matches_anchor(&raw, &expected, outside, true));
    raw.frame = Some(frame.offset(1.01, 0.));
    assert!(!matches_anchor(&raw, &expected, point, true));
    raw.frame = Some(frame.offset(0., 0.5));
    raw.title = Some("different".into());
    assert!(!matches_anchor(&raw, &expected, point, true));
    raw.title = None;
    raw.identifier = None;
    assert!(!matches_anchor(&raw, &expected, point, true));
    raw.identifier = expected.identifier.clone();
    raw.platform_role = "AXLink".into();
    expected.platform_role = "AXLink".into();
    assert!(!matches_anchor(&raw, &expected, point, true));
}

#[test]
fn matches_snapshot_whitespace_but_never_a_shortened_label_or_another_id() {
    let mut expected = crate::ui::native::targeting_tests::button();
    expected.title = Some("Plain button".into());
    expected.identifier = Some("action".into());
    let mut raw = ElementData::new("", &expected.platform_role);
    raw.frame = expected.frame;
    raw.title = Some("  Plain  \n\tbutton ".into());
    raw.identifier = Some(" action ".into());
    assert!(same_control(&raw, &expected));
    raw.identifier = Some("other".into());
    assert!(!same_control(&raw, &expected));
    raw.identifier = expected.identifier.clone();
    expected.title = Some("Plain…".into());
    assert!(!same_control(&raw, &expected));
}

#[test]
fn accepts_both_numeric_and_boolean_disabled_flags() {
    use core_foundation::number::CFNumber;
    assert_eq!(ax_enabled(CFNumber::from(0).as_CFType()), Some(false));
    assert_eq!(
        ax_enabled(CFBoolean::false_value().as_CFType()),
        Some(false)
    );
    assert_eq!(ax_enabled(CFNumber::from(1).as_CFType()), Some(true));
}

#[test]
fn clipped_hit_on_a_button_label_still_reaches_its_validated_parent() -> anyhow::Result<()> {
    let mut expected = crate::ui::native::targeting_tests::button();
    expected.platform_role = "AXButton".into();
    expected.title = Some("Details".into());
    let mut data = ElementData::new("button", "AXButton");
    data.frame = expected.frame;
    data.title = expected.title.clone();
    data.actions.push(Action::new("AXPress", true));
    let nodes = [RawNode {
        handle: 7,
        parent: None,
        data,
    }];
    let point = expected.frame.unwrap().center();
    // The window-local hit is its label (8), outside the tree budget.
    let control = resolve_hit(
        &nodes,
        Some(8),
        point,
        Some(&expected),
        |hit| nodes.iter().position(|node| node.handle == *hit),
        |hit| {
            assert_eq!(*hit, 8);
            Ok(Some((7, ElementData::new("label", "AXStaticText"))))
        },
        false,
    )?;
    assert_eq!(control, Some(&7));
    Ok(())
}

#[test]
fn a_sibling_hit_or_ambiguous_overlap_never_becomes_a_pointer_click() {
    let frame = Rect::new(0., 0., 90., 90.);
    let target = WindowInfo::new(Some(41), None, frame);
    let sibling = WindowInfo::new(Some(42), None, frame);
    let p = Point::new(30., 40.);
    assert!(check_hit_window(&target, p, Some(42), || unreachable!()).is_err());
    assert!(check_hit_window(&target, p, Some(41), || unreachable!()).is_ok());
    assert!(check_hit_window(&target, p, None, || Ok(vec![
        target.clone(),
        sibling.clone()
    ]))
    .is_ok());
    assert!(check_hit_window(&target, p, None, || Ok(vec![sibling, target.clone()])).is_err());
    assert!(check_hit_window(&target, p, None, || Ok(Vec::new())).is_err());
    assert!(check_hit_window(&target, p, None, || Ok(vec![target.clone()])).is_ok());
}

#[test]
fn recognizes_chromium_browsers_only() {
    assert!(is_chromium_browser("Google Chrome"));
    assert!(is_chromium_browser("google chrome canary"));
    assert!(is_chromium_browser("Arc"));
    assert!(is_chromium_browser("Microsoft Edge"));
    assert!(!is_chromium_browser("Safari"));
    assert!(!is_chromium_browser("Ghostty"));
}

#[test]
fn only_press_the_hit_control_or_its_own_parent() {
    let point = Point::new(30., 40.);
    let node = |handle, parent, press| {
        let mut data = ElementData::new("control", "AXGroup");
        data.frame = Some(Rect::new(20., 20., 80., 80.));
        if press {
            data.actions.push(Action::new("AXPress", true));
        }
        RawNode {
            handle,
            parent,
            data,
        }
    };
    let mut nodes = [
        node(0, None, true),
        node(1, Some(0), false),
        node(2, None, true),
    ];
    assert_eq!(press_target(&nodes, 1, point).unwrap().unwrap().handle, 0);
    nodes[1].data.states = ElementStates::EDITABLE;
    assert!(press_target(&nodes, 1, point).unwrap().is_none());
    nodes[1].data.actions.push(Action::new("AXPress", true));
    assert!(press_target(&nodes, 1, point).unwrap().is_none());
    nodes[1].data.states = ElementStates::DISABLED;
    assert!(press_target(&nodes, 1, point).is_err());
    assert!(press_target(&nodes, 2, Point::new(120., 40.)).is_err());
}
