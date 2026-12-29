use super::*;
use computer_use::ElementStates;

// Reproduce the numbering change from session 76 without touching user tabs.
// Both the tab and its containing group move by 121 entries as the tree expands.
fn tab(index: usize, active: bool) -> AppState {
    let (computer, _) = targeting_tests::fixture(false, true);
    let mut s = computer.state("Editor").unwrap().clone();
    s.app.name = "Google Chrome".into();
    s.app.is_active = active;
    s.window.id = Some(89);
    s.focused = None;
    let mut tab = s.elements[2].clone();
    tab.role = "tab".into();
    tab.platform_role = "AXRadioButton".into();
    tab.title = Some("Test tab".into());
    tab.index = index;
    tab.parent = Some(index - 20);
    tab.frame = Some(Rect::new(125., 600., 80., 38.));
    let mut group = s.elements[1].clone();
    group.frame = None;
    group.children.clear();
    group.platform_role = "AXGroup".into();
    s.elements.truncate(1);
    s.elements.extend((1..index).map(|i| {
        let mut e = group.clone();
        e.index = i;
        e
    }));
    s.elements[index - 20].children.push(index);
    s.elements.push(tab);
    s
}

fn bind(state: &AppState, pixel: bool) -> Arc<Binding> {
    Arc::new(Binding {
        id: 1,
        name: state.app.name.clone(),
        pid: state.app.pid.unwrap(),
        window: state.window.clone(),
        active: state.app.is_active,
        focused: None,
        image: pixel.then_some([1072, 634]),
        dynamic: pixel,
        truncated: state.truncated,
        click_evidence: None,
        visual_focus: None,
        browser_document: None,
        elements: state.elements.iter().map(Identity::from).collect(),
    })
}

fn click(pixel: bool) -> Action {
    Action::Click(
        if pixel {
            Location::Pixel([41, 446])
        } else {
            Location::Element(92)
        },
        crate::MouseButton::Left,
        1,
    )
}

#[test]
fn session_76_rebinds_the_same_tab_without_changing_the_original_snapshot() {
    for active in [false, true] {
        for pixel in [false, true] {
            let before = bind(&tab(92, false), pixel);
            let live = tab(213, active);
            let mut action = click(pixel);
            let mut guard = BatchGuard::new(&before);
            before.preflight(&action).unwrap();
            assert!(guard.check(&before, &live, &action).is_err());
            let mut current = before.clone();
            validate_click(&mut guard, &mut current, &live, &mut action).unwrap();
            let Action::Click(at, ..) = action else {
                unreachable!()
            };
            assert_eq!(current.hit(at), Some(213));
            assert_eq!(before.elements.len(), 93);
            assert_eq!(current.image, before.image);
            assert_eq!(current.dynamic, before.dynamic);
            assert_eq!(current.id, before.id);
            assert_eq!(
                current.point(at),
                before.point(if pixel {
                    Location::Pixel([41, 446])
                } else {
                    Location::Element(92)
                })
            );
        }
    }
}

#[test]
fn never_rebinds_a_page_control_even_if_the_page_reuses_its_id() {
    let web = |i| {
        let mut state = tab(i, false);
        state.elements[i].identifier = Some("continue".into());
        state.elements[i - 20].platform_role = "AXWebArea".into();
        state
    };
    let mut b = bind(&web(92), false);
    let mut guard = BatchGuard::new(&b);
    assert!(validate_click(&mut guard, &mut b, &web(213), &mut click(false)).is_err());
}

#[test]
fn renumbered_pixel_never_clicks_a_new_overlay() {
    let mut b = bind(&tab(92, false), true);
    let mut live = tab(213, false);
    let mut popup = live.elements[213].clone();
    popup.index = 214;
    popup.title = Some("Popup button".into());
    popup.frame = Some(Rect::new(128., 620., 8., 8.));
    live.elements.push(popup);
    let mut guard = BatchGuard::new(&b);
    assert!(validate_click(&mut guard, &mut b, &live, &mut click(true)).is_err());
}

#[test]
fn chrome_rebind_never_uses_a_partial_ambiguous_or_changed_target() {
    for pixel in [false, true] {
        let original = tab(92, false);
        let check = |state: &AppState| {
            let mut b = bind(&original, pixel);
            let mut action = click(pixel);
            assert!(rebind_click(&mut b, state, &mut action).is_err());
            assert_eq!(b.elements.len(), 93);
        };
        for edit in [
            (|s: &mut AppState| s.app.pid = Some(88)) as fn(&mut AppState),
            |s| s.window.id = Some(90),
            |s| s.window.title = Some("Changed".into()),
            |s| s.truncated = true,
            |s| s.elements[213].title = Some("Replacement".into()),
            |s| s.elements[213].identifier = Some("different".into()),
            |s| s.elements[213].states.insert(ElementStates::DISABLED),
            |s| s.elements[213].states.insert(ElementStates::OFFSCREEN),
            |s| s.elements[213].frame = Some(Rect::new(126., 600., 80., 38.)),
            |s| s.elements[213].actions.clear(),
            |s| s.elements[193].platform_role = "AXWebArea".into(),
            |s| s.elements[193].identifier = Some("other group".into()),
            |s| {
                s.elements[3] = s.elements[213].clone();
                s.elements[3].index = 3;
            },
        ] {
            let mut s = tab(213, false);
            edit(&mut s);
            check(&s);
        }
        let mut b = bind(&original, pixel);
        Arc::make_mut(&mut b).truncated = true;
        assert!(rebind_click(&mut b, &tab(213, false), &mut click(pixel)).is_err());
    }
}
