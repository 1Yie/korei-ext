use super::*;
use computer_use::ElementStates as States;

impl Identity {
    // A picker or editable control can reflect its new value in its title.
    // Only allow this for observation or keyboard continuity, with a stable
    // non-empty identifier. Explicit click/drag targets still match exactly.
    fn same_control(&self, e: &Element, allow_rename: bool) -> bool {
        let mut current = Self::from(e);
        if allow_rename && self.identifier.as_ref().is_some_and(|id| !id.is_empty()) {
            current.title.clone_from(&self.title);
        }
        self == &current
    }
}

impl Binding {
    // A screenshot carries an internal tree for hit/focus checks. Its indexes
    // were never shown to the caller and must not become action targets.
    pub(super) fn preflight(&self, action: &Action) -> Result<()> {
        if let Action::Key(key) = action {
            key.parse::<computer_use::keys::KeyChord>()?;
        }
        for at in locations(action).into_iter().flatten() {
            match at {
                Location::Element(_) if self.image.is_some() => {
                    bail!("element targets require a ui_snapshot, not a screenshot")
                }
                Location::Element(i) if i >= self.elements.len() => return Err(stale()),
                Location::Pixel(_) if self.image.is_none() => {
                    bail!("coordinate targets require an app screenshot, not a ui_snapshot")
                }
                Location::Pixel(_) if self.point(at).is_none() => {
                    bail!("coordinate outside the captured app screenshot")
                }
                _ => {}
            }
        }
        Ok(())
    }

    // Match AppState::element_at's ordering so removing an overlay cannot
    // silently authorize a different control that also occupied the point.
    fn hit(&self, at: Location) -> Option<usize> {
        if let Location::Element(i) = at {
            return Some(i);
        }
        let p = self.point(at)?;
        self.elements
            .iter()
            .enumerate()
            .filter_map(|(i, e)| Some((i, e.primary, e.frame.filter(|r| r.contains(p))?.area())))
            .min_by(|a, b| b.1.cmp(&a.1).then(a.2.total_cmp(&b.2)))
            .map(|(i, _, _)| i)
    }

    pub(super) fn check_pixel(&self, live: &AppState, at: Location, mutated: bool) -> Result<()> {
        let p = self.point(at).ok_or_else(stale)?;
        let index = self.hit(at);
        if index != live.element_at(p).map(|e| e.index) {
            return Err(stale());
        }
        if let Some(i) = index {
            self.checked(live, Location::Element(i))?;
            let e = live.element(i).ok_or_else(stale)?;
            if e.states.contains(States::OFFSCREEN) {
                return Err(stale());
            }
            // After a mutation a bare window/viewport cannot prove that the
            // pixel still belongs to the originally observed control.
            if !mutated
                || self.elements[i].primary
                || e.states.contains(States::EDITABLE)
                || (e.parent.is_some()
                    && !is_scroll_area(e)
                    && (self.elements[i].identifier.is_some() || self.elements[i].title.is_some()))
            {
                return Ok(());
            }
        } else if !mutated {
            return Ok(());
        }
        bail!("cannot revalidate coordinate after an action; take a fresh app screenshot")
    }
}

fn locations(action: &Action) -> [Option<Location>; 2] {
    let at = match *action {
        Action::Click(at, ..) | Action::Hover(at) | Action::Scroll(at, ..) => at,
        Action::Drag(from, to, _) => return [Some(from), Some(to)],
        Action::SetValue(i, _) | Action::SelectText(i, _) | Action::Invoke(i, _) => {
            Location::Element(i)
        }
        Action::Type(_) | Action::Key(_) | Action::Wait(_) => return [None, None],
    };
    [Some(at), None]
}

#[derive(Clone, Copy)]
pub(super) struct BatchGuard {
    pub(super) mutated: bool,
    expected_focus: Option<usize>,
    clicked: Option<Location>,
}

impl BatchGuard {
    pub(super) fn new(b: &Binding) -> Self {
        Self {
            mutated: false,
            expected_focus: b.focused,
            clicked: None,
        }
    }

    pub(super) fn record(&mut self, b: &Binding, action: &Action) {
        // Only a targeted action can authorize a new keyboard destination.
        // In particular hover, scroll, waits and typing do not relax checks.
        match *action {
            Action::Click(at, ..) => {
                self.expected_focus = b.hit(at);
                self.clicked = Some(at);
            }
            Action::SelectText(i, _) => {
                self.expected_focus = Some(i);
                self.clicked = None;
            }
            Action::Wait(_) => return,
            _ => {}
        }
        self.mutated = true;
    }

    pub(super) fn check_focus(&self, b: &Binding, live: &AppState) -> Result<()> {
        let expected = self.expected_focus.ok_or_else(stale)?;
        let focused = live
            .focused_element()
            .ok_or_else(|| anyhow::anyhow!("input focus is missing; take a fresh ui_snapshot"))?;
        if focused
            .states
            .intersects(States::OFFSCREEN | States::DISABLED)
            || !b
                .elements
                .get(focused.index)
                .is_some_and(|id| id.same_control(focused, self.mutated))
        {
            return Err(stale());
        }
        if focused.index == expected {
            return Ok(());
        }
        // Clicking a composite control may focus its inner editor (or a
        // label may delegate to its enclosing editor). A sibling never qualifies.
        let clicked = self.clicked.and_then(|at| b.point(at)).ok_or_else(stale)?;
        let target = live.element(expected).ok_or_else(stale)?;
        let was_targeted = b
            .elements
            .get(expected)
            .is_some_and(|id| id.same_control(target, true));
        let related = (target.primary_action().is_some() && inside(live, focused, expected))
            || inside(live, target, focused.index);
        if !was_targeted
            || !related
            || !focused.states.contains(States::EDITABLE)
            || !focused.frame.is_some_and(|r| r.contains(clicked))
        {
            bail!("input focus changed; take a fresh ui_snapshot");
        }
        Ok(())
    }

    pub(super) fn check(&mut self, b: &Binding, live: &AppState, action: &Action) -> Result<()> {
        for at in locations(action).into_iter().flatten() {
            match at {
                Location::Pixel(_) => b.check_pixel(live, at, self.mutated)?,
                Location::Element(_) => {
                    b.checked(live, at)?;
                }
            }
        }
        if matches!(action, Action::Type(_) | Action::Key(_)) {
            self.check_focus(b, live)?;
            #[cfg(target_os = "macos")]
            anyhow::ensure!(
                b.window.id.is_some() && crate::appkit::focused_window_id(b.pid) == b.window.id,
                "target window does not own keyboard focus; take a fresh ui_snapshot"
            );
            // Pin subsequent type/key requests to this particular editor.
            self.expected_focus = live.focused;
            self.clicked = None;
        }
        Ok(())
    }
}

// These short-lived expectations are local to the worker. Never emit field
// contents, selections or predicted text in the tool result or debug logs.
pub(super) enum Probe {
    Unknown,
    Control(usize, States),
    Value(usize, String, Option<String>),
    Selection(usize, String),
    Typed(usize, String, Option<String>),
    Scroll(usize, crate::ScrollDir, Vec<(usize, Rect)>),
}

fn control_states(e: &Element) -> States {
    e.states & (States::CHECKED | States::SELECTED | States::EXPANDED | States::COLLAPSED)
}

impl Probe {
    pub(super) fn new(b: &Binding, state: &AppState, action: &Action) -> Self {
        match action {
            Action::Click(at, crate::MouseButton::Left, 1) => {
                let Some(e) = b.hit(*at).and_then(|i| state.element(i)) else {
                    return Self::Unknown;
                };
                Self::Control(e.index, control_states(e))
            }
            Action::Invoke(i, _) => Self::Control(*i, control_states(&state.elements[*i])),
            Action::SetValue(i, text) => {
                Self::Value(*i, text.clone(), state.elements[*i].value.clone())
            }
            Action::SelectText(i, text) => Self::Selection(*i, text.clone()),
            Action::Type(text) => match state.focused_element() {
                Some(e) => Self::Typed(e.index, text.clone(), e.value.clone()),
                None => Self::Unknown,
            },
            Action::Scroll(at, dir, _) => {
                let Some(point) = b.point(*at) else {
                    return Self::Unknown;
                };
                let Some(area) = state
                    .elements
                    .iter()
                    .filter(|e| is_scroll_area(e) && e.frame.is_some_and(|r| r.contains(point)))
                    .min_by(|a, b| a.frame.unwrap().area().total_cmp(&b.frame.unwrap().area()))
                else {
                    return Self::Unknown;
                };
                let viewport = area.frame.unwrap();
                let items: Vec<_> = state
                    .elements
                    .iter()
                    .filter_map(|e| {
                        let key = b.elements.get(e.index)?;
                        let frame = e.frame?;
                        if (key.identifier.is_none() && key.title.is_none())
                            || !viewport.contains(frame.center())
                            || !inside(state, e, area.index)
                            || key != &Identity::from(e)
                        {
                            return None;
                        }
                        Some((e.index, frame))
                    })
                    .collect();
                if items.is_empty() {
                    Self::Unknown
                } else {
                    Self::Scroll(area.index, *dir, items)
                }
            }
            _ => Self::Unknown,
        }
    }

    pub(super) fn effect(&self, b: &Binding, live: &AppState) -> Effect {
        let element = |index| {
            let e = live.element(index)?;
            b.elements.get(index)?.same_control(e, true).then_some(e)
        };
        match self {
            Self::Control(i, old) => {
                let Some(e) = element(*i) else {
                    return Effect::Unverified;
                };
                if control_states(e) != *old {
                    Effect::Verified
                } else if !old.is_empty()
                    || matches!(
                        e.platform_role.as_str(),
                        "AXCheckBox" | "AXSwitch" | "AXRadioButton"
                    )
                {
                    Effect::Unchanged
                } else {
                    // An ordinary push button can take effect with no exposed
                    // control state change. Neither focus nor page churn proves it.
                    Effect::Unverified
                }
            }
            Self::Selection(i, text) if live.focused == Some(*i) && element(*i).is_some() => {
                match live.selected_text.as_deref() {
                    Some(value) if value == text => Effect::Verified,
                    _ => Effect::Unverified,
                }
            }
            Self::Value(i, text, old) | Self::Typed(i, text, old) => {
                let typed = matches!(self, Self::Typed(..));
                if typed && live.focused != Some(*i) {
                    return Effect::Unverified;
                }
                let Some(value) = element(*i).and_then(|e| e.value.as_deref()) else {
                    return Effect::Unverified;
                };
                if !typed && value == text {
                    Effect::Verified
                } else if old.as_deref() == Some(value) {
                    Effect::Unchanged
                } else if typed
                    && !text.is_empty()
                    && old.as_deref().is_some_and(|before| {
                        // A substring appearing elsewhere is insufficient. A pure
                        // insertion leaves the previous prefix and suffix intact.
                        value.len() == before.len() + text.len()
                            && before
                                .char_indices()
                                .map(|(i, _)| i)
                                .chain([before.len()])
                                .any(|i| {
                                    let (start, end) = before.split_at(i);
                                    value
                                        .strip_prefix(start)
                                        .and_then(|rest| rest.strip_prefix(text))
                                        == Some(end)
                                })
                    })
                {
                    Effect::Verified
                } else {
                    Effect::Unverified
                }
            }
            Self::Scroll(area, dir, items) if element(*area).is_some() => {
                let mut unchanged = false;
                for &(index, before) in items {
                    let Some(e) = live.element(index) else {
                        continue;
                    };
                    let Some(after) = e.frame else {
                        continue;
                    };
                    let mut current = Identity::from(e);
                    current.frame = Some(before);
                    if current != b.elements[index] || !inside(live, e, *area) {
                        continue;
                    }
                    let dx = after.min_x() - before.min_x();
                    let dy = after.min_y() - before.min_y();
                    let forward = match dir {
                        crate::ScrollDir::Down => -dy,
                        crate::ScrollDir::Up => dy,
                        crate::ScrollDir::Right => -dx,
                        crate::ScrollDir::Left => dx,
                    };
                    if forward > 0.5 {
                        return Effect::Verified;
                    }
                    unchanged |= before == after;
                }
                if unchanged {
                    Effect::Unchanged
                } else {
                    Effect::Unverified
                }
            }
            _ => Effect::Unverified,
        }
    }
}

fn inside(state: &AppState, node: &Element, area: usize) -> bool {
    let mut current = node;
    while let Some(i) = current.parent.filter(|&i| i < current.index) {
        if i == area {
            return true;
        }
        let Some(parent) = state.element(i) else {
            break;
        };
        if is_scroll_area(parent) {
            break;
        }
        current = parent;
    }
    false
}
