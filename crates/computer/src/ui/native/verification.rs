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
    // A screenshot authorizes coordinates only. Even on backends which
    // attach a tree its internal indexes must never become exposed targets.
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
    pub(super) fn hit(&self, at: Location) -> Option<usize> {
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

    pub(super) fn check_pixel<'a>(
        &self,
        live: &'a AppState,
        at: Location,
        mutated: bool,
    ) -> Result<Option<&'a Element>> {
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
                return Ok(Some(e));
            }
        } else if !mutated {
            return Ok(None);
        }
        bail!("cannot revalidate coordinate after an action; take a fresh app screenshot")
    }

    #[cfg(target_os = "macos")]
    pub(super) fn requires_visual_verification(&self, action: &Action) -> bool {
        self.image.is_some()
            && self.elements.is_empty()
            && matches!(action, Action::Click(..) | Action::Drag(..))
    }

    #[cfg(target_os = "macos")]
    fn visual_points(
        &self,
        action: &Action,
        mut check_control: impl FnMut(Point, bool) -> Result<()>,
    ) -> Result<Vec<Point>> {
        let mut points = Vec::with_capacity(2);
        for at in locations(action).into_iter().flatten() {
            let point = self.point(at).ok_or_else(stale)?;
            // Clicks resolve their own AX hit at dispatch. A wheel addresses
            // the viewport, not the moving text/link under it. scroll::send
            // rechecks the point against the live window stack on every tick.
            match action {
                Action::Drag(..) => check_control(point, true)?,
                Action::Hover(..) => check_control(point, false)?,
                _ => {}
            }
            points.push(point);
        }
        Ok(points)
    }
}

pub(super) fn locations(action: &Action) -> [Option<Location>; 2] {
    let at = match *action {
        Action::Click(at, ..) | Action::Hover(at) | Action::Scroll(at, ..) => at,
        Action::Drag(from, to, _) => return [Some(from), Some(to)],
        Action::SetValue(i, _) | Action::SelectText(i, _) | Action::Invoke(i, _) => {
            Location::Element(i)
        }
        Action::Type(_)
        | Action::Key(_)
        | Action::Wait(_)
        | Action::WaitFor(..)
        | Action::ClickNamed(..) => return [None, None],
    };
    [Some(at), None]
}

#[derive(Clone, Copy)]
pub(super) struct BatchGuard {
    pub(super) mutated: bool,
    expected_focus: Option<usize>,
    clicked: Option<Location>,
    #[cfg(target_os = "macos")]
    visual_focus: Option<crate::appkit::hit::Focus>,
    #[cfg(target_os = "macos")]
    batch_press: bool,
}

impl BatchGuard {
    pub(super) fn new(b: &Binding) -> Self {
        Self {
            mutated: false,
            expected_focus: b.focused,
            clicked: None,
            #[cfg(target_os = "macos")]
            visual_focus: b.visual_focus,
            #[cfg(target_os = "macos")]
            batch_press: false,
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
                #[cfg(target_os = "macos")]
                if self.expected_focus != Some(i) {
                    self.visual_focus = None;
                }
                self.expected_focus = Some(i);
                self.clicked = None;
            }
            Action::Wait(_) | Action::WaitFor(..) | Action::ClickNamed(..) => return,
            _ => {}
        }
        self.mutated = true;
    }

    pub(super) fn editor_matches(&self, b: &Binding, live: &AppState, e: &Element) -> bool {
        if self.check_focus(b, live).is_ok() {
            return true;
        }
        let Some(at) = self.clicked else { return false };
        // A click can reveal a new editor. Never adopt a pre-existing sibling.
        let id = Identity::from(e);
        if b.elements.contains(&id) {
            return false;
        }
        let hit = b
            .point(at)
            .is_some_and(|p| e.frame.is_some_and(|r| r.contains(p)));
        // Outside the click point, only a named control disappearing and
        // yielding a single new editor can explain the focus transition.
        let dismissed = self
            .expected_focus
            .and_then(|i| b.elements.get(i))
            .and_then(|old| old.title.as_deref())
            .is_some_and(|name| !name.is_empty() && matches!(lookup::unique(live, name), Ok(None)));
        hit || (dismissed
            && live
                .elements
                .iter()
                .filter(|item| {
                    item.states.contains(States::EDITABLE)
                        && !item.states.intersects(States::OFFSCREEN | States::DISABLED)
                })
                .count()
                == 1
            && !b.elements.iter().any(|old| {
                old.role == id.role
                    && (old.frame == id.frame
                        || old.identifier.is_some() && old.identifier == id.identifier)
            }))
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

    #[cfg(target_os = "macos")]
    fn click_check(&self, b: &Binding, action: &Action) -> crate::appkit::ClickCheck {
        use crate::appkit::ClickCheck;
        match (self.mutated, b.dynamic, action) {
            (false, false, Action::Click(Location::Pixel(_), crate::MouseButton::Left, 1)) => {
                ClickCheck::Direct
            }
            (false, false, _) => ClickCheck::Precise,
            (false, true, Action::Click(_, crate::MouseButton::Left, 1)) => ClickCheck::Dynamic,
            (true, _, Action::Click(Location::Pixel(_), crate::MouseButton::Left, 1))
                if self.batch_press =>
            {
                ClickCheck::Batch
            }
            _ => ClickCheck::Detailed,
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn check_visual(
        &self,
        backend: &crate::appkit::GuiBackend,
        b: &Binding,
        action: &Action,
        watch: Option<&crate::appkit::observe::Watch>,
    ) -> Result<()> {
        use crate::appkit::hit;
        let visual = b.image.is_some() && b.elements.is_empty();
        *backend.expected_focus.lock().unwrap() =
            if matches!(action, Action::Type(_) | Action::Key(_)) {
                self.visual_focus
            } else {
                None
            };
        if !visual {
            return Ok(());
        }
        // An AX hit at dispatch cannot establish what was under the
        // screenshot point earlier. Never silently acquire a second grant.
        let verification = if b.requires_visual_verification(action) {
            Some(b.click_evidence.as_deref().zip(watch).ok_or_else(|| {
                anyhow::anyhow!(
                    "stale_target: cannot compare the original pixels with a live view. No press sent. Use an authorized visual observation or an identified control."
                )
            })?)
        } else {
            None
        };
        let points = b.visual_points(action, |point, press| {
            backend.check_running()?;
            hit::PointerTarget::read(b.pid, &b.window, point, press)?;
            Ok(())
        })?;
        if let Some((evidence, watch)) = verification {
            let app = AppInfo::new(&b.name).with_pid(b.pid);
            evidence.check(
                backend,
                &app,
                &b.window,
                &points,
                watch,
                self.click_check(b, action),
            )?;
        }
        Ok(())
    }

    // An editor can update the browser title while typing. The visual
    // keyboard check below still requires its original identity if so.
    pub(super) fn check_window(&self, b: &Binding, live: &AppState, action: &Action) -> Result<()> {
        #[cfg(target_os = "macos")]
        let keyboard = b.image.is_some()
            && b.elements.is_empty()
            && self.visual_focus.is_some()
            && matches!(action, Action::Type(_) | Action::Key(_));
        #[cfg(not(target_os = "macos"))]
        let keyboard = {
            let _ = action;
            false
        };
        b.check_window(live, self.mutated || keyboard)
    }

    #[cfg(target_os = "macos")]
    fn window_shortcut(
        &mut self,
        b: &Binding,
        live: &AppState,
        action: &Action,
        key_window: Option<u64>,
    ) -> Result<bool> {
        use crate::appkit::{browser_window_command, hit::browser_window};
        let Action::Key(key) = action else {
            return Ok(false);
        };
        if !browser_window(&b.name)
            || b.window != live.window
            || !browser_window_command(&key.parse()?)
        {
            return Ok(false);
        }
        // Both tree and visual bindings refer to the browser's own key
        // window. A window command never authorizes a new text destination.
        b.check_window(live, false)?;
        anyhow::ensure!(
            b.window.id.is_some() && key_window == b.window.id,
            "The target window no longer owns keyboard focus."
        );
        if self.clicked.take().is_some() {
            self.visual_focus = None;
            self.expected_focus = None;
        }
        Ok(true)
    }

    #[cfg(target_os = "macos")]
    fn check_visual_keyboard(
        &mut self,
        b: &Binding,
        live: &AppState,
        action: &Action,
        key_window: Option<u64>,
        read_focus: impl FnOnce() -> Option<crate::appkit::hit::Focus>,
    ) -> Result<()> {
        if self.window_shortcut(b, live, action, key_window)? {
            return Ok(());
        }
        anyhow::ensure!(
            b.window.id.is_some() && key_window == b.window.id,
            "The target window no longer owns keyboard focus."
        );
        let clicked = self.clicked.and_then(|at| b.point(at));
        let focus = read_focus().ok_or_else(|| {
            anyhow::anyhow!(
                "The bound window exposes no keyboard destination. No input sent for this step. Inspect the intended control inside the app."
            )
        })?;
        if matches!(action, Action::Type(_)) && focus.editable {
            focus.check_editor()?;
        }
        anyhow::ensure!(
            focus.in_document(b.browser_document) && focus.accepts(
                self.visual_focus,
                clicked,
                matches!(action, Action::Type(_))
            ),
            "The app's keyboard destination does not match the bound control. No input sent for this step. Recheck the intended control without bringing the app forward."
        );
        self.visual_focus = Some(focus);
        self.clicked = None;
        Ok(())
    }

    // A visual click can reveal a new editor. A tree target still requires
    // the original ancestry/identity verification, even at the same point.
    #[cfg(target_os = "macos")]
    pub(super) fn local_editor(
        &self,
        b: &Binding,
        focus: crate::appkit::hit::Focus,
    ) -> Result<bool> {
        if !focus.editable {
            return Ok(false);
        }
        focus.check_editor()?;
        anyhow::ensure!(
            focus.in_document(b.browser_document),
            "Browser document changed while waiting for an editor."
        );
        Ok(focus.accepts(
            self.visual_focus,
            self.clicked.and_then(|at| b.point(at)),
            true,
        ))
    }

    #[cfg(target_os = "macos")]
    fn bind_tree_focus(
        &mut self,
        b: &Binding,
        e: &Element,
        focus: crate::appkit::hit::Focus,
        typing: bool,
    ) -> Result<()> {
        if typing {
            focus.check_editor()?;
        }
        anyhow::ensure!(
            focus.in_document(b.browser_document)
                && focus.bounds == e.frame
                && (self.clicked.is_some()
                    || self
                        .visual_focus
                        .is_none_or(|old| focus.same_destination(old))),
            "The bound editor or document changed before keyboard input."
        );
        self.visual_focus = Some(focus);
        self.clicked = None;
        self.expected_focus = Some(e.index);
        Ok(())
    }

    pub(super) fn check(&mut self, b: &Binding, live: &AppState, action: &Action) -> Result<()> {
        #[cfg(target_os = "macos")]
        if b.image.is_some() && b.elements.is_empty() {
            b.preflight(action)?;
            self.batch_press = self.mutated
                && b.window == live.window
                && matches!(
                    action,
                    Action::Click(Location::Pixel(_), crate::MouseButton::Left, 1)
                );
            if b.requires_visual_verification(action) {
                if let Some(document) = b.browser_document {
                    let current = crate::appkit::hit::Focus::browser_document(
                        &b.name, b.pid, &b.window, None,
                    );
                    anyhow::ensure!(
                        current.is_none_or(|now| now == document),
                        "stale_target: the bound browser document changed. No press sent."
                    );
                    self.batch_press &= current.is_some();
                }
            }
            anyhow::ensure!(
                !b.dynamic
                    || b.click_evidence.is_some()
                    || !matches!(action, Action::Click(..) | Action::Drag(..)),
                "stale_target: no visual evidence for a moving target"
            );
            if matches!(action, Action::Type(_) | Action::Key(_)) {
                self.check_visual_keyboard(
                    b,
                    live,
                    action,
                    crate::appkit::focused_window_id(b.pid),
                    || crate::appkit::hit::Focus::read(b.pid, &b.window),
                )?;
            }
            return Ok(());
        }
        for at in locations(action).into_iter().flatten() {
            match at {
                Location::Pixel(_) => {
                    let hit = b.check_pixel(live, at, self.mutated)?;
                    // A viewport is enough for a wheel event, but it cannot
                    // tell us what would be pressed in a moving image.
                    if b.dynamic && matches!(action, Action::Click(..) | Action::Drag(..)) {
                        anyhow::ensure!(
                            hit.is_some_and(|e| e.primary_action().is_some()
                                || e.states.contains(States::EDITABLE)),
                            "Cannot verify the control in a dynamic screenshot. Inspect a fresh observation."
                        );
                    }
                }
                Location::Element(_) => {
                    b.checked(live, at)?;
                }
            }
        }
        if matches!(action, Action::Type(_) | Action::Key(_)) {
            #[cfg(target_os = "macos")]
            let key_window = crate::appkit::focused_window_id(b.pid);
            #[cfg(target_os = "macos")]
            if self.window_shortcut(b, live, action, key_window)? {
                return Ok(());
            }
            self.check_focus(b, live)?;
            #[cfg(target_os = "macos")]
            anyhow::ensure!(
                b.window.id.is_some() && key_window == b.window.id,
                "target window does not own keyboard focus; take a fresh ui_snapshot"
            );
            #[cfg(target_os = "macos")]
            {
                let focus = crate::appkit::hit::Focus::read(b.pid, &b.window)
                    .ok_or_else(|| anyhow::anyhow!("The bound keyboard control is unavailable."))?;
                self.bind_tree_focus(
                    b,
                    live.focused_element().ok_or_else(stale)?,
                    focus,
                    matches!(action, Action::Type(_)),
                )?;
            }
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
        #[cfg(target_os = "macos")]
        if b.image.is_some() && b.elements.is_empty() {
            // The window watch supplies visual and focus evidence. Do not
            // schedule a second, whole-tree verification read.
            return Self::Unknown;
        }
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

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::appkit::hit::Focus;

    fn background_tab() -> (AppState, Binding) {
        let (c, mut b) = targeting_tests::fixture(false, true);
        let mut live = c.state("Editor").unwrap().clone();
        b.name = "Google Chrome".into();
        b.window.title = Some("Test tab".into());
        b.image = Some([800, 600]);
        b.elements.clear();
        live.app = AppInfo::new(&b.name).with_pid(b.pid).with_active(false);
        live.window = b.window.clone();
        live.elements.clear();
        (live, b)
    }

    #[test]
    fn a_document_bound_without_an_editor_cannot_type_into_another_document() {
        let (live, mut b) = background_tab();
        b.browser_document = Some(24);
        let mut guard = BatchGuard::new(&b);
        let at = Location::Pixel([100, 100]);
        let p = b.point(at).unwrap();
        guard.record(&b, &Action::Click(at, crate::MouseButton::Left, 1));
        let focus = Focus::editor_fixture(Rect::new(p.x, p.y, 100., 30.));
        assert!(guard.local_editor(&b, focus).is_err());
        assert!(guard
            .check_visual_keyboard(
                &b,
                &live,
                &Action::Type("abc".into()),
                b.window.id,
                || Some(focus)
            )
            .is_err());
        b.browser_document = Some(23);
        assert!(guard.local_editor(&b, focus).unwrap());
    }

    #[test]
    fn tree_keyboard_steps_keep_native_focus_across_chunks_and_waits() {
        let (c, mut b) = targeting_tests::fixture(false, true);
        let live = c.state("Editor").unwrap();
        let e = &live.elements[2];
        let focus = Focus::editor_fixture(e.frame.unwrap());
        b.visual_focus = Some(focus);
        b.browser_document = Some(23);
        let mut guard = BatchGuard::new(&b);
        guard.bind_tree_focus(&b, e, focus, true).unwrap();
        let backend = crate::appkit::GuiBackend::default();
        guard
            .check_visual(&backend, &b, &Action::Type("a\tb".into()), None)
            .unwrap();
        assert!(backend
            .expected_focus
            .lock()
            .unwrap()
            .is_some_and(|f| f.same_destination(focus)));
        let sibling = Focus::editor_fixture(e.frame.unwrap().offset(0., 25.));
        assert!(guard.bind_tree_focus(&b, e, sibling, true).is_err());
        b.browser_document = Some(24);
        assert!(guard.bind_tree_focus(&b, e, focus, true).is_err());
    }

    #[test]
    fn window_zoom_in_a_background_browser_without_an_editor() {
        for name in ["Google Chrome", "Safari", "Firefox"] {
            let (mut live, mut b) = background_tab();
            b.name = name.to_owned();
            live.app = AppInfo::new(name).with_pid(b.pid).with_active(false);
            let mut guard = BatchGuard::new(&b);
            let zoom = Action::Key("cmd+-".into());
            guard.check_window(&b, &live, &zoom).unwrap();
            assert!(guard
                .check_visual_keyboard(&b, &live, &zoom, Some(9999), || None)
                .is_err());
            let answer = guard.check_visual_keyboard(&b, &live, &zoom, b.window.id, || None);
            assert!(
                answer.is_ok(),
                "{name} zoom in the verified key window: {answer:?}"
            );
        }
    }
    #[test]
    fn session_93_tree_shortcuts_use_the_same_window_proof_as_pixels() {
        let (mut live, mut b) = background_tab();
        b.image = None;
        b.focused = None;
        live.focused = None;
        let mut guard = BatchGuard::new(&b);
        for chord in ["cmd+-", "cmd+-", "cmd+f"] {
            let key = Action::Key(chord.into());
            assert!(guard.window_shortcut(&b, &live, &key, b.window.id).unwrap());
            guard.record(&b, &key);
        }
        for chord in ["cmd+a", "cmd+c", "Return", "Tab", "cmd+w"] {
            let key = Action::Key(chord.into());
            assert!(!guard.window_shortcut(&b, &live, &key, b.window.id).unwrap());
        }
        let zoom = Action::Key("cmd+-".into());
        assert!(guard.window_shortcut(&b, &live, &zoom, None).is_err());
        assert!(guard.window_shortcut(&b, &live, &zoom, Some(99)).is_err());
        live.window.title = Some("A different tab".into());
        assert!(!guard
            .window_shortcut(&b, &live, &zoom, b.window.id)
            .unwrap());
        live.window = b.window.clone();
        live.app.pid = Some(99);
        assert!(guard
            .window_shortcut(&b, &live, &zoom, b.window.id)
            .is_err());
    }

    #[test]
    fn batch_click_uses_local_evidence_only_on_the_same_window() {
        use crate::appkit::ClickCheck;
        let (mut live, mut b) = background_tab();
        b.browser_document = None;
        let mut guard = BatchGuard::new(&b);
        let at = Location::Pixel([100, 150]);
        let click = Action::Click(at, crate::MouseButton::Left, 1);
        guard.check(&b, &live, &click).unwrap();
        assert!(guard.click_check(&b, &click) == ClickCheck::Direct);
        for action in [
            Action::Click(at, crate::MouseButton::Left, 2),
            Action::Click(at, crate::MouseButton::Right, 1),
            Action::Drag(at, Location::Pixel([600, 200]), None),
        ] {
            assert!(guard.click_check(&b, &action) == ClickCheck::Precise);
        }
        guard.record(&b, &click);
        let end = Location::Pixel([600, 200]);
        let second = Action::Click(end, crate::MouseButton::Left, 1);
        guard.check(&b, &live, &second).unwrap();
        assert!(guard.click_check(&b, &second) == ClickCheck::Batch);
        for action in [
            Action::Click(end, crate::MouseButton::Left, 2),
            Action::Click(end, crate::MouseButton::Right, 1),
            Action::Drag(at, end, None),
        ] {
            guard.check(&b, &live, &action).unwrap();
            assert!(guard.click_check(&b, &action) == ClickCheck::Detailed);
        }
        live.window.title = Some("Changed document".into());
        guard.check(&b, &live, &second).unwrap();
        assert!(guard.click_check(&b, &second) == ClickCheck::Detailed);
    }

    #[test]
    fn session_93_background_zoom_and_find_do_not_need_an_ax_leaf() {
        let (mut live, b) = background_tab();
        let mut guard = BatchGuard::new(&b);
        for key in [
            "cmd+-",
            "cmd+-",
            "cmd+-",
            "cmd+-",
            "cmd+equal",
            "cmd+plus",
            "cmd+0",
            "cmd+f",
            "cmd+g",
            "cmd+shift+g",
        ] {
            let action = Action::Key(key.into());
            guard.check_window(&b, &live, &action).unwrap();
            guard
                .check_visual_keyboard(&b, &live, &action, b.window.id, || {
                    panic!("unexpected AX read")
                })
                .unwrap();
            guard.record(&b, &action);
        }
        for key in [
            "cmd+a",
            "cmd+c",
            "cmd+v",
            "cmd+w",
            "cmd+shift+f",
            "Return",
            "a",
        ] {
            let action = Action::Key(key.into());
            assert!(guard
                .check_visual_keyboard(&b, &live, &action, b.window.id, || None)
                .is_err());
        }
        let zoom = Action::Key("cmd+-".into());
        for key_window in [None, Some(99)] {
            assert!(guard
                .check_visual_keyboard(&b, &live, &zoom, key_window, || None)
                .is_err());
        }
        live.window.title = Some("Another tab".into());
        assert!(guard
            .check_visual_keyboard(&b, &live, &zoom, b.window.id, || None)
            .is_err());
        live.window.id = Some(99);
        assert!(guard.check_window(&b, &live, &zoom).is_err());
    }

    #[test]
    fn session_93_selection_typing_return_keep_the_bound_editor_after_reflow() {
        let (mut live, mut b) = background_tab();
        let frame = Rect::new(120., 280., 190., 40.);
        b.visual_focus = Some(Focus::editor_fixture(frame));
        live.window.title = Some("Updated test tab".into());
        let mut guard = BatchGuard::new(&b);
        for (i, action) in [
            Action::Key("cmd+a".into()),
            Action::Type("test".into()),
            Action::Key("Return".into()),
        ]
        .into_iter()
        .enumerate()
        {
            guard.check_window(&b, &live, &action).unwrap();
            let focus = Focus::editor_fixture(frame.offset(0., i as f64 * 25.));
            guard
                .check_visual_keyboard(&b, &live, &action, b.window.id, || Some(focus))
                .unwrap();
            guard.record(&b, &action);
        }
        let send = Action::Key("Return".into());
        let absent = guard
            .check_visual_keyboard(&b, &live, &send, b.window.id, || None)
            .unwrap_err();
        assert!(absent.to_string().contains("no keyboard destination"));
        assert!(guard
            .check_visual_keyboard(&b, &live, &send, Some(99), || Some(Focus::editor_fixture(
                frame
            )))
            .is_err());
        live.app.pid = Some(99);
        assert!(guard.check_window(&b, &live, &send).is_err());
        assert!(BatchGuard::new(&b).check_window(&b, &live, &send).is_err());
    }

    #[test]
    fn session_89_scroll_does_not_require_a_stationary_ax_leaf() {
        let (_, mut b) = targeting_tests::fixture(false, true);
        b.window.frame = Rect::new(0., 25., 1710., 1012.);
        b.image = Some([1072, 634]);
        b.elements.clear();
        let stale_leaf = |_: Point, _: bool| bail!("The control is hidden or has moved.");
        for (id, x, amount) in [(6, 500, 0.7), (9, 500, 0.7), (14, 600, 0.8)] {
            b.id = id;
            b.dynamic = id != 14;
            let at = Location::Pixel([x, 400]);
            let scroll = Action::Scroll(at, crate::ScrollDir::Down, ScrollAmount::Pages(amount));
            b.preflight(&scroll).unwrap();
            assert_eq!(
                b.visual_points(&scroll, stale_leaf).unwrap(),
                [b.point(at).unwrap()]
            );
            assert!(b.visual_points(&Action::Hover(at), stale_leaf).is_err());
            assert!(b
                .visual_points(&Action::Drag(at, at, None), stale_leaf)
                .is_err());
        }
        let outside = Action::Scroll(
            Location::Pixel([1072, 400]),
            crate::ScrollDir::Down,
            ScrollAmount::Steps(2),
        );
        assert!(b.visual_points(&outside, stale_leaf).is_err());
    }

    #[test]
    fn session_93_pixels_use_the_window_grid_on_a_secondary_display() {
        let (_, mut b) = targeting_tests::fixture(false, true);
        b.window.frame = Rect::new(-900., 25., 855., 506.);
        b.image = Some([1072, 634]);
        b.elements.clear();
        let click = Action::Click(Location::Pixel([500, 380]), crate::MouseButton::Left, 1);
        let points = b.visual_points(&click, |_, _| unreachable!()).unwrap();
        assert_eq!(points.len(), 1);
        let point = points[0];
        assert_eq!(((point.x + 900.) * 2.) as usize, 797);
        assert_eq!(((point.y - 25.) * 2.) as usize, 606);
    }

    #[test]
    fn visual_binding_needs_neither_indexes_nor_a_post_click_tree_probe() {
        let (mut c, mut b) = targeting_tests::fixture(false, true);
        b.image = Some([800, 600]);
        b.elements.clear();
        // In this fixture any include_tree=true request returns 3 controls.
        let live = c
            .get_app_state("Editor", &window_options(&b).include_tree(false))
            .unwrap();
        assert!(live.elements.is_empty());
        let click = Action::Click(Location::Pixel([40, 80]), crate::MouseButton::Left, 1);
        let mut guard = BatchGuard::new(&b);
        guard.check(&b, live, &click).unwrap();
        let backend = crate::appkit::GuiBackend::default();
        assert!(b.requires_visual_verification(&click));
        let err = guard.check_visual(&backend, &b, &click, None).unwrap_err();
        assert!(err.to_string().contains("No press sent"));
        let at = Location::Pixel([40, 80]);
        let drag = Action::Drag(at, at, None);
        assert!(b.requires_visual_verification(&drag));
        assert!(guard.check_visual(&backend, &b, &drag, None).is_err());
        let wheel = Action::Scroll(at, crate::ScrollDir::Down, ScrollAmount::Pages(0.7));
        assert!(!b.requires_visual_verification(&wheel));
        guard.check_visual(&backend, &b, &wheel, None).unwrap();
        guard.record(&b, &click);
        assert!(matches!(Probe::new(&b, live, &click), Probe::Unknown));
        assert!(guard.check_visual(&backend, &b, &click, None).is_err());
        b.dynamic = true;
        assert!(BatchGuard::new(&b)
            .check_visual(&backend, &b, &click, None)
            .is_err());
    }
}
