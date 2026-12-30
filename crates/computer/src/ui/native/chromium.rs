//! Chromium can add an entire renderer subtree between a snapshot and a
//! click. Tree positions are local to one read, not stable AX identities.
use super::*;
use computer_use::ElementStates as States;

fn same_label(a: &Identity, b: &Identity) -> bool {
    a.role == b.role && a.title == b.title && a.identifier == b.identifier
}

// Only the ordinal of a parent may change. Web pages can reuse identifiers
// for entirely different controls during navigation, even in the same window.
fn same_path(old: &[Identity], mut i: usize, new: &[Identity], mut j: usize) -> bool {
    loop {
        let (Some(a), Some(b)) = (old.get(i), new.get(j)) else {
            return false;
        };
        if !same_label(a, b)
            || a.primary != b.primary
            || a.frame != b.frame
            || a.role == "AXWebArea"
        {
            return false;
        }
        match (a.parent, b.parent) {
            (None, None) => return true,
            (Some(left), Some(right)) if left < i && right < j => (i, j) = (left, right),
            _ => return false,
        }
    }
}

/// Try the ordinary identity check first. Only a single left click may
/// relocate a native browser control, and only before dispatch.
pub(super) fn validate_click(
    guard: &mut BatchGuard,
    binding: &mut Arc<Binding>,
    state: &AppState,
    action: &mut Action,
) -> Result<()> {
    if guard.check(binding, state, action).is_err() {
        rebind_click(binding, state, action)?;
        guard.check(binding, state, action)?;
    }
    Ok(())
}

fn rebind_click(binding: &mut Arc<Binding>, state: &AppState, action: &mut Action) -> Result<()> {
    let Action::Click(at, crate::MouseButton::Left, 1) = action else {
        return Err(stale());
    };
    let old_index = binding.hit(*at).ok_or_else(stale)?;
    let old = binding.elements.get(old_index).ok_or_else(stale)?;
    anyhow::ensure!(
        is_chromium_browser(&binding.name)
            && state.app.pid == Some(binding.pid)
            && app_matches(&state.app, &binding.name)
            && binding.window.id.is_some()
            && state.window == binding.window,
        "Browser window changed before input. Refresh the application snapshot."
    );
    anyhow::ensure!(
        !binding.truncated && !state.truncated,
        "Incomplete browser control tree. Cannot verify a renumbered target."
    );
    let complete = |s: &String| !s.is_empty() && s.chars().count() <= MAX_TEXT;
    anyhow::ensure!(
        old.primary
            && old.title.as_ref().is_some_and(complete)
            && old.identifier.as_ref().is_none_or(complete)
            && old
                .frame
                .is_some_and(|r| !r.is_empty() && binding.window.frame.contains(r.center())),
        "Browser target lacks a stable accessible name, action or position."
    );
    let current: Vec<_> = state.elements.iter().map(Identity::from).collect();
    let unique = |nodes: &[Identity]| -> Result<usize> {
        let mut candidates = nodes.iter().enumerate().filter(|(_, n)| same_label(old, n));
        let (index, _) = candidates.next().ok_or_else(|| {
            anyhow::anyhow!("The browser control disappeared or changed identity.")
        })?;
        anyhow::ensure!(
            candidates.next().is_none(),
            "Ambiguous browser target. Inspect a new observation."
        );
        Ok(index)
    };
    unique(&binding.elements)?;
    let index = unique(&current)?;
    let live = &state.elements[index];
    anyhow::ensure!(
        live.index == index
            && !live
                .states
                .intersects(States::OFFSCREEN | States::DISABLED | States::EDITABLE)
            && live.primary_action().is_some_and(|a| a.name == "AXPress")
            && same_path(&binding.elements, old_index, &current, index),
        "Browser control moved, changed ancestry or is no longer actionable."
    );
    match at {
        Location::Pixel(_) => {
            let point = binding.point(*at).ok_or_else(stale)?;
            anyhow::ensure!(
                state.element_at(point).map(|e| e.index) == Some(index),
                "The screenshot coordinate now hits another control."
            );
        }
        Location::Element(i) => *i = index,
    }
    tracing::debug!(
        window = ?binding.window.id, old_index, index,
        "verified renumbered browser control"
    );
    *binding = Arc::new(Binding {
        id: binding.id,
        name: binding.name.clone(),
        pid: binding.pid,
        window: state.window.clone(),
        active: state.app.is_active,
        focused: state.focused,
        elements: current,
        image: binding.image,
        dynamic: binding.dynamic,
        click_evidence: binding.click_evidence.clone(),
        visual_focus: binding.visual_focus,
        browser_document: binding.browser_document,
        truncated: false,
    });
    Ok(())
}

/// Validate the original window before asking Chromium to treat it as key.
/// Do this before resolving a name or reading the tree for the final click:
/// Chromium may rebuild that tree in response to the focus notification.
pub(super) fn prepare(
    c: &mut Computer<Platform>,
    b: &Binding,
    guard: &BatchGuard,
    action: &Action,
) -> Result<()> {
    if !matches!(
        action,
        Action::Click(..)
            | Action::ClickNamed(..)
            | Action::Type(..)
            | Action::Key(..)
            | Action::Invoke(..)
            | Action::Drag(..)
    ) {
        return Ok(());
    }
    c.backend().check_running()?;
    let app = format!("pid:{}", b.pid);
    c.get_app_state(&app, &window_options(b).include_tree(false))?;
    let state = c.state(&app).ok_or_else(stale)?;
    guard.check_window(b, state, action)?;
    crate::appkit::sheet::check_unblocked(b.pid, b.window.id)?;
    c.backend().check_running()?;
    let focus = &c.backend().focus;
    focus.select(Some(b.pid));
    focus.before_press(&state.app, &state.window)?;
    Ok(c.backend().check_running()?)
}

#[cfg(test)]
mod tests;
