use super::*;
use computer_use::ElementStates as States;
use std::time::{Duration, Instant};

// Name uniqueness needs a wider view than published snapshots. Apply the
// same bounded read at lookup and immediately before the named click.
pub(super) fn target_options(b: &Binding, named: bool) -> CaptureOptions {
    let options = window_options(b);
    if named {
        options.max_nodes(1200).max_depth(64)
    } else {
        options
    }
}

fn visible(state: &AppState, e: &Element) -> bool {
    !e.states.intersects(States::DISABLED | States::OFFSCREEN)
        && e.frame
            .is_some_and(|r| !r.is_empty() && state.window.frame.contains(r.center()))
}

pub(super) fn unique(state: &AppState, name: &str) -> Result<Option<usize>> {
    anyhow::ensure!(
        !state.truncated,
        "incomplete control tree; cannot verify a unique name. Inspect an app screenshot and use a visible coordinate"
    );
    let mut found = state
        .elements
        .iter()
        .filter(|e| visible(state, e) && Identity::from(*e).title.as_deref() == Some(name));
    let first = found.next().map(|e| e.index);
    anyhow::ensure!(
        found.next().is_none(),
        "ambiguous control name; inspect a fresh observation"
    );
    Ok(first)
}

pub(super) fn find(
    b: &Binding,
    guard: &BatchGuard,
    state: &AppState,
    target: &ControlTarget,
) -> Result<Option<usize>> {
    if b.window.id.is_none() {
        return Err(stale());
    }
    b.check_window(state, guard.mutated)?;
    match target {
        ControlTarget::Named(name) => unique(state, name),
        ControlTarget::FocusedEditor => {
            let Some(e) = state.focused_element() else {
                return Ok(None);
            };
            if !visible(state, e) || !e.states.contains(States::EDITABLE) {
                return Ok(None);
            }
            for role in [&e.role, &e.platform_role] {
                let role = role.to_ascii_lowercase();
                anyhow::ensure!(
                    !role.contains("secure") && !role.contains("password"),
                    "cannot safely rebind a sensitive field"
                );
            }
            anyhow::ensure!(
                !state.truncated,
                "incomplete control tree; cannot verify editor"
            );
            Ok(guard.editor_matches(b, state, e).then_some(e.index))
        }
    }
}

#[cfg(target_os = "macos")]
pub(super) fn wait_visual_editor(
    b: &Binding,
    guard: &BatchGuard,
    ms: u64,
    lifetime: &tokio::sync::oneshot::Sender<()>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> Result<crate::appkit::hit::Focus> {
    use crate::appkit::{focused_window_id, hit::Focus, sheet};
    anyhow::ensure!((1..=10000).contains(&ms), "invalid target timeout");
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        anyhow::ensure!(
            !lifetime.is_closed() && !cancel.is_some_and(|c| c.load(Ordering::Acquire)),
            "lookup cancelled"
        );
        sheet::check_unblocked(b.pid, b.window.id)?;
        if b.window.id.is_some() && focused_window_id(b.pid) == b.window.id {
            if let Some(focus) = Focus::read(b.pid, &b.window) {
                if guard.local_editor(b, focus)? && focus.unobscured(b.pid, &b.window) {
                    anyhow::ensure!(Instant::now() < deadline, BatchFailure::LookupTimeout);
                    return Ok(focus);
                }
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), BatchFailure::LookupTimeout);
        sleep_blocking(
            (left.as_millis() as u64).clamp(1, 30),
            lifetime,
            cancel,
            "lookup",
        )?;
    }
}

pub(super) fn resolve<B: computer_use::Backend>(
    c: &mut Computer<B>,
    b: &Binding,
    guard: &BatchGuard,
    target: &ControlTarget,
    ms: u64,
    lifetime: &tokio::sync::oneshot::Sender<()>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(Binding, usize)> {
    anyhow::ensure!((1..=10000).contains(&ms), "invalid target timeout");
    let deadline = Instant::now() + Duration::from_millis(ms);
    let opts = target_options(b, matches!(target, ControlTarget::Named(_)));
    let app = format!("pid:{}", b.pid);
    let check = || -> Result<()> {
        anyhow::ensure!(
            !lifetime.is_closed() && !cancel.is_some_and(|c| c.load(Ordering::Acquire)),
            "lookup cancelled"
        );
        anyhow::ensure!(Instant::now() < deadline, BatchFailure::LookupTimeout);
        Ok(())
    };
    loop {
        check()?;
        #[cfg(target_os = "macos")]
        crate::appkit::sheet::check_unblocked(b.pid, b.window.id)?;
        let state = c.get_app_state(&app, &opts)?;
        check()?;
        if let Some(i) = find(b, guard, state, target)? {
            #[cfg(target_os = "macos")]
            let visual_focus = if matches!(target, ControlTarget::FocusedEditor) {
                use crate::appkit::hit::Focus;
                let focus = Focus::read(b.pid, &state.window).ok_or_else(|| {
                    anyhow::anyhow!("Cannot verify the editor's protection attributes.")
                })?;
                focus.check_editor()?;
                anyhow::ensure!(
                    focus.in_document(b.browser_document)
                        && focus.bounds == state.element(i).and_then(|e| e.frame)
                        && focus.unobscured(b.pid, &state.window),
                    "The editor or document changed during lookup."
                );
                check()?;
                Some(focus)
            } else {
                b.visual_focus
            };
            return Ok((
                Binding {
                    id: b.id,
                    name: b.name.clone(),
                    pid: b.pid,
                    window: state.window.clone(),
                    active: state.app.is_active,
                    focused: state.focused,
                    #[cfg(target_os = "macos")]
                    truncated: state.truncated,
                    #[cfg(target_os = "macos")]
                    click_evidence: None,
                    #[cfg(target_os = "macos")]
                    visual_focus,
                    #[cfg(target_os = "macos")]
                    browser_document: b.browser_document,
                    elements: state.elements.iter().map(Identity::from).collect(),
                    image: None,
                    dynamic: false,
                },
                i,
            ));
        }
        sleep_blocking(
            (deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64)
                .clamp(1, 60),
            lifetime,
            cancel,
            "lookup",
        )?;
    }
}
