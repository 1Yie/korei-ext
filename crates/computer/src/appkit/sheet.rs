//! WindowServer can expose a file panel separately while AXFocusedWindow
//! continues to point at the document. Inspect only the requested PID.
use crate::ui::{BatchFailure, WindowBaseline};
use computer_use::{Capture, Rect, WindowInfo};
use core_foundation::{dictionary::CFDictionary, number::CFNumber, string::CFString};
use core_graphics::{geometry::CGRect, window::*};

pub(crate) fn stack(pid: u32) -> Vec<WindowInfo> {
    let Some(list) = create_window_list(
        kCGWindowListOptionOnScreenOnly | kCGWindowListExcludeDesktopElements,
        0,
    )
    .and_then(create_description_from_array) else {
        return vec![];
    };
    let owner = CFString::new("kCGWindowOwnerPID");
    let layer = CFString::new("kCGWindowLayer");
    let number = CFString::new("kCGWindowNumber");
    let bounds = CFString::new("kCGWindowBounds");
    let name = CFString::new("kCGWindowName");
    list.iter()
        .filter_map(|row| {
            let int = |key: &CFString| row.find(key)?.downcast::<CFNumber>()?.to_i64();
            if int(&owner) != Some(i64::from(pid)) || int(&layer) != Some(0) {
                return None;
            }
            let id = u64::try_from(int(&number)?).ok()?;
            let frame =
                CGRect::from_dict_representation(&row.find(&bounds)?.downcast::<CFDictionary>()?)?;
            if frame.size.width < 50. || frame.size.height < 50. {
                return None;
            }
            let title = row
                .find(&name)
                .and_then(|v| v.downcast::<CFString>())
                .map(|s| s.to_string());
            Some(WindowInfo::new(
                Some(id),
                title,
                Rect::new(
                    frame.origin.x,
                    frame.origin.y,
                    frame.size.width,
                    frame.size.height,
                ),
            ))
        })
        .collect()
}

// Only the immediately covering window can be a candidate. Never pick an
// arbitrary second document or a panel belonging to another application.
fn pair(windows: &[WindowInfo], parent: u64) -> Option<u64> {
    let [panel, base, ..] = windows else {
        return None;
    };
    if base.id != Some(parent) {
        return None;
    }
    let p = panel.frame;
    let b = base.frame;
    let inset = p.min_y() - b.min_y();
    // macOS also centers Open panels vertically in the document.
    let centered =
        (p.center().x - b.center().x).abs() <= 2.0 && (p.center().y - b.center().y).abs() <= 2.0;
    if (!centered && !(0.0..=100.0).contains(&inset))
        || !b.contains(p.center())
        || p.area() >= b.area()
    {
        return None;
    }
    // Standard open/save panels can have no AXSheet node (remote view).
    panel_title(panel.title.as_deref()?).then_some(panel.id?)
}

pub(crate) fn panel_title(title: &str) -> bool {
    let title = title.trim().to_lowercase();
    matches!(
        title.as_str(),
        "open"
            | "save"
            | "save as"
            | "choose"
            | "new folder"
            | "打开"
            | "存储"
            | "保存"
            | "另存为"
            | "选择"
            | "新建文件夹"
            | "開啟"
            | "儲存"
            | "開く"
            | "新規フォルダ"
    )
}

fn attached(pid: u32, windows: &[WindowInfo]) -> Option<u64> {
    let [front, base, ..] = windows else {
        return None;
    };
    let parent = base.id?;
    let id = front.id?;
    // AppKit remote panels can report AXStandardWindow. That role alone
    // cannot disprove an otherwise matching file panel.
    pair(windows, parent).or_else(|| super::hit::attached_sheet(pid, parent, id).then_some(id))
}

pub(crate) fn covering(pid: u32, parent: u64) -> Option<u64> {
    covering_in(pid, &stack(pid), parent)
}

fn covering_in(pid: u32, windows: &[WindowInfo], parent: u64) -> Option<u64> {
    let depth = windows.iter().position(|w| w.id == Some(parent))?;
    // A New Folder sheet may itself sit on an Open panel. Require every
    // intervening window to belong to this chain before following it.
    if depth == 0 {
        return None;
    }
    for i in (0..depth).rev() {
        attached(pid, &windows[i..])?;
    }
    windows[0].id
}

pub(crate) fn baseline(pid: u32, original: u64) -> Option<WindowBaseline> {
    baseline_in(pid, original, &stack(pid))
}

fn baseline_in(pid: u32, original: u64, windows: &[WindowInfo]) -> Option<WindowBaseline> {
    let ids: Vec<_> = windows.iter().filter_map(|w| w.id).collect();
    if !ids.contains(&original) {
        return None;
    }
    // Record just the direct parent while both windows are visible. A document
    // behind a document is never a fallback, even if the target later closes.
    let parent = match windows {
        [front, base, ..]
            if front.id == Some(original) && attached(pid, windows) == Some(original) =>
        {
            Some(base.clone())
        }
        _ => None,
    };
    Some(WindowBaseline {
        pid,
        ids,
        parent,
        watch: None,
        previous: None,
        background: None,
    })
}

// Only follow one newly visible overlapping window immediately above the
// original. A window that was merely raised is not new. No input is replayed.
fn newly_opened<'a>(
    windows: &'a [WindowInfo],
    parent: u64,
    before: &[u64],
) -> anyhow::Result<Option<&'a WindowInfo>> {
    let Some(depth) = windows.iter().position(|w| w.id == Some(parent)) else {
        return Ok(None);
    };
    let base = &windows[depth];
    let mut added = windows[..depth].iter().filter(|w| {
        w.id.is_some_and(|id| !before.contains(&id)) && base.frame.intersection(&w.frame).is_some()
    });
    let Some(panel) = added.next() else {
        return Ok(None);
    };
    anyhow::ensure!(
        depth == 1 && added.next().is_none(),
        "Multiple windows above the target. Inspect ui_snapshot(app, list_windows=true) before continuing."
    );
    Ok(Some(panel))
}

pub(crate) fn check_transition(pid: u32, parent: u64, before: &[u64]) -> anyhow::Result<()> {
    if let Some(id) = newly_opened(&stack(pid), parent, before)?.and_then(|w| w.id) {
        return Err(BatchFailure::PanelOpened(format!("A new window (window_id=\"{id}\") appeared. It may have closed. Do not repeat the opener.")).into());
    }
    Ok(())
}

/// An observation may follow one new popup, then return to the same surface.
/// Keep that decision across selection, encoding and final confirmation.
#[derive(Default)]
pub(super) struct Transition {
    frame: Option<Rect>,
    opened: Option<u64>,
    pub(super) restored: bool,
}

impl Transition {
    pub(super) fn new(frame: Rect) -> Self {
        Self {
            frame: Some(frame),
            ..Self::default()
        }
    }

    pub(super) fn following(&self, id: u64) -> bool {
        !self.restored && self.opened == Some(id)
    }

    fn panel<'a>(
        &mut self,
        windows: &'a [WindowInfo],
        original: u64,
        before: &[u64],
    ) -> anyhow::Result<Option<&'a WindowInfo>> {
        let candidate = newly_opened(windows, original, before)?;
        if let Some(opened) = self.opened {
            if !self.restored && candidate.and_then(|w| w.id) == Some(opened) {
                return Ok(candidate);
            }
            // Moving a popup behind the document is not a dismissal. Never
            // follow a sibling, a second popup, or a moved document.
            anyhow::ensure!(
                windows
                    .first()
                    .is_some_and(|w| w.id == Some(original) && Some(w.frame) == self.frame)
                    && !windows.iter().any(|w| w.id == Some(opened)),
                "Window changed while observing a popup. Inspect the application again."
            );
            self.restored = true;
        } else {
            if self.frame.is_none() {
                self.frame = windows
                    .iter()
                    .find(|w| w.id == Some(original))
                    .map(|w| w.frame);
            }
            self.opened = candidate.and_then(|w| w.id);
        }
        Ok(candidate)
    }

    pub(super) fn target(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        windows: &[WindowInfo],
    ) -> anyhow::Result<Option<WindowInfo>> {
        if let Some(panel) = self.panel(windows, original, &before.ids)? {
            return Ok(Some(panel.clone()));
        }
        if windows.iter().any(|w| w.id == Some(original)) {
            let id = covering_in(before.pid, windows, original).unwrap_or(original);
            return Ok(windows.iter().find(|w| w.id == Some(id)).cloned());
        }
        // Only an originally bound sheet can return to its verified parent.
        Ok(before
            .parent
            .as_ref()
            .filter(|p| windows.first() == Some(*p))
            .cloned())
    }
}

pub(crate) fn after_input(pid: u32, original: u64, before: &WindowBaseline) -> anyhow::Result<u64> {
    anyhow::ensure!(
        pid == before.pid && before.ids.contains(&original),
        "application or window changed before observation"
    );
    settle(
        original,
        before,
        || stack(pid),
        std::thread::sleep,
        |windows| covering_in(pid, windows, original),
    )
}

fn settle(
    original: u64,
    before: &WindowBaseline,
    mut read: impl FnMut() -> Vec<WindowInfo>,
    mut sleep: impl FnMut(std::time::Duration),
    known: impl Fn(&[WindowInfo]) -> Option<u64>,
) -> anyhow::Result<u64> {
    let mut previous = None;
    let mut transition = Transition::default();
    let mut returning = false;
    // The first two ticks also cover the usual 120ms post-input pause.
    // Keep looking for late panels for 300ms, longer while one is moving.
    for attempt in 0..12 {
        let windows = read();
        let candidate = transition.panel(&windows, original, &before.ids)?;
        if let Some(panel) = candidate {
            if attempt >= 2 && previous.as_ref() == Some(panel) {
                return Ok(panel.id.unwrap());
            }
            previous = Some(panel.clone());
        } else if transition.restored {
            if attempt >= 5 && previous.as_ref() == windows.first() {
                return Ok(original);
            }
            previous = windows.first().cloned();
        } else if !windows.iter().any(|w| w.id == Some(original)) {
            let parent = before
                .parent
                .as_ref()
                .filter(|p| windows.first() == Some(*p));
            if attempt >= 5 {
                let id = parent.and_then(|p| p.id).ok_or_else(|| anyhow::anyhow!(
                    "Target closed without a verified parent. Inspect ui_snapshot(app, list_windows=true) before continuing."
                ))?;
                if returning {
                    return Ok(id);
                }
            }
            returning = parent.is_some();
        } else if attempt >= 5 {
            return Ok(known(&windows).unwrap_or(original));
        } else {
            returning = false;
        }
        sleep(std::time::Duration::from_millis(60));
    }
    anyhow::bail!("New window is still moving. Refresh the app screenshot before continuing.")
}

// The AX main window can still be the document while its panel is visible.
pub(crate) fn front_panel(pid: u32) -> Option<WindowInfo> {
    let windows = stack(pid);
    attached(pid, &windows)?;
    windows.into_iter().next()
}

// Capture exactly the panel rectangle from that window's own surface. A
// desktop crop would include covering applications and cannot be used here.
pub(super) fn pixels(pid: u32, panel: &WindowInfo) -> Option<computer_use::RawImage> {
    use core_graphics::{
        base::kCGImageAlphaPremultipliedLast,
        color_space::CGColorSpace,
        context::CGContext,
        geometry::{CGPoint, CGSize},
    };
    let id = u32::try_from(panel.id?).ok().filter(|id| *id != 0)?;
    let f = panel.frame;
    let size = CGSize::new(f.size.width, f.size.height);
    let bounds = CGRect::new(&CGPoint::new(f.min_x(), f.min_y()), &size);
    let image = create_image(
        bounds,
        kCGWindowListOptionIncludingWindow,
        id,
        kCGWindowImageBoundsIgnoreFraming,
    )?;
    let (w, h) = (image.width(), image.height());
    if !fits(f, w as u32, h as u32) || stack(pid).first() != Some(panel) {
        return None;
    }
    let mut ctx = CGContext::create_bitmap_context(
        None,
        w,
        h,
        8,
        w * 4,
        &CGColorSpace::create_device_rgb(),
        kCGImageAlphaPremultipliedLast,
    );
    ctx.draw_image(
        CGRect::new(&CGPoint::new(0., 0.), &CGSize::new(w as f64, h as f64)),
        &image,
    );
    let rgba = ctx.data().to_vec();
    if !rgba.as_chunks::<4>().0.iter().any(|pixel| pixel[3] > 0) {
        return None;
    }
    Some(computer_use::RawImage {
        width: w as u32,
        height: h as u32,
        rgba,
    })
}

pub(super) fn fits(frame: Rect, w: u32, h: u32) -> bool {
    w > 0
        && h > 0
        && !frame.is_empty()
        && (w as f64 * frame.size.height - h as f64 * frame.size.width).abs()
            <= frame.size.width.max(frame.size.height)
}

// An ID known only to WindowServer makes the underlying library walk the
// entire application. Do not bind a document's controls to the sheet's pixels.
pub(super) fn scope_tree<H>(capture: &mut Capture<H>) {
    if !capture
        .nodes
        .first()
        .is_some_and(|n| n.data.platform_role == "AXApplication")
    {
        return;
    }
    let frame = capture.window.frame;
    let mut matches = capture.nodes.iter().enumerate().filter(|(_, n)| {
        matches!(n.data.platform_role.as_str(), "AXWindow" | "AXSheet")
            && n.data.frame == Some(frame)
    });
    let root = matches
        .next()
        .map(|(i, _)| i)
        .filter(|_| matches.next().is_none());
    let Some(root) = root else {
        capture.nodes.clear();
        capture.focused = None;
        capture.selected_text = None;
        return;
    };
    // Raw AX nodes are in depth-first order.
    let end = capture
        .nodes
        .iter()
        .enumerate()
        .skip(root + 1)
        .find(|(_, n)| n.parent.is_none_or(|parent| parent < root))
        .map_or(capture.nodes.len(), |(i, _)| i);
    capture.nodes.truncate(end);
    capture.nodes.drain(..root);
    for node in &mut capture.nodes {
        node.parent = node.parent.and_then(|i| i.checked_sub(root));
    }
    capture.focused = capture
        .focused
        .filter(|i| (root..end).contains(i))
        .map(|i| i - root);
    if capture.focused.is_none() {
        capture.selected_text = None;
    }
}

// Some remote panels have no AX hit or report their enclosing document.
// Allow only a window-addressed pointer on a freshly verified front panel.
pub(super) fn panel_pixel(pid: u32, window: &WindowInfo, hit: Option<u64>) -> bool {
    let windows = stack(pid);
    let [front, base, ..] = windows.as_slice() else {
        return false;
    };
    if front.id != window.id || front.frame != window.frame || hit.is_some() && hit != base.id {
        return false;
    }
    attached(pid, &windows).is_some()
}

pub(crate) fn check_unblocked(pid: u32, window: Option<u64>) -> anyhow::Result<()> {
    if let Some(panel) = window.and_then(|id| covering(pid, id)) {
        return Err(BatchFailure::PanelOpened(format!("A file panel covers this window. Inspect screenshot(app, window_id=\"{panel}\") and use its new snapshot_id. Do not click the opener again.")).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_document_pixels_for_a_panel_even_with_the_right_id() {
        let frame = Rect::new(265., 392., 880., 448.);
        assert!(!fits(frame, 2500, 1664));
        assert!(fits(frame, 1760, 896));
        assert!(fits(frame, 880, 448));
    }

    #[test]
    fn only_follow_a_covering_panel_of_the_bound_window() {
        let parent = WindowInfo::new(
            Some(701),
            Some("Editor".into()),
            Rect::new(0., 146., 1280., 800.),
        );
        let panel = WindowInfo::new(
            Some(721),
            Some("Open".into()),
            Rect::new(415., 179., 880., 448.),
        );
        let mut windows = [panel, parent];
        assert_eq!(pair(&windows, 701), Some(721));
        assert_eq!(pair(&windows, 721), None);
        assert_eq!(pair(&windows, 702), None);
        windows[0].frame = Rect::new(200., 322., 880., 448.);
        assert_eq!(pair(&windows, 701), Some(721));
        windows[0].title = Some("Other document".into());
        assert_eq!(pair(&windows, 701), None);
        windows[0].title = Some("Open…".into());
        assert_eq!(pair(&windows, 701), None);
        windows[0].title = Some("打开".into());
        windows[0].frame = Rect::new(1400., 179., 880., 448.);
        assert_eq!(pair(&windows, 701), None);
    }

    #[test]
    fn panel_poll_includes_the_normal_settle_period() {
        let parent = WindowInfo::new(Some(701), None, Rect::new(0., 0., 1280., 800.));
        let before = baseline_in(0, 701, std::slice::from_ref(&parent)).unwrap();
        let panel = WindowInfo::new(Some(807), None, Rect::new(415., 179., 880., 448.));
        for (opens_at, selected, ms) in [(None, 701, 300), (Some(0), 807, 120), (Some(5), 807, 360)]
        {
            let mut tick = 0;
            let mut elapsed = std::time::Duration::ZERO;
            let id = settle(
                701,
                &before,
                || {
                    let mut windows = vec![parent.clone()];
                    if opens_at.is_some_and(|at| tick >= at) {
                        windows.insert(0, panel.clone());
                    }
                    tick += 1;
                    windows
                },
                |d| elapsed += d,
                |_| None,
            )
            .unwrap();
            assert_eq!((id, elapsed.as_millis()), (selected, ms));
        }
    }

    #[test]
    fn transient_popup_requires_the_same_exposed_document() {
        let doc = WindowInfo::new(Some(701), None, Rect::new(0., 0., 1280., 800.));
        let popup = WindowInfo::new(Some(807), None, Rect::new(120., 80., 400., 240.));
        let sibling = WindowInfo::new(Some(702), None, doc.frame);
        let replacement = WindowInfo::new(Some(808), None, popup.frame);
        let moved = WindowInfo::new(doc.id, None, Rect::new(20., 0., 1280., 800.));
        let mut before = baseline_in(0, 701, std::slice::from_ref(&doc)).unwrap();
        before.ids.push(702);
        let opened = || {
            let mut state = Transition::new(doc.frame);
            let windows = [popup.clone(), doc.clone()];
            assert_eq!(
                state.target(701, &before, &windows).unwrap().unwrap(),
                popup
            );
            state
        };
        for current in [
            vec![],
            vec![moved],
            vec![sibling.clone()],
            vec![sibling, doc.clone()],
            vec![doc.clone(), popup.clone()],
            vec![replacement.clone(), doc.clone()],
            vec![replacement, popup.clone(), doc.clone()],
        ] {
            assert!(opened().target(701, &before, &current).is_err());
        }
        // Navigation can change a tab's title without changing its surface.
        let mut changed = doc.clone();
        changed.title = Some("New page".into());
        let mut state = opened();
        let visible = std::slice::from_ref(&changed);
        assert_eq!(
            state.target(701, &before, visible).unwrap().unwrap(),
            changed
        );
        assert!(state.restored);
        assert!(state.target(701, &before, &[popup, changed]).is_err());
    }

    #[test]
    fn metadata_poll_waits_for_the_returned_document_to_settle() {
        let doc = WindowInfo::new(Some(701), None, Rect::new(0., 0., 1280., 800.));
        let popup = WindowInfo::new(Some(807), None, Rect::new(120., 80., 400., 240.));
        let before = baseline_in(0, 701, std::slice::from_ref(&doc)).unwrap();
        let mut tick = 0;
        let id = settle(
            701,
            &before,
            || {
                tick += 1;
                if tick == 5 {
                    vec![popup.clone(), doc.clone()]
                } else {
                    vec![doc.clone()]
                }
            },
            |_| {},
            |_| unreachable!(),
        )
        .unwrap();
        assert_eq!((id, tick), (701, 7));
    }

    #[test]
    fn a_closed_panel_can_only_return_to_its_verified_parent() {
        let parent = WindowInfo::new(
            Some(980),
            Some("Quiet".into()),
            Rect::new(0., 0., 1280., 800.),
        );
        let panel = WindowInfo::new(
            Some(991),
            Some("Open".into()),
            Rect::new(200., 176., 880., 448.),
        );
        let before = baseline_in(0, 991, &[panel.clone(), parent.clone()]).unwrap();
        assert_eq!(before.parent.as_ref(), Some(&parent));
        let resolve = |windows: Vec<WindowInfo>| {
            settle(991, &before, || windows.clone(), |_| {}, |_| unreachable!())
        };
        assert_eq!(resolve(vec![parent.clone()]).unwrap(), 980);
        assert!(after_input(1, 991, &before).is_err());
        assert!(after_input(0, 998, &before).is_err());
        let mut sibling = parent.clone();
        sibling.id = Some(982);
        assert!(resolve(vec![sibling, parent.clone()]).is_err());
        let mut moved = parent.clone();
        moved.frame = Rect::new(0., 20., 1280., 800.);
        assert!(resolve(vec![moved]).is_err());
        assert!(resolve(vec![]).is_err());
        let mut tick = 0;
        let id = settle(
            991,
            &before,
            || {
                tick += 1;
                if tick < 6 {
                    vec![parent.clone()]
                } else {
                    vec![panel.clone(), parent.clone()]
                }
            },
            |_| {},
            |_| None,
        )
        .unwrap();
        assert_eq!(id, 991);
        let unknown = baseline_in(0, 991, &[panel]).unwrap();
        assert!(settle(991, &unknown, || vec![parent.clone()], |_| {}, |_| None).is_err());
    }

    #[test]
    fn waits_for_late_untitled_panel_and_its_final_frame() {
        let parent = WindowInfo::new(Some(701), None, Rect::new(0., 146., 1280., 800.));
        let mut tick = 0;
        let selected = settle(
            701,
            &baseline_in(0, 701, std::slice::from_ref(&parent)).unwrap(),
            || {
                tick += 1;
                let mut windows = vec![parent.clone()];
                if tick >= 4 {
                    let y = if tick == 4 { 100. } else { 179. };
                    windows.insert(
                        0,
                        WindowInfo::new(Some(807), None, Rect::new(415., y, 880., 448.)),
                    );
                }
                windows
            },
            |_| {},
            |_| None,
        )
        .unwrap();
        assert_eq!((selected, tick), (807, 6));
        let mut windows = vec![
            WindowInfo::new(Some(807), None, Rect::new(415., 179., 880., 448.)),
            parent,
        ];
        assert!(newly_opened(&windows, 701, &[701, 807]).unwrap().is_none());
        windows.insert(
            0,
            WindowInfo::new(Some(808), None, Rect::new(415., 179., 220., 200.)),
        );
        assert!(newly_opened(&windows, 701, &[701]).is_err());
    }

    #[test]
    fn a_remote_panel_never_inherits_document_actions() {
        use computer_use::{ElementData, RawNode};
        let frame = Rect::new(80., 120., 400., 300.);
        let mut capture = Capture::new(WindowInfo::new(Some(22), None, frame));
        let node = |role: &str, parent, rect| {
            let mut data = ElementData::new(role, role);
            data.frame = rect;
            RawNode {
                handle: (),
                parent,
                data,
            }
        };
        capture.nodes = vec![
            node("AXApplication", None, None),
            node("AXWindow", Some(0), None),
            node("AXSheet", Some(1), Some(frame)),
            node("AXButton", Some(2), None),
            node("AXButton", Some(1), None),
        ];
        capture.focused = Some(3);
        let mut missing = capture.clone();
        missing.nodes[2].data.frame = None;
        scope_tree(&mut missing);
        assert!(missing.nodes.is_empty() && missing.focused.is_none());
        scope_tree(&mut capture);
        assert_eq!(capture.nodes.len(), 2);
        assert_eq!(capture.nodes[0].parent, None);
        assert_eq!(capture.nodes[1].parent, Some(0));
        assert_eq!(capture.focused, Some(1));
    }

    #[test]
    #[ignore = "requires an existing macOS file panel"]
    fn live_panel() {
        let read = |key| std::env::var(key).unwrap().parse::<u64>().unwrap();
        let pid = read("PANEL_PID") as u32;
        let parent = read("PARENT_ID");
        let panel = read("PANEL_ID");
        assert_eq!(covering(pid, parent), Some(panel));
        let before = WindowBaseline {
            watch: None,
            previous: None,
            background: None,
            pid,
            ids: vec![parent],
            parent: None,
        };
        assert_eq!(after_input(pid, parent, &before).unwrap(), panel);
        assert!(check_transition(pid, parent, &[parent]).is_err());
        assert!(check_unblocked(pid, Some(parent)).is_err());
        assert!(check_unblocked(pid, Some(panel)).is_ok());
        let windows = stack(pid);
        assert!(panel_pixel(pid, &windows[0], None));
        assert!(panel_pixel(pid, &windows[0], Some(parent)));
        assert!(!panel_pixel(pid, &windows[0], Some(u64::MAX)));
    }
}
