//! App-scoped accessibility queries. A visual binding has no element list.
//! Follow only the hit's ancestors and leave editors and custom views to
//! window-directed pointer input. No AX text is retained in a binding.
use super::*;
use crate::{
    appkit::{self, sheet, GuiBackend},
    ui::UiNode,
};
use anyhow::{ensure, Result};
use computer_use::Rect;

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementPerformAction(element: CFTypeRef, action: CFTypeRef) -> i32;
    fn AXUIElementIsAttributeSettable(
        element: CFTypeRef,
        attr: CFTypeRef,
        settable: *mut u8,
    ) -> i32;
}

fn string(element: &CFType, key: &str) -> Option<String> {
    Some(attribute(element, key)?.downcast::<CFString>()?.to_string())
}

fn flag(element: &CFType, key: &str) -> Option<bool> {
    attribute(element, key).and_then(ax_enabled)
}

fn editor(role: &str) -> bool {
    matches!(
        role,
        "AXTextField" | "AXTextArea" | "AXComboBox" | "AXSearchField" | "AXSecureTextField"
    )
}

fn editable(element: &CFType, role: &str) -> bool {
    if flag(element, "AXEnabled") == Some(false) {
        return false;
    }
    if let Some(value) = flag(element, "AXEditable") {
        return value;
    }
    if !editor(role) {
        return false;
    }
    let mut settable = 0;
    // SAFETY: element and attribute live across the synchronous request. AX
    // writes a Darwin Boolean into the caller's single byte.
    let status = unsafe {
        AXUIElementIsAttributeSettable(
            element.as_CFTypeRef(),
            CFString::new("AXValue").as_CFTypeRef(),
            &mut settable,
        )
    };
    status == 0 && settable != 0
}

pub(super) fn owner(element: &CFType) -> Option<u64> {
    window_id(element).or_else(|| window_id(&element_attribute(element, "AXWindow")?))
}

fn role_name(role: &str) -> &'static str {
    match role {
        "AXTextField" | "AXSearchField" | "AXSecureTextField" => "text_field",
        "AXTextArea" => "text_area",
        "AXComboBox" => "combo_box",
        "AXButton" => "button",
        "AXCheckBox" => "check_box",
        "AXLink" => "link",
        "AXWebArea" => "web_area",
        "AXMenuItem" => "menu_item",
        "AXStaticText" => "text",
        _ => "control",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protection {
    Ordinary,
    Sensitive,
    Unknown,
}

fn protection(role: &str, subrole: Option<&str>, protected: Option<bool>) -> Protection {
    let sensitive = |s: &str| {
        let s = s.to_ascii_lowercase();
        s.contains("secure") || s.contains("password")
    };
    if sensitive(role) || subrole.is_some_and(sensitive) || protected == Some(true) {
        Protection::Sensitive
    } else if subrole.is_none() || protected.is_none() {
        Protection::Unknown
    } else {
        Protection::Ordinary
    }
}

fn field_protection(element: &CFType, role: &str) -> Protection {
    let subrole = match query_attribute(element, "AXSubrole") {
        Ok(Some(value)) => value.downcast::<CFString>().map(|s| s.to_string()),
        Ok(None) => Some(String::new()),
        Err(_) => None,
    };
    let protected = match query_attribute(element, "AXProtectedContent") {
        Ok(Some(value)) => ax_enabled(value),
        Ok(None) => Some(false),
        Err(_) => None,
    };
    protection(role, subrole.as_deref(), protected)
}

/// Compact identity for checking keyboard continuity without retaining
/// an AX handle, selected text or a copy of an editor's contents.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct Focus {
    identity: (usize, Option<usize>),
    document: Option<usize>,
    protection: Protection,
    pub(crate) role: &'static str,
    pub(crate) editable: bool,
    pub(crate) bounds: Option<Rect>,
}

impl Focus {
    pub(crate) fn browser_document(
        app: &str,
        pid: u32,
        window: &WindowInfo,
        focus: Option<Self>,
    ) -> Option<usize> {
        if !browser_window(app) || pid == std::process::id() {
            return None;
        }
        if let Some(doc) = focus.and_then(|focused| focused.document) {
            return Some(doc);
        }
        let focused = Self::browser_window(pid, window)?;
        let doc = attribute(&focused, "AXDocument")?;
        // SAFETY: The local wrapper retains the document during CFHash.
        Some(unsafe { core_foundation::base::CFHash(doc.as_CFTypeRef()) as usize })
    }

    fn browser_window(pid: u32, window: &WindowInfo) -> Option<CFType> {
        let id = window.id?;
        let app = application(pid)?;
        // SAFETY: Timeout applies only to this local application object.
        unsafe { AXUIElementSetMessagingTimeout(app.as_CFTypeRef(), 0.04) };
        let focused = element_attribute(&app, "AXFocusedWindow")?;
        if window_id(&focused) != Some(id) {
            return None;
        }
        Some(focused)
    }

    // The AX title may include a browser suffix absent in WindowServer.
    // Only compare two AX titles for a control-tree binding.
    pub(in crate::appkit) fn same_browser_title(pid: u32, window: &WindowInfo) -> bool {
        let Some(title) = window.title.as_deref().filter(|t| !t.is_empty()) else {
            return false;
        };
        Self::browser_window(pid, window)
            .and_then(|focused| string(&focused, "AXTitle"))
            .as_deref()
            == Some(title)
    }

    pub(crate) fn same_element(self, other: Self) -> bool {
        self.identity == other.identity && self.role == other.role
    }

    // Zoom and text insertion can reflow an editor between keys or even
    // between UTF-16 chunks. Its live frame is for visibility, not identity.
    pub(crate) fn same_destination(self, other: Self) -> bool {
        self.same_element(other)
            && self.document == other.document
            && self.editable == other.editable
            && self.protection == other.protection
            && self.bounds.is_some() == other.bounds.is_some()
    }

    #[cfg(test)]
    pub(crate) fn editor_fixture(bounds: Rect) -> Self {
        Self {
            identity: (8, Some(19)),
            document: Some(23),
            protection: Protection::Ordinary,
            role: "text_field",
            editable: true,
            bounds: Some(bounds),
        }
    }

    pub(crate) fn read(pid: u32, window: &WindowInfo) -> Option<Self> {
        #[cfg(feature = "metrics")]
        crate::metrics::local();
        let id = window.id?;
        let frame = window.frame;
        let read = move || {
            let app = application(pid)?;
            // SAFETY: Only change this local app element's timeout.
            unsafe { AXUIElementSetMessagingTimeout(app.as_CFTypeRef(), 0.08) };
            let hit = element_attribute(&app, "AXFocusedUIElement")?;
            if owner(&hit) != Some(id)
                || flag(&hit, "AXEnabled") == Some(false)
                || flag(&hit, "AXHidden") == Some(true)
                || flag(&hit, "AXFocused") == Some(false)
            {
                return None;
            }
            let role = string(&hit, "AXRole")?;
            let bounds = live_frame(&hit);
            if bounds.is_some_and(|r| r.intersection(&frame).is_none()) {
                return None;
            }
            // SAFETY: Both CF objects are held by retaining wrappers here.
            let hash =
                |v: &CFType| unsafe { core_foundation::base::CFHash(v.as_CFTypeRef()) as usize };
            // Native browser controls can survive a tab switch. Compare
            // the window's document when exposed, without retaining its URL.
            let document = element_attribute(&hit, "AXWindow")
                .and_then(|w| attribute(&w, "AXDocument"))
                .as_ref()
                .map(hash);
            let editable = editable(&hit, &role);
            Some(Self {
                protection: if editable || editor(&role) {
                    field_protection(&hit, &role)
                } else {
                    Protection::Ordinary
                },
                identity: (
                    hash(&hit),
                    attribute(&hit, "AXIdentifier").as_ref().map(hash),
                ),
                document,
                role: role_name(&role),
                editable,
                bounds,
            })
        };
        if pid == std::process::id() {
            return appkit::on_main(move || Ok(read())).ok().flatten();
        }
        read()
    }

    pub(crate) fn unobscured(self, pid: u32, window: &WindowInfo) -> bool {
        let Some(bounds) = self.bounds else {
            return !self.editable;
        };
        let Some(visible) = bounds.intersection(&window.frame) else {
            return false;
        };
        visible_at(&sheet::stack(pid), window, visible.center())
    }

    pub(crate) fn in_document(self, expected: Option<usize>) -> bool {
        expected.is_none_or(|doc| self.document == Some(doc))
    }

    pub(crate) fn check_editor(self) -> Result<()> {
        ensure!(self.editable, "The current control is not editable.");
        match self.protection {
            Protection::Ordinary => Ok(()),
            Protection::Sensitive => anyhow::bail!("Cannot rebind a sensitive field."),
            Protection::Unknown => {
                anyhow::bail!("Cannot verify the field's protection attributes.")
            }
        }
    }

    pub(crate) fn accepts(
        self,
        expected: Option<Self>,
        clicked: Option<Point>,
        typing: bool,
    ) -> bool {
        if !self.in_document(expected.and_then(|old| old.document))
            || typing && self.check_editor().is_err()
        {
            return false;
        }
        match clicked {
            Some(point) => self.bounds.is_some_and(|r| r.contains(point)),
            None => expected.is_some_and(|old| self.same_destination(old)),
        }
    }
}

// An app-specific AX lookup must not click a stale surface or an obscured
// sibling. Other processes covering a background window are intentional.
pub(crate) fn visible_at(windows: &[WindowInfo], window: &WindowInfo, point: Point) -> bool {
    window.id.is_some()
        && window.frame.contains(point)
        && windows
            .iter()
            .find(|w| w.frame.contains(point))
            .is_some_and(|w| w.id == window.id && w.frame == window.frame)
}

pub(super) fn local_hit(pid: u32, window: &WindowInfo, point: Point) -> Result<Option<CFType>> {
    let windows = sheet::stack(pid);
    ensure!(
        visible_at(&windows, window, point),
        "The target moved or is covered by another window. Inspect a fresh app screenshot."
    );
    let hit = hit_test(pid, point);
    let id = hit.as_ref().and_then(owner);
    if id != window.id && sheet::panel_pixel(pid, window, id) {
        return Ok(None);
    }
    check_hit_window(window, point, id, || Ok(windows))?;
    // No reliable owner means no reliable AX action, but the visible
    // window is still a valid destination for canvas pointer input.
    Ok(hit.filter(|_| id.is_some()))
}

fn valid(element: &CFType, point: Point) -> Result<Option<Rect>> {
    let frame = live_frame(element);
    ensure!(
        flag(element, "AXHidden") != Some(true) && frame.is_none_or(|r| r.contains(point)),
        "The control is hidden or has moved. Inspect the current window."
    );
    Ok(frame)
}

/// Resolve only the requested accessibility point. Never consult nearby
/// controls by rectangle. Editable/secure labels are redacted as in L3.
pub(crate) fn inspect(pid: u32, window: &WindowInfo, point: Point) -> Result<UiNode> {
    if pid == std::process::id() {
        let window = window.clone();
        return appkit::on_main(move || inspect_here(pid, &window, point));
    }
    inspect_here(pid, window, point)
}

fn inspect_here(pid: u32, window: &WindowInfo, point: Point) -> Result<UiNode> {
    let hit = local_hit(pid, window, point)?
        .ok_or_else(|| anyhow::anyhow!("No accessible control at this point."))?;
    valid(&hit, point)?;
    let role = string(&hit, "AXRole").ok_or_else(|| anyhow::anyhow!("Control unavailable"))?;
    let subrole = string(&hit, "AXSubrole").unwrap_or_default();
    let mut node = UiNode {
        role: role_name(&role).to_owned(),
        ..Default::default()
    };
    if let Some(enabled) = flag(&hit, "AXEnabled") {
        node.states
            .push(if enabled { "enabled" } else { "disabled" });
    }
    for (name, yes) in [
        ("focused", flag(&hit, "AXFocused") == Some(true)),
        ("editable", editable(&hit, &role)),
        ("selected", flag(&hit, "AXSelected") == Some(true)),
        ("expanded", flag(&hit, "AXExpanded") == Some(true)),
    ] {
        if yes {
            node.states.push(name);
        }
    }
    if permitted_text(&role, &subrole) && !sensitive_container(&hit, &role) {
        node.name = string(&hit, "AXTitle").or_else(|| string(&hit, "AXDescription"));
        node.value = string(&hit, "AXValue");
    }
    node.redact(&role);
    node.redact(&subrole);
    Ok(node)
}

fn permitted_text(role: &str, subrole: &str) -> bool {
    ![role, subrole].into_iter().any(|r| {
        let r = r.to_ascii_lowercase();
        r == "axtextfield" || r.contains("password") || r.contains("secure")
    })
}

// AX can hit the text child of an editor. Check the bounded hit path
// before copying either label or value, including the native secure subrole.
fn sensitive_container(hit: &CFType, role: &str) -> bool {
    if !wrapper(role) {
        return false;
    }
    let mut current = hit.clone();
    for _ in 0..MAX_PATH {
        let Some(parent) = element_attribute(&current, "AXParent") else {
            return false;
        };
        let Some(role) = string(&parent, "AXRole") else {
            return true;
        };
        let subrole = string(&parent, "AXSubrole").unwrap_or_default();
        if !permitted_text(&role, &subrole) {
            return true;
        }
        if !wrapper(&role) {
            break;
        }
        current = parent;
    }
    false
}

pub(super) const MAX_PATH: usize = 8;

/// Page size is a hint only. A moving text leaf, missing AX data or a slow
/// app must never veto a wheel gesture. Delivery rechecks the window stack.
pub(crate) fn scroll_viewport(
    pid: u32,
    window: &WindowInfo,
    point: Point,
    direction: crate::ScrollDir,
) -> Option<Rect> {
    let window = window.clone();
    let read = move || {
        let started = std::time::Instant::now();
        let mut hit = local_hit(pid, &window, point).ok()??;
        let (axis, other) = match direction {
            crate::ScrollDir::Up | crate::ScrollDir::Down => {
                ("AXVerticalScrollBar", "AXHorizontalScrollBar")
            }
            crate::ScrollDir::Left | crate::ScrollDir::Right => {
                ("AXHorizontalScrollBar", "AXVerticalScrollBar")
            }
        };
        for _ in 0..MAX_PATH {
            if started.elapsed() >= std::time::Duration::from_millis(80) {
                break;
            }
            // SAFETY: Only set the timeout on this local AX handle.
            unsafe { AXUIElementSetMessagingTimeout(hit.as_CFTypeRef(), 0.02) };
            if owner(&hit) != window.id {
                break;
            }
            let role = string(&hit, "AXRole")?;
            if role == "AXWindow" {
                break;
            }
            // Overlay scrollbars can be absent on a real AXScrollArea.
            if element_attribute(&hit, axis).is_some()
                || (role == "AXScrollArea" && element_attribute(&hit, other).is_none())
            {
                return valid(&hit, point).ok()??.intersection(&window.frame);
            }
            hit = element_attribute(&hit, "AXParent")?;
        }
        None
    };
    if pid == std::process::id() {
        return appkit::on_main(move || Ok(read())).ok().flatten();
    }
    read()
}

/// Return only the context of a matching control; no app/window-sized
/// container for an arbitrary leaf.
/// Reuse the local hit for both crop bounds and the expected response.
/// A known editor or switch needs just its own feedback, unlike a tab.
pub(crate) fn bounds_at(pid: u32, window: &WindowInfo, point: Point) -> Option<(Rect, bool)> {
    if pid == std::process::id() {
        return None;
    }
    let mut hit = local_hit(pid, window, point).ok()??;
    for _ in 0..MAX_PATH {
        let role = string(&hit, "AXRole")?;
        if concrete(&role)
            || editor(&role)
            || matches!(role.as_str(), "AXMenu" | "AXSheet" | "AXDialog")
        {
            let bounds = valid(&hit, point).ok()??.intersection(&window.frame)?;
            let local =
                editor(&role) || matches!(role.as_str(), "AXCheckBox" | "AXSlider" | "AXSwitch");
            return Some((bounds, local));
        }
        if !wrapper(&role) && role != "AXMenuItem" {
            break;
        }
        hit = element_attribute(&hit, "AXParent")?;
        if owner(&hit) != window.id {
            break;
        }
    }
    None
}

/// A pointer move can itself open a popover. Keep a local identity while
/// the cursor settles so it cannot press a different control underneath.
#[derive(Clone, Copy, PartialEq)]
pub(crate) struct PointerTarget(Option<(usize, Option<Rect>)>);

impl PointerTarget {
    pub(crate) fn read(pid: u32, window: &WindowInfo, point: Point, press: bool) -> Result<Self> {
        if pid == std::process::id() {
            let window = window.clone();
            return appkit::on_main(move || Self::read_here(pid, &window, point, press));
        }
        Self::read_here(pid, window, point, press)
    }

    fn read_here(pid: u32, window: &WindowInfo, point: Point, press: bool) -> Result<Self> {
        let Some(hit) = local_hit(pid, window, point)? else {
            return Ok(Self(None));
        };
        let frame = valid(&hit, point)?;
        ensure!(
            !press || flag(&hit, "AXEnabled") != Some(false),
            "The control is disabled."
        );
        // SAFETY: the app-local AX element lives throughout the hash call.
        let identity = unsafe { core_foundation::base::CFHash(hit.as_CFTypeRef()) as usize };
        Ok(Self(Some((identity, frame))))
    }
}

pub(crate) struct Press {
    pub(super) element: CFType,
    point: Point,
    pid: u32,
    window: WindowInfo,
}

impl Press {
    pub(crate) fn opens_panel(&self) -> bool {
        string(&self.element, "AXTitle")
            .or_else(|| string(&self.element, "AXDescription"))
            .is_some_and(|title| sheet::panel_title(title.trim_end().trim_end_matches(['.', '…'])))
    }

    pub(crate) fn perform(self, backend: &GuiBackend) -> Result<()> {
        backend.check_running()?;
        // The focus lease may itself have opened an overlay since resolution.
        let same = resolve(self.pid, &self.window, self.point)?;
        ensure!(
            same.is_some_and(|again| again.element == self.element),
            "Target changed while acquiring focus. No click sent."
        );
        backend.check_running()?;
        // SAFETY: AX handle and action name are live during this call.
        press_once(|| unsafe {
            AXUIElementPerformAction(
                self.element.as_CFTypeRef(),
                CFString::new("AXPress").as_CFTypeRef(),
            )
        })
    }
}

// Do not turn cannotComplete, or any other error after dispatch, into
// permission to retry via the pointer path.
fn press_once(send: impl FnOnce() -> i32) -> Result<()> {
    if send() != 0 {
        return Err(computer_use::Error::ActionFailed(
            "AX press outcome unknown. Inspect the result before retrying.".into(),
        )
        .into());
    }
    Ok(())
}

struct Step<T> {
    parent: Option<T>,
    role: Option<String>,
    enabled: Option<bool>,
    can_press: bool,
}

// This function deliberately has no backend or list-of-nodes input. An
// unsupported query means pointer input, never a request for a full tree.
fn choose<T>(
    mut current: Option<T>,
    mut step: impl FnMut(&T) -> Result<Step<T>>,
) -> Result<Option<T>> {
    for _ in 0..MAX_PATH {
        let Some(hit) = current else { break };
        let Step {
            parent,
            role,
            enabled,
            can_press,
        } = step(&hit)?;
        ensure!(enabled != Some(false), "The target control is disabled.");
        let Some(role) = role else { break };
        if concrete(&role) {
            return Ok((enabled == Some(true) && can_press).then_some(hit));
        }
        if !wrapper(&role) {
            break;
        }
        current = parent;
    }
    Ok(None)
}

pub(super) fn resolve(pid: u32, window: &WindowInfo, point: Point) -> Result<Option<Press>> {
    let leaf = local_hit(pid, window, point)?;
    let selected = choose(leaf, |element| {
        let frame = valid(element, point)?;
        let role = string(element, "AXRole");
        let enabled = flag(element, "AXEnabled");
        let parent = role
            .as_deref()
            .filter(|r| wrapper(r))
            .and_then(|_| element_attribute(element, "AXParent"))
            .filter(|e| owner(e) == window.id);
        let can_press = frame.is_some()
            && role.as_deref().is_some_and(concrete)
            && supports_press(element) == Some(true);
        Ok(Step {
            parent,
            role,
            enabled,
            can_press,
        })
    })?;
    Ok(selected.map(|element| Press {
        element,
        point,
        pid,
        window: window.clone(),
    }))
}

pub(super) fn supports_press(element: &CFType) -> Option<bool> {
    use core_foundation::array::CFArray;
    let mut raw = std::ptr::null();
    // SAFETY: AX returns an owned array of CFString action names on success.
    let actions = unsafe {
        if AXUIElementCopyActionNames(element.as_CFTypeRef(), &mut raw) != 0 || raw.is_null() {
            return None;
        }
        CFArray::<CFString>::wrap_under_create_rule(raw)
    };
    let press = actions.iter().any(|a| *a == "AXPress");
    Some(press)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(role: &str, parent: Option<usize>) -> Step<usize> {
        Step {
            parent,
            role: Some(role.into()),
            enabled: Some(true),
            can_press: true,
        }
    }

    #[test]
    fn clicks_follow_only_the_hits_own_bounded_path() {
        let mut reads = Vec::new();
        let hit = choose(Some(0), |i| {
            reads.push(*i);
            Ok(match i {
                0 => step("AXStaticText", Some(1)),
                1 => step("AXButton", Some(2)),
                _ => panic!("unexpected ancestor or sibling read"),
            })
        })
        .unwrap();
        assert_eq!(hit, Some(1));
        assert_eq!(reads, [0, 1]);
        let mut reads = 0;
        assert_eq!(
            choose(Some(0), |_| {
                reads += 1;
                Ok(step("AXGroup", Some(0)))
            })
            .unwrap(),
            None
        );
        assert_eq!(reads, MAX_PATH);
    }

    #[test]
    fn missing_ax_and_canvas_use_pointer_but_disabled_hits_do_not() {
        assert_eq!(choose(None::<usize>, |_| unreachable!()).unwrap(), None);
        for role in ["AXCanvas", "AXTextArea", "AXTextField", "AXWebArea"] {
            assert_eq!(choose(Some(0), |_| Ok(step(role, None))).unwrap(), None);
        }
        let resolve = |enabled| {
            choose(Some(0), |_| {
                Ok(Step {
                    enabled,
                    ..step("AXButton", None)
                })
            })
        };
        assert_eq!(resolve(None).unwrap(), None);
        assert!(resolve(Some(false)).is_err());
        assert_eq!(resolve(Some(true)).unwrap(), Some(0));
    }

    #[test]
    fn unknown_ax_outcome_never_dispatches_again() {
        let mut count = 0;
        let err = press_once(|| {
            count += 1;
            -25204 // kAXErrorCannotComplete
        })
        .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<computer_use::Error>(),
            Some(computer_use::Error::ActionFailed(_))
        ));
        assert_eq!(count, 1);
    }

    #[test]
    fn keyboard_identity_survives_reflow_but_not_a_tab_switch_or_replacement() {
        let old = Focus::editor_fixture(Rect::new(110., 100., 260., 42.));
        let live = Focus {
            bounds: Some(Rect::new(150., 180., 190., 31.)),
            ..old
        };
        assert!(live.accepts(Some(old), None, true));
        assert!(live.accepts(Some(old), None, false));
        assert!(!live.accepts(Some(old), Some(old.bounds.unwrap().center()), true));
        for other in [
            Focus {
                document: Some(24),
                ..live
            },
            Focus {
                document: None,
                ..live
            },
            Focus {
                identity: (9, Some(19)),
                ..live
            },
            Focus {
                identity: (8, Some(20)),
                ..live
            },
            Focus {
                role: "button",
                ..live
            },
            Focus {
                editable: false,
                ..live
            },
            Focus {
                bounds: None,
                ..live
            },
        ] {
            assert!(!other.same_destination(old));
            assert!(!other.accepts(Some(old), None, false));
            assert!(!other.accepts(Some(old), None, true));
        }
    }

    #[test]
    fn editor_must_belong_to_clicked_or_bound_target() {
        let frame = Rect::new(10., 40., 200., 40.);
        let focus = Focus::editor_fixture(frame);
        assert!(focus.accepts(None, Some(frame.center()), true));
        assert!(focus.accepts(Some(focus), None, true));
        assert!(!focus.accepts(None, Some(Point::new(40., 220.)), true));
        let other = Focus {
            identity: (12, Some(19)),
            ..focus
        };
        assert!(!other.accepts(Some(focus), None, true));
        assert!(!Focus {
            editable: false,
            ..focus
        }
        .accepts(None, Some(frame.center()), true));
        assert_eq!(focus.role, "text_field");
    }

    #[test]
    fn a_moved_replaced_or_occluded_window_cannot_receive_a_visual_click() {
        let frame = Rect::new(-800., 40., 500., 600.);
        let original = WindowInfo::new(Some(21), None, frame);
        let sibling = WindowInfo::new(Some(20), None, frame);
        let moved = WindowInfo::new(Some(21), None, frame.offset(1., 0.));
        let point = frame.center();
        assert!(visible_at(
            std::slice::from_ref(&original),
            &original,
            point
        ));
        assert!(!visible_at(
            std::slice::from_ref(&sibling),
            &original,
            point
        ));
        assert!(!visible_at(&[moved], &original, point));
        assert!(!visible_at(&[sibling, original.clone()], &original, point));
        assert!(!visible_at(&[], &original, point));
    }

    #[test]
    fn local_query_redacts_sensitive_fields_before_fetching_text() {
        assert!(permitted_text("AXStaticText", ""));
        assert!(!permitted_text("AXTextField", ""));
        assert!(!permitted_text("AXTextArea", "AXSecureTextField"));
        assert!(!permitted_text("Password", ""));
    }
    #[test]
    fn field_protection_distinguishes_missing_attributes_from_timeouts() {
        use Protection::*;
        assert_eq!(protection("AXTextField", Some(""), Some(false)), Ordinary);
        assert_eq!(
            protection("AXTextField", Some("AXSecureTextField"), None),
            Sensitive
        );
        assert_eq!(protection("AXTextArea", Some(""), Some(true)), Sensitive);
        assert_eq!(protection("AXPasswordField", None, None), Sensitive);
        assert_eq!(protection("AXTextField", None, Some(false)), Unknown);
        assert_eq!(protection("AXTextField", Some(""), None), Unknown);
        let frame = Rect::new(10., 40., 200., 40.);
        for protection in [Sensitive, Unknown] {
            let f = Focus {
                protection,
                ..Focus::editor_fixture(frame)
            };
            assert!(!f.accepts(None, Some(frame.center()), true));
            assert!(f.check_editor().is_err());
        }
    }

    #[test]
    fn typing_rejects_different_document_at_clicked_position() {
        let bounds = Rect::new(10., 40., 200., 40.);
        let prev = Focus::editor_fixture(bounds);
        let now = Focus {
            identity: (150, Some(120)),
            document: Some(34),
            ..prev
        };
        assert_ne!(now.document, prev.document);
        assert!(!now.accepts(Some(prev), None, true));
        assert!(
            !now.accepts(Some(prev), Some(bounds.center()), true),
            "different document accepted after click"
        );
    }
}
