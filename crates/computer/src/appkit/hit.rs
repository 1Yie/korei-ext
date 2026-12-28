//! Resolve a window screenshot click against the target application's AX tree.
//! System-wide hit testing would return the covering application (often Husk).
use computer_use::{
    AppInfo, Backend, CaptureRequest, ElementStates, MacElement, Point, RawNode, WindowInfo,
};
use core_foundation::base::{CFEqual, CFType, CFTypeID, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::string::CFString;
use std::{ffi::c_void, sync::OnceLock};

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementCreateApplication(pid: i32) -> CFTypeRef;
    fn AXUIElementGetTypeID() -> CFTypeID;
    fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attr: CFTypeRef,
        out: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementSetAttributeValue(element: CFTypeRef, attr: CFTypeRef, value: CFTypeRef) -> i32;
    fn AXUIElementCopyElementAtPosition(app: CFTypeRef, x: f32, y: f32, out: *mut CFTypeRef)
        -> i32;
}

fn application(pid: u32) -> Option<CFType> {
    let pid = i32::try_from(pid).ok().filter(|pid| *pid > 0)?;
    // SAFETY: AXUIElementCreateApplication returns an owned AX element.
    unsafe {
        let raw = AXUIElementCreateApplication(pid);
        (!raw.is_null()).then(|| CFType::wrap_under_create_rule(raw))
    }
}

fn element_attribute(element: &CFType, name: &str) -> Option<CFType> {
    let attr = CFString::new(name);
    let mut raw = std::ptr::null();
    // SAFETY: element and attribute remain live for the call. A successful
    // copy returns an owned CF object, which must itself be an AX element.
    unsafe {
        if AXUIElementCopyAttributeValue(element.as_CFTypeRef(), attr.as_CFTypeRef(), &mut raw) != 0
            || raw.is_null()
        {
            return None;
        }
        let value = CFType::wrap_under_create_rule(raw);
        (value.type_of() == AXUIElementGetTypeID()).then_some(value)
    }
}

fn window_id(element: &CFType) -> Option<u64> {
    type GetWindow = unsafe extern "C" fn(CFTypeRef, *mut u32) -> i32;
    static GET_WINDOW: OnceLock<Option<GetWindow>> = OnceLock::new();
    let get = (*GET_WINDOW.get_or_init(|| {
        // SAFETY: ApplicationServices remains linked for the process lifetime.
        // This is the same optional symbol/ABI as computer-use's AX bridge.
        unsafe {
            let ptr = libc::dlsym(libc::RTLD_DEFAULT, c"_AXUIElementGetWindow".as_ptr());
            (!ptr.is_null()).then(|| std::mem::transmute::<*mut c_void, GetWindow>(ptr))
        }
    }))?;
    let mut id = 0;
    // SAFETY: the input is a live AX element, and id is writable storage.
    let status = unsafe { get(element.as_CFTypeRef(), &mut id) };
    (status == 0 && id != 0).then_some(u64::from(id))
}

/// A main window or the first visible window need not own keyboard focus.
pub(crate) fn focused_window_id(pid: u32) -> Option<u64> {
    let read = move || window_id(&element_attribute(&application(pid)?, "AXFocusedWindow")?);
    if pid == std::process::id() {
        return super::on_main(move || Ok(read())).ok().flatten();
    }
    read()
}

// Used only while typing to a verified external foreground application.
pub(super) fn focused_element(pid: u32) -> Option<CFType> {
    element_attribute(&application(pid)?, "AXFocusedUIElement")
}

pub(crate) fn is_chromium_browser(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("google chrome")
        || matches!(
            lower.as_str(),
            "chromium" | "brave browser" | "microsoft edge" | "arc" | "vivaldi" | "opera"
        )
}

/// Chrome only exposes its renderer `AXWebArea` tree once
/// `AXEnhancedUserInterface` is enabled (`AXManualAccessibility` alone only
/// satisfies Electron). Returns `true` when this call flipped the attribute on.
pub(crate) fn ensure_chromium_accessibility(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    let attr = CFString::new("AXEnhancedUserInterface");
    // SAFETY: Create returns an owned CF object; Copy returns an owned CF object
    // on status 0. `attr` and `CFBoolean::true_value()` stay valid during calls.
    unsafe {
        let raw = AXUIElementCreateApplication(pid);
        if raw.is_null() {
            return false;
        }
        let app = CFType::wrap_under_create_rule(raw);
        let mut current = std::ptr::null();
        if AXUIElementCopyAttributeValue(app.as_CFTypeRef(), attr.as_CFTypeRef(), &mut current) == 0
            && !current.is_null()
        {
            let value = CFType::wrap_under_create_rule(current);
            if value
                .downcast::<CFBoolean>()
                .is_some_and(|enabled| bool::from(enabled))
            {
                return false;
            }
        }
        AXUIElementSetAttributeValue(
            app.as_CFTypeRef(),
            attr.as_CFTypeRef(),
            CFBoolean::true_value().as_CFTypeRef(),
        ) == 0
    }
}

fn hit_test(pid: u32, point: Point) -> Option<CFType> {
    let app = application(pid)?;
    let mut hit = std::ptr::null();
    // SAFETY: a successful Copy returns an owned CF object. The
    // application stays alive throughout the call and out points to local storage.
    unsafe {
        let status = AXUIElementCopyElementAtPosition(
            app.as_CFTypeRef(),
            point.x as f32,
            point.y as f32,
            &mut hit,
        );
        if status != 0 || hit.is_null() {
            return None;
        }
        Some(CFType::wrap_under_create_rule(hit))
    }
}

fn check_hit_window(
    window: &WindowInfo,
    point: Point,
    hit_id: Option<u64>,
    windows: impl FnOnce() -> computer_use::Result<Vec<WindowInfo>>,
) -> anyhow::Result<()> {
    // A canvas or a truncated AX tree can lack a leaf. Only allow the
    // window-directed pointer fallback if a sibling cannot be the hit.
    let matches = match hit_id {
        Some(id) => window.id == Some(id),
        None => {
            let live = windows()?;
            live.contains(window)
                && !live
                    .iter()
                    .any(|other| other.id != window.id && other.frame.contains(point))
        }
    };
    anyhow::ensure!(
        matches,
        "Cannot confirm the target window at this point. Refresh the application snapshot."
    );
    Ok(())
}

// A label inside a link can be the leaf. Only walk its own parents, never
// guess among overlapping rectangles or click through a disabled control.
fn press_target<H>(
    nodes: &[RawNode<H>],
    mut index: usize,
    point: Point,
) -> anyhow::Result<Option<&H>> {
    loop {
        let node = &nodes[index];
        if node
            .data
            .states
            .intersects(ElementStates::DISABLED | ElementStates::OFFSCREEN)
        {
            anyhow::bail!("The target is disabled or offscreen. Refresh the application snapshot.");
        }
        // AXPress can focus an editor without placing the caret at the
        // requested position. Keep the original point for editable hits.
        if node.data.states.contains(ElementStates::EDITABLE) {
            return Ok(None);
        }
        if node.data.actions.iter().any(|a| a.name == "AXPress") {
            if !node.data.frame.is_some_and(|r| r.contains(point)) {
                anyhow::bail!("The control moved. Refresh the application snapshot.");
            }
            return Ok(Some(&node.handle));
        }
        let Some(parent) = node.parent.filter(|&parent| parent < index) else {
            return Ok(None);
        };
        index = parent;
    }
}

pub(crate) fn resolve(
    backend: &super::GuiBackend,
    app: &AppInfo,
    window: &WindowInfo,
    point: Point,
) -> anyhow::Result<Option<MacElement>> {
    let Some(pid) = app.pid else {
        anyhow::bail!("missing process ID")
    };
    if window.id.is_none() || !window.frame.contains(point) {
        anyhow::bail!("No matching target window. Use ui_snapshot and an element index.");
    }
    let request = CaptureRequest::new(true, false, crate::ui::MAX_NODES, crate::ui::MAX_DEPTH)
        .with_window(window.id);
    let tree = backend.capture(app, &request)?;
    if tree.window != *window {
        anyhow::bail!("The target window changed. Refresh the application snapshot.");
    }
    let hit = hit_test(pid, point);
    let hit_id = hit.as_ref().and_then(|element| {
        element_attribute(element, "AXWindow")
            .as_ref()
            .and_then(window_id)
            .or_else(|| window_id(element))
    });
    check_hit_window(window, point, hit_id, || backend.list_windows(app))?;
    let Some(hit) = hit else {
        return Ok(None);
    };
    let Some(index) = tree.nodes.iter().position(|node| {
        // SAFETY: both AX elements are live CF objects for the comparison.
        unsafe {
            CFEqual(
                std::ptr::from_ref(node.handle.as_ax()).cast(),
                hit.as_CFTypeRef(),
            ) != 0
        }
    }) else {
        // AX may expose a leaf beyond the capture depth or node budget.
        return Ok(None);
    };
    Ok(press_target(&tree.nodes, index, point)?.cloned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_use::{Action, ElementData, Rect};

    #[test]
    fn a_sibling_hit_or_ambiguous_overlap_never_becomes_a_pointer_click() {
        let frame = Rect::new(0., 0., 90., 90.);
        let target = WindowInfo::new(Some(41), None, frame);
        let sibling = WindowInfo::new(Some(42), None, frame);
        let p = Point::new(30., 40.);
        assert!(check_hit_window(&target, p, Some(42), || unreachable!()).is_err());
        assert!(check_hit_window(&target, p, Some(41), || unreachable!()).is_ok());
        assert!(check_hit_window(&target, p, None, || Ok(vec![target.clone(), sibling])).is_err());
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
        assert_eq!(press_target(&nodes, 1, point).unwrap(), Some(&0));
        nodes[1].data.states = ElementStates::EDITABLE;
        assert!(press_target(&nodes, 1, point).unwrap().is_none());
        nodes[1].data.actions.push(Action::new("AXPress", true));
        assert!(press_target(&nodes, 1, point).unwrap().is_none());
        nodes[1].data.states = ElementStates::DISABLED;
        assert!(press_target(&nodes, 1, point).is_err());
        assert!(press_target(&nodes, 2, Point::new(120., 40.)).is_err());
    }
}
