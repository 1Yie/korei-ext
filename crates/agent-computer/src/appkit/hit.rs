//! Resolve a window screenshot click against the target application's AX tree.
//! System-wide hit testing would return the covering application (often Husk).
use computer_use::{
    AppInfo, Backend, CaptureRequest, ElementStates, MacElement, Point, RawNode, WindowInfo,
};
use core_foundation::base::{CFEqual, CFType, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::string::CFString;

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementCreateApplication(pid: i32) -> CFTypeRef;
    fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attr: CFTypeRef,
        out: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementSetAttributeValue(element: CFTypeRef, attr: CFTypeRef, value: CFTypeRef) -> i32;
    fn AXUIElementCopyElementAtPosition(app: CFTypeRef, x: f32, y: f32, out: *mut CFTypeRef)
        -> i32;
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
    let pid = i32::try_from(pid).ok()?;
    let mut hit = std::ptr::null();
    // SAFETY: both Create and successful Copy return owned CF objects. The
    // application stays alive throughout the call and out points to local storage.
    unsafe {
        let raw = AXUIElementCreateApplication(pid);
        if raw.is_null() {
            return None;
        }
        let app = CFType::wrap_under_create_rule(raw);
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
        if node.data.actions.iter().any(|a| a.name == "AXPress") {
            if !node.data.frame.is_some_and(|r| r.contains(point)) {
                anyhow::bail!("The control moved. Refresh the application snapshot.");
            }
            return Ok(Some(&node.handle));
        }
        if node.data.states.contains(ElementStates::EDITABLE) {
            return Ok(None);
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
        anyhow::bail!("No matching background window. Use ui_snapshot and an element index.");
    }
    let request = CaptureRequest::new(true, false, crate::ui::MAX_NODES, crate::ui::MAX_DEPTH)
        .with_window(window.id);
    let tree = backend.capture(app, &request)?;
    if tree.window != *window {
        anyhow::bail!("The target window changed. Refresh the application snapshot.");
    }
    let Some(hit) = hit_test(pid, point) else {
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
        // A different window of this PID may overlap the intended window.
        return Ok(None);
    };
    Ok(press_target(&tree.nodes, index, point)?.cloned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_use::{Action, ElementData, Rect};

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
        nodes[1].data.states = ElementStates::DISABLED;
        assert!(press_target(&nodes, 1, point).is_err());
        assert!(press_target(&nodes, 2, Point::new(120., 40.)).is_err());
    }
}
