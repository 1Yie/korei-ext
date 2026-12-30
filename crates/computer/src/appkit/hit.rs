//! Resolve window coordinates within the target application.
//! System-wide hit testing would return the covering application (often Husk).
mod events;
mod local;
pub(crate) use events::Events;
pub(crate) use local::{
    bounds_at, inspect, scroll_viewport, visible_at, Focus, PointerTarget, Press,
};

use computer_use::{AppInfo, Backend, CaptureRequest, ElementStates, Point, RawNode, WindowInfo};
use core_foundation::base::{CFType, CFTypeID, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::string::CFString;
use std::{ffi::c_void, sync::OnceLock};

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementCreateApplication(pid: i32) -> CFTypeRef;
    fn AXUIElementSetMessagingTimeout(element: CFTypeRef, seconds: f32) -> i32;
    fn AXUIElementGetTypeID() -> CFTypeID;
    fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attr: CFTypeRef,
        out: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementSetAttributeValue(element: CFTypeRef, attr: CFTypeRef, value: CFTypeRef) -> i32;
    fn AXUIElementCopyElementAtPosition(app: CFTypeRef, x: f32, y: f32, out: *mut CFTypeRef)
        -> i32;
    fn AXUIElementCopyActionNames(
        element: CFTypeRef,
        out: *mut core_foundation::array::CFArrayRef,
    ) -> i32;
    fn AXValueGetTypeID() -> CFTypeID;
    fn AXValueGetValue(value: CFTypeRef, kind: u32, out: *mut c_void) -> bool;
}

fn application(pid: u32) -> Option<CFType> {
    let pid = i32::try_from(pid).ok().filter(|pid| *pid > 0)?;
    // SAFETY: AXUIElementCreateApplication returns an owned AX element.
    unsafe {
        let raw = AXUIElementCreateApplication(pid);
        (!raw.is_null()).then(|| CFType::wrap_under_create_rule(raw))
    }
}

// Unsupported/absent is different from an AX timeout or a lost handle.
// Security-sensitive editor checks must preserve that distinction.
fn query_attribute(element: &CFType, name: &str) -> std::result::Result<Option<CFType>, i32> {
    let attr = CFString::new(name);
    let mut raw = std::ptr::null();
    // SAFETY: arguments remain live through the copy. Only a successful
    // copy transfers ownership of a non-null CF object.
    unsafe {
        match AXUIElementCopyAttributeValue(element.as_CFTypeRef(), attr.as_CFTypeRef(), &mut raw) {
            0 if !raw.is_null() => Ok(Some(CFType::wrap_under_create_rule(raw))),
            -25205 | -25212 => Ok(None), // kAXErrorAttributeUnsupported / kAXErrorNoValue
            err => Err(err),
        }
    }
}

fn attribute(element: &CFType, name: &str) -> Option<CFType> {
    query_attribute(element, name).ok().flatten()
}

fn element_attribute(element: &CFType, name: &str) -> Option<CFType> {
    // SAFETY: check the returned object's type before passing it to AX.
    attribute(element, name).filter(|value| value.type_of() == unsafe { AXUIElementGetTypeID() })
}

fn children(element: &CFType, key: &str) -> Option<Vec<CFType>> {
    let array = attribute(element, key)?.downcast::<core_foundation::array::CFArray>()?;
    array
        .iter()
        .map(|ptr| {
            // SAFETY: AXWindows and AXChildren contain retained CF objects.
            let value = unsafe { CFType::wrap_under_get_rule(*ptr) };
            (value.type_of() == unsafe { AXUIElementGetTypeID() }).then_some(value)
        })
        .collect()
}

pub(super) fn attached_sheet(pid: u32, parent: u64, panel: u64) -> bool {
    let inspect = move || {
        let windows = children(&application(pid)?, "AXWindows")?;
        let base = windows.iter().find(|w| window_id(w) == Some(parent))?;
        Some(children(base, "AXChildren")?.iter().any(|child| {
            attribute(child, "AXRole")
                .and_then(|r| r.downcast::<CFString>())
                .is_some_and(|r| r == "AXSheet")
                && window_id(child) == Some(panel)
        }))
    };
    if pid == std::process::id() {
        return super::on_main(move || Ok(inspect()))
            .ok()
            .flatten()
            .unwrap_or(false);
    }
    inspect().unwrap_or(false)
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

// Window commands address the browser's own keyboard window. They don't
// need Chromium's renderer activation workaround in other browsers.
pub(crate) fn browser_window(name: &str) -> bool {
    is_chromium_browser(name)
        || matches!(
            name.trim().to_ascii_lowercase().as_str(),
            "safari"
                | "safari technology preview"
                | "firefox"
                | "firefox developer edition"
                | "firefox nightly"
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
            if value.downcast::<CFBoolean>().is_some_and(bool::from) {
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
    #[cfg(feature = "metrics")]
    crate::metrics::local();
    let app = application(pid)?;
    // SAFETY: scope the timeout to this app reference; do not change the
    // process-wide accessibility timeout when an app is unresponsive.
    unsafe { AXUIElementSetMessagingTimeout(app.as_CFTypeRef(), 0.08) };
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
        None => visible_at(&windows()?, window, point),
    };
    anyhow::ensure!(
        matches,
        "Cannot confirm the target window at this point. Refresh the application snapshot."
    );
    Ok(())
}

fn live_frame(element: &CFType) -> Option<computer_use::Rect> {
    use core_graphics::geometry::{CGPoint, CGSize};
    let position = attribute(element, "AXPosition")?;
    let size = attribute(element, "AXSize")?;
    let mut p = CGPoint::new(0., 0.);
    let mut s = CGSize::new(0., 0.);
    // SAFETY: check the CF types and request kAXValueCGPointType (1) and
    // kAXValueCGSizeType (2) with corresponding, writable CoreGraphics structs.
    unsafe {
        if position.type_of() != AXValueGetTypeID()
            || size.type_of() != AXValueGetTypeID()
            || !AXValueGetValue(
                position.as_CFTypeRef(),
                1,
                std::ptr::from_mut(&mut p).cast(),
            )
            || !AXValueGetValue(size.as_CFTypeRef(), 2, std::ptr::from_mut(&mut s).cast())
        {
            return None;
        }
    }
    Some(computer_use::Rect::new(p.x, p.y, s.width, s.height))
}

fn ax_enabled(value: CFType) -> Option<bool> {
    value.downcast::<CFBoolean>().map(bool::from).or_else(|| {
        value
            .downcast::<core_foundation::number::CFNumber>()?
            .to_i64()
            .map(|n| n != 0)
    })
}

// Only read the missing part of the path, never expand the window tree.
fn live_parent(element: &CFType) -> anyhow::Result<Option<(CFType, computer_use::ElementData)>> {
    let Some(parent) = element_attribute(element, "AXParent") else {
        return Ok(None);
    };
    let Some(role) = attribute(element, "AXRole").and_then(|v| v.downcast::<CFString>()) else {
        return Ok(None);
    };
    let mut data = computer_use::ElementData::new("", role.to_string());
    if attribute(element, "AXEnabled").and_then(ax_enabled) == Some(false) {
        data.states |= ElementStates::DISABLED;
    }
    if attribute(element, "AXHidden").and_then(ax_enabled) == Some(true) {
        data.states |= ElementStates::OFFSCREEN;
    }
    let Some(supports_press) = local::supports_press(element) else {
        return Ok(None);
    };
    if supports_press {
        let text = |key| Some(attribute(element, key)?.downcast::<CFString>()?.to_string());
        data.identifier = text("AXIdentifier");
        data.title = text("AXTitle");
        data.description = text("AXDescription");
        data.actions
            .push(computer_use::Action::new("AXPress", true));
        data.frame = live_frame(element);
    }
    Ok(Some((parent, data)))
}

// A label inside a link can be the leaf. Only walk its own parents, never
// guess among overlapping rectangles or click through a disabled control.
fn press_target<H>(
    nodes: &[RawNode<H>],
    mut index: usize,
    point: Point,
) -> anyhow::Result<Option<&RawNode<H>>> {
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
            return Ok(Some(node));
        }
        let Some(parent) = node.parent.filter(|&parent| parent < index) else {
            return Ok(None);
        };
        index = parent;
    }
}

fn same_control(data: &computer_use::ElementData, expected: &computer_use::Element) -> bool {
    // AppState collapses whitespace in raw AX strings. Compare whole labels,
    // never accept a matching prefix when AppState clipped a long string.
    fn normalized(raw: &Option<String>) -> Option<String> {
        let text = raw
            .as_deref()?
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        (!text.is_empty()).then_some(text)
    }
    data.platform_role == expected.platform_role
        && data.frame == expected.frame
        && normalized(&data.identifier) == expected.identifier
        && normalized(&data.title)
            .or_else(|| normalized(&data.description))
            .as_ref()
            == expected.title.as_ref().or(expected.description.as_ref())
}

fn in_web_area<H>(nodes: &[RawNode<H>], node: &RawNode<H>) -> bool {
    let mut parent = node.parent;
    while let Some(i) = parent {
        if nodes[i].data.platform_role == "AXWebArea" {
            return true;
        }
        parent = nodes[i].parent.filter(|&p| p < i);
    }
    false
}

// Browser event delegation exposes AXPress on layout nodes as well as
// controls. Only a concrete control can establish the destination of a
// coordinate click through one or more such wrappers.
fn wrapper(role: &str) -> bool {
    matches!(
        role,
        "AXGroup"
            | "AXRow"
            | "AXCell"
            | "AXHeading"
            | "AXStaticText"
            | "AXImage"
            | "AXListItem"
            | "AXList"
            | "AXTable"
    )
}

fn concrete(role: &str) -> bool {
    matches!(
        role,
        "AXLink" | "AXButton" | "AXCheckBox" | "AXRadioButton" | "AXSwitch" | "AXPopUpButton"
    )
}

fn pressable(data: &computer_use::ElementData) -> bool {
    data.actions.iter().any(|a| a.name == "AXPress")
}

fn check_step(data: &computer_use::ElementData, point: Point) -> anyhow::Result<()> {
    anyhow::ensure!(
        !data.states.intersects(
            ElementStates::DISABLED | ElementStates::OFFSCREEN | ElementStates::EDITABLE
        ) && !matches!(
            data.platform_role.as_str(),
            "AXTextField" | "AXTextArea" | "AXComboBox"
        ),
        "The hit is disabled, offscreen or editable. Refresh the application snapshot."
    );
    if pressable(data) {
        anyhow::ensure!(
            data.frame.is_some_and(|r| r.contains(point)),
            "The hit moved outside its control. Refresh the application snapshot."
        );
    }
    Ok(())
}

#[derive(Default)]
struct HitPath {
    control: bool,
    delegated: bool,
}

impl HitPath {
    // Apply identical rules to live parents beyond the tree budget and to
    // the part already in the tree. Never cross a second independent control.
    fn include(&mut self, data: &computer_use::ElementData) -> anyhow::Result<()> {
        let role = data.platform_role.as_str();
        if wrapper(role) {
            self.delegated |= pressable(data);
        } else {
            anyhow::ensure!(
                concrete(role) && pressable(data),
                "Unexpected control in the accessibility hit path."
            );
            anyhow::ensure!(
                !self.control,
                "Multiple distinct controls on the hit path. No click sent."
            );
            self.control = true;
        }
        Ok(())
    }
}

// The AX tree is read again after the binding was checked. Only accept
// sub-point rounding of a web container when its pixels also match. Concrete
// controls, names, identifiers, and all window bounds still match exactly.
fn matches_anchor(
    data: &computer_use::ElementData,
    expected: &computer_use::Element,
    point: Point,
    stable_pixels: bool,
) -> bool {
    if same_control(data, expected) {
        return true;
    }
    if !stable_pixels || !wrapper(&expected.platform_role) {
        return false;
    }
    let (Some(a), Some(b)) = (data.frame, expected.frame) else {
        return false;
    };
    if !a.contains(point)
        || !b.contains(point)
        || (a.min_x() - b.min_x()).abs() > 1.
        || (a.min_y() - b.min_y()).abs() > 1.
        || (a.max_x() - b.max_x()).abs() > 1.
        || (a.max_y() - b.max_y()).abs() > 1.
    {
        return false;
    }
    let mut aligned = expected.clone();
    aligned.frame = Some(a);
    same_control(data, &aligned)
}

// Follow the app-local hit itself. No rectangle search, sibling substitution
// or second dispatch. With an expected control, None means the original point
// was verified inside a composite control, never an unresolved hit.
fn resolve_hit<'a, H, T: PartialEq>(
    nodes: &'a [RawNode<H>],
    hit: Option<T>,
    point: Point,
    expected: Option<&computer_use::Element>,
    mut index: impl FnMut(&T) -> Option<usize>,
    mut parent: impl FnMut(&T) -> anyhow::Result<Option<(T, computer_use::ElementData)>>,
    stable_pixels: bool,
) -> anyhow::Result<Option<&'a H>> {
    let Some(expected) = expected else {
        return match hit.as_ref().and_then(index) {
            Some(i) => Ok(press_target(nodes, i, point)?
                .filter(|n| !wrapper(&n.data.platform_role) || !in_web_area(nodes, n))
                .map(|n| &n.handle)),
            None => Ok(None),
        };
    };
    let mut current = hit.ok_or_else(|| anyhow::anyhow!(
        "The app returned no hit at this point. No click sent. Inspect ui_snapshot for an element target."
    ))?;
    let mut seen = Vec::new();
    let mut path = HitPath::default();
    let mut i = loop {
        if let Some(i) = index(&current) {
            break i;
        }
        anyhow::ensure!(
            seen.len() < 32 && !seen.contains(&current),
            "Invalid accessibility hit ancestry."
        );
        let (next, data) = parent(&current)?.ok_or_else(|| anyhow::anyhow!(
            "The hit could not be traced to the captured controls. No click sent. Inspect a fresh app screenshot."
        ))?;
        check_step(&data, point)?;
        path.include(&data)?;
        seen.push(current);
        current = next;
    };

    let leaf = i;
    let mut anchored = false;
    loop {
        let node = &nodes[i];
        let data = &node.data;
        check_step(data, point)?;
        if matches!(
            data.platform_role.as_str(),
            "AXWindow" | "AXSheet" | "AXWebArea" | "AXApplication"
        ) {
            break;
        }
        if pressable(data) && matches_anchor(data, expected, point, stable_pixels) {
            let web_wrapper = wrapper(&data.platform_role) && in_web_area(nodes, node);
            // A visible heading, text run or row can itself be the observed
            // clickable object. An anonymous group alone is never enough.
            let named = expected.title.is_some() || expected.description.is_some();
            if web_wrapper
                && !path.control
                && !path.delegated
                && data.frame == expected.frame
                && (named
                    || matches!(
                        data.platform_role.as_str(),
                        "AXHeading" | "AXStaticText" | "AXRow" | "AXCell" | "AXListItem"
                    ))
            {
                return Ok(None);
            }
            if !web_wrapper && !path.control {
                // A native custom control may itself be an AXGroup.
                anyhow::ensure!(
                    data.platform_role != "AXGroup" || (seen.is_empty() && i == leaf),
                    "No verified clickable child in the group at this point."
                );
                return Ok(
                    (!path.delegated && data.frame == expected.frame).then_some(&node.handle)
                );
            }
            anchored = true;
        }
        path.include(data)?;
        if anchored && path.control {
            return Ok(None);
        }
        let Some(parent) = node.parent.filter(|&p| p < i) else {
            break;
        };
        i = parent;
    }
    anyhow::ensure!(
        anchored,
        "The live hit does not belong to the observed control. No click sent."
    );
    anyhow::bail!("No verified clickable child in the group at this point. No click sent.")
}

impl super::ClickEvidence {
    pub(crate) fn check(
        &self,
        backend: &super::GuiBackend,
        app: &AppInfo,
        window: &WindowInfo,
        points: &[Point],
        watch: &super::observe::Watch,
        check: super::ClickCheck,
    ) -> anyhow::Result<()> {
        backend.check_running()?;
        watch.check_window(window)?;
        match self {
            Self::Physical(map, view) => {
                for &point in points {
                    watch.check_bgra(map, view, window, point, check)?;
                }
            }
            Self::Stream(tiles) => {
                for &point in points {
                    watch.check_point(tiles, window, point)?;
                }
            }
            Self::Still(map) => {
                // First click from a standalone screenshot. Its raw color
                // space may differ from ScreenCaptureKit. Read that same
                // surface once for both endpoints, without a tree or PNG.
                let req = CaptureRequest::new(false, true, 0, 0).with_window(window.id);
                let live = backend.capture(app, &req)?;
                watch.check_window(&live.window)?;
                anyhow::ensure!(
                    live.screenshot.as_ref().is_some_and(|raw| points.iter().all(|&p|
                        map.unchanged(window, p, raw, check != super::ClickCheck::Direct))),
                    "The target pixels changed or could not be verified. Inspect a fresh app screenshot."
                );
            }
        }
        backend.check_running()?;
        Ok(())
    }
}

pub(crate) fn resolve(
    backend: &super::GuiBackend,
    app: &AppInfo,
    window: &WindowInfo,
    point: Point,
    expected: Option<&computer_use::Element>,
    evidence: Option<(&super::ClickEvidence, &super::observe::Watch)>,
) -> anyhow::Result<Option<Press>> {
    let Some(pid) = app.pid else {
        anyhow::bail!("missing process ID")
    };
    if window.id.is_none() || !window.frame.contains(point) {
        anyhow::bail!("No matching target window. Use ui_snapshot and an element index.");
    }
    backend.check_running()?;
    let Some(expected) = expected else {
        return local::resolve(pid, window, point);
    };

    // A legacy binding may carry a control anchor. Match only the hit and
    // its own bounded ancestor chain, never a newly enumerated window tree.
    let stable_pixels = wrapper(&expected.platform_role) && evidence.is_some();
    if let Some((map, watch)) = evidence.filter(|_| stable_pixels) {
        map.check(
            backend,
            app,
            window,
            &[point],
            watch,
            super::ClickCheck::Detailed,
        )?;
    }
    let mut element = local::local_hit(pid, window, point)?
        .ok_or_else(|| anyhow::anyhow!("The original target is no longer exposed."))?;
    let mut path = Vec::new();
    for _ in 0..local::MAX_PATH {
        backend.check_running()?;
        let Some((next, data)) = live_parent(&element)? else {
            break;
        };
        let boundary = matches!(
            data.platform_role.as_str(),
            "AXWindow" | "AXSheet" | "AXWebArea"
        );
        path.push(RawNode {
            handle: element,
            data,
            parent: None,
        });
        if boundary || local::owner(&next) != window.id {
            break;
        }
        element = next;
    }
    path.reverse();
    for (i, node) in path.iter_mut().enumerate() {
        node.parent = i.checked_sub(1);
    }
    let leaf = path.len().checked_sub(1);
    let selected = resolve_hit(
        &path,
        leaf,
        point,
        Some(expected),
        |i| Some(*i),
        |_| Ok(None),
        stable_pixels,
    )?;
    let Some(target) = selected else {
        return Ok(None);
    };
    let press = local::resolve(pid, window, point)?;
    anyhow::ensure!(
        press.as_ref().is_some_and(|hit| &hit.element == target),
        "The observed control is no longer the click target."
    );
    Ok(press)
}

#[cfg(test)]
mod tests;
