use super::*;
#[cfg(target_os = "macos")]
mod chromium;
mod lookup;
#[cfg(target_os = "macos")]
mod observation;
mod verification;
use computer_use::{AppInfo, CaptureOptions, Computer};
use std::sync::atomic::{AtomicU64, Ordering};
use verification::{BatchGuard, Probe};

#[cfg(target_os = "macos")]
type Platform = crate::appkit::GuiBackend;
#[cfg(not(target_os = "macos"))]
type Platform = computer_use::NativeBackend;

pub(crate) fn computer() -> Result<Computer<Platform>> {
    #[cfg(target_os = "macos")]
    // Chromium and Electron may ignore ordinary background events.
    // Synthesize key-window state in the target process only.
    return Ok(Computer::with_backend(Platform::default())
        .delivery(computer_use::Delivery::FocusedBackground));
    #[cfg(not(target_os = "macos"))]
    Ok(Computer::new()?)
}

// Only the host's own AX calls and menu shortcuts can re-enter AppKit.
// Keep long text, pointer movement and observation off the main thread.
#[cfg(target_os = "macos")]
fn requires_appkit(pid: u32, action: &Action) -> bool {
    use computer_use::keys::{Key, KeyChord, Modifiers};
    if pid == std::process::id() {
        return !matches!(action, Action::Drag(..));
    }
    matches!(action, Action::Key(key) if key.parse::<KeyChord>().is_ok_and(|chord|
        chord.modifiers.contains(Modifiers::META) && matches!(chord.key, Key::Char(_))
    ))
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

// macOS presents a localized running name but exposes the bundle name
// on disk. An exact alias is useful only when it identifies one owner.
#[cfg(target_os = "macos")]
fn bundle_name_matches(path: &std::path::Path, name: &str) -> bool {
    !name.is_empty()
        && path.extension().is_some_and(|ext| ext == "app")
        && path.file_stem().is_some_and(|stem| stem == name)
}

fn app_matches(app: &AppInfo, name: &str) -> bool {
    #[cfg(target_os = "macos")]
    if app
        .path
        .as_deref()
        .is_some_and(|path| bundle_name_matches(path, name))
    {
        return true;
    }
    !name.is_empty() && app.name == name
}

fn target(apps: &[AppInfo], name: &str) -> Result<u32> {
    // The crate also accepts window-title substrings. Only capture the exact
    // running application named on the approval card.
    let mut matches = apps.iter().filter(|a| a.is_running && app_matches(a, name));
    let Some(app) = matches.next() else {
        bail!("{name} is not running")
    };
    if matches.next().is_some() {
        bail!("multiple running applications named {name}");
    }
    app.pid
        .ok_or_else(|| anyhow::anyhow!("no process ID available for {name}"))
}

/// Window reads need the exact running owner, not the installed application
/// catalogue or a synchronous AXFocusedApplication query. Keep the same
/// localized name and duplicate checks as the input backend. WindowServer
/// independently verifies the selected window and PID before delivery.
#[cfg(target_os = "macos")]
fn observation_owner(name: &str) -> Result<(u32, bool)> {
    use objc2_app_kit::{NSApplicationActivationPolicy, NSWorkspace};
    let running = NSWorkspace::sharedWorkspace().runningApplications();
    let mut matches = running.iter().filter(|app| {
        app.activationPolicy() == NSApplicationActivationPolicy::Regular
            && !app.isTerminated()
            && (app.localizedName().is_some_and(|n| n.to_string() == name)
                || app
                    .bundleURL()
                    .and_then(|url| url.path())
                    .is_some_and(|path| {
                        bundle_name_matches(std::path::Path::new(&path.to_string()), name)
                    }))
    });
    let owner = matches
        .next()
        .ok_or_else(|| anyhow::anyhow!("{name} is not running"))?;
    anyhow::ensure!(
        matches.next().is_none(),
        "multiple running applications named {name}"
    );
    let pid = u32::try_from(owner.processIdentifier())?;
    anyhow::ensure!(pid > 0, "no process ID available for {name}");
    Ok((pid, owner.isActive()))
}

pub(crate) async fn foreground_window() -> Result<(u32, u64)> {
    tokio::task::spawn_blocking(|| {
        let mut c = computer()?;
        let pid = c
            .list_apps()?
            .into_iter()
            .find(|app| app.is_active && app.is_running)
            .and_then(|app| app.pid)
            .filter(|pid| *pid != std::process::id())
            .ok_or_else(stale)?;
        let state = c.get_app_state(&format!("pid:{pid}"), &options().include_tree(false))?;
        if !state.app.is_active || state.app.pid != Some(pid) {
            return Err(stale());
        }
        let window = state.window.id.ok_or_else(stale)?;
        // A backend may fall back to a main window when the focused one
        // disappeared. Do not bind global input to that fallback.
        #[cfg(target_os = "macos")]
        anyhow::ensure!(
            crate::appkit::focused_window_id(pid) == Some(window),
            "cannot verify the foreground window"
        );
        #[cfg(windows)]
        anyhow::ensure!(
            crate::windows::is_foreground(Some(window)),
            "cannot verify the foreground window"
        );
        Ok((pid, window))
    })
    .await?
}

fn options() -> CaptureOptions {
    CaptureOptions::default()
        .launch_if_needed(false)
        .include_screenshot(false)
        .include_tree(true)
        .max_nodes(MAX_NODES)
        .max_depth(MAX_DEPTH)
        // One extra character lets the output layer detect clipped text.
        .text_limit(Some(MAX_TEXT + 1))
}

use computer_use::{
    AppState, ClickMethod, ClickOptions, ClickTarget, Element, Point, Rect, ScrollDirection,
    TextSelection, WindowInfo, WindowSelector,
};
use std::sync::Mutex;

// A read-only control lookup supplements the last image of this window.
// Either view may address the next batch, never two separate batches.
#[derive(Default)]
struct Bindings {
    // A request-time refresh remains invisible to input until transport
    // confirms it. Dropping that read leaves the previous grant intact.
    #[cfg(target_os = "macos")]
    proposed: Option<Binding>,
    image: Option<Binding>,
    tree: Option<Binding>,
    consumed: Option<u64>,
}

impl Bindings {
    #[cfg(target_os = "macos")]
    fn acknowledge(&mut self, snapshot: u64) {
        if let Some(binding) = self.proposed.take_if(|b| b.id == snapshot) {
            self.replace(binding);
        }
    }

    fn replace(&mut self, binding: Binding) {
        #[cfg(target_os = "macos")]
        {
            self.proposed = None;
        }
        self.consumed = None;
        if binding.image.is_some() {
            self.image = Some(binding);
            self.tree = None;
        } else {
            // AX and WindowServer can give one window different titles.
            // Each view's own title and live target are checked at dispatch.
            self.image = self.image.take().filter(|image| {
                binding.window.id.is_some()
                    && image.name == binding.name
                    && image.pid == binding.pid
                    && image.window.id == binding.window.id
                    && image.window.frame == binding.window.frame
            });
            self.tree = Some(binding);
        }
    }

    fn get(&self, app: &str, id: u64) -> Option<&Binding> {
        self.image
            .iter()
            .chain(&self.tree)
            .find(|b| b.matches(app, id))
    }

    fn consume(&mut self, id: u64) -> Option<Binding> {
        #[cfg(target_os = "macos")]
        {
            self.proposed = None;
        }
        let image = self.image.take();
        let tree = self.tree.take();
        self.consumed = Some(id);
        image
            .filter(|b| b.id == id)
            .or_else(|| tree.filter(|b| b.id == id))
    }
}

#[derive(Default)]
pub(super) struct Native(
    Arc<Mutex<Bindings>>,
    #[cfg(target_os = "macos")] Arc<crate::appkit::observe::Session>,
    #[cfg(target_os = "macos")] Mutex<observation::Queries>,
);

/// Allow a new single-use token for an unchanged, already seen image only.
/// A late reply must never overwrite another observation or revive its owner.
#[cfg(target_os = "macos")]
pub(crate) struct PreviousImage {
    slot: std::sync::Weak<Mutex<Bindings>>,
    image: Arc<Binding>,
}

#[cfg(target_os = "macos")]
impl PreviousImage {
    pub(super) fn renew(self, watch: &crate::appkit::observe::Watch, moved: bool) -> Option<u64> {
        let crate::appkit::ClickEvidence::Physical(_, reference) =
            self.image.click_evidence.as_deref()?
        else {
            return None;
        };
        if !watch.can_reuse(self.image.pid, &self.image.window, reference) {
            return None;
        }
        let mut image = Arc::unwrap_or_clone(self.image);
        image.dynamic |= moved;
        image.visual_focus = watch.observed_focus();
        let slot = self.slot.upgrade()?;
        let mut current = slot.lock().ok()?;
        if current.consumed != Some(image.id) {
            return None;
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        image.id = id;
        current.replace(image);
        Some(id)
    }
}

#[derive(Clone)]
struct Binding {
    id: u64,
    name: String,
    pid: u32,
    window: WindowInfo,
    active: bool,
    elements: Vec<Identity>,
    #[cfg(target_os = "macos")]
    truncated: bool,
    #[cfg(target_os = "macos")]
    click_evidence: Option<Arc<crate::appkit::ClickEvidence>>,
    #[cfg(target_os = "macos")]
    visual_focus: Option<crate::appkit::hit::Focus>,
    #[cfg(target_os = "macos")]
    browser_document: Option<usize>,
    focused: Option<usize>,
    image: Option<[u32; 2]>,
    // Content moved while this screenshot was being captured. The first
    // click or drag must have a verifiable live target even in a fresh batch.
    dynamic: bool,
}

#[derive(Clone, PartialEq)]
struct Identity {
    primary: bool,
    role: String,
    identifier: Option<String>,
    title: Option<String>,
    parent: Option<usize>,
    frame: Option<Rect>,
}

impl From<&Element> for Identity {
    fn from(e: &Element) -> Self {
        let mut node = UiNode {
            role: e.role.clone(),
            name: e.title.clone().or_else(|| e.description.clone()),
            ..Default::default()
        };
        node.redact(&e.platform_role);
        Self {
            primary: e.primary_action().is_some(),
            role: e.platform_role.clone(),
            identifier: e.identifier.clone(),
            title: node.name,
            parent: e.parent,
            frame: e.frame,
        }
    }
}

impl Binding {
    fn check_window(&self, state: &AppState, mutated: bool) -> Result<()> {
        let reason = if !app_matches(&state.app, &self.name) || state.app.pid != Some(self.pid) {
            "application changed"
        } else if state.window.id != self.window.id {
            "window ID changed"
        } else if state.window.frame != self.window.frame {
            "window moved or resized"
        } else if !same_window(&state.window, &self.window, mutated) {
            "window title changed"
        } else {
            return Ok(());
        };
        bail!("stale_target: {reason} before input; inspect the current app screenshot")
    }

    fn matches(&self, app: &str, id: u64) -> bool {
        self.id == id && self.name == app
    }

    fn point(&self, location: Location) -> Option<Point> {
        match location {
            Location::Element(i) => self
                .elements
                .get(i)?
                .frame
                .filter(|r| !r.is_empty())
                .map(|r| r.center()),
            Location::Pixel([x, y]) => {
                let [w, h] = self.image?;
                let r = self.window.frame;
                if x < 0 || y < 0 || x as u32 >= w || y as u32 >= h || r.is_empty() {
                    return None;
                }
                Some(Point::new(
                    r.min_x() + x as f64 * r.size.width / w as f64,
                    r.min_y() + y as f64 * r.size.height / h as f64,
                ))
            }
        }
    }

    fn checked(&self, live: &AppState, location: Location) -> Result<ClickTarget> {
        match location {
            Location::Element(i) => {
                let e = live.element(i).ok_or_else(stale)?;
                if self.elements.get(i) != Some(&Identity::from(e))
                    || e.states.contains(computer_use::ElementStates::DISABLED)
                {
                    return Err(stale());
                }
                Ok(ClickTarget::Element(i))
            }
            Location::Pixel(_) => {
                let p = self.point(location).ok_or_else(stale)?;
                Ok(ClickTarget::Screen { x: p.x, y: p.y })
            }
        }
    }

    // A wheel aimed at a text node must scroll the surrounding viewport, not
    // a "page" measured from the height of the text itself. Prefer an actual
    // page action on the node or one of its own ancestors; otherwise retain
    // the point and let the backend use the enclosing scroll area/window size.
    fn scroll_target(
        &self,
        live: &AppState,
        location: Location,
        direction: ScrollDirection,
        pages: f64,
    ) -> Result<ClickTarget> {
        let checked = self.checked(live, location)?;
        let Location::Element(mut index) = location else {
            return Ok(checked);
        };
        let point = self.visible_element_point(live, index)?;
        if pages.fract() == 0.0 {
            let action = format!("Scroll {} By Page", direction.as_str());
            loop {
                let element = live.element(index).ok_or_else(stale)?;
                self.checked(live, Location::Element(index))?;
                if element.action(&action).is_some()
                    && element.frame.is_some_and(|frame| frame.contains(point))
                {
                    return Ok(ClickTarget::Element(index));
                }
                // Do not bypass a nested scroller to trigger a page action
                // on an outer one. The wheel must be delivered at the point.
                if is_scroll_area(element) {
                    break;
                }
                let Some(parent) = element.parent.filter(|&parent| parent < index) else {
                    break;
                };
                index = parent;
            }
        }
        Ok(ClickTarget::Screen {
            x: point.x,
            y: point.y,
        })
    }

    // A visual capture deliberately omits the tree. scroll_at() then uses
    // the entire window for one page. Keep its delivery path, but scale the
    // requested distance to the innermost viewport at the screenshot point.
    #[cfg(target_os = "macos")]
    fn adjust_visual_pages(
        &self,
        state: &AppState,
        action: &mut Action,
        viewport: impl FnOnce(u32, &WindowInfo, Point, crate::ScrollDir) -> Option<Rect>,
    ) -> Result<()> {
        let Action::Scroll(at @ Location::Pixel(_), dir, ScrollAmount::Pages(pages)) = action
        else {
            return Ok(());
        };
        if !state.elements.is_empty() {
            return Ok(());
        }
        anyhow::ensure!(*pages > 0. && *pages <= 100., "invalid scroll distance");
        let point = self.point(*at).ok_or_else(stale)?;
        let frame = state.window.frame;
        if let Some(area) = viewport(self.pid, &state.window, point, *dir)
            .and_then(|r| r.intersection(&frame))
            .filter(|r| r.contains(point) && !r.is_empty())
        {
            let page = |r: Rect| {
                let axis = match *dir {
                    crate::ScrollDir::Up | crate::ScrollDir::Down => r.size.height,
                    crate::ScrollDir::Left | crate::ScrollDir::Right => r.size.width,
                };
                (axis * 0.8).max(40.)
            };
            *pages *= (page(area) / page(frame)).min(1.);
        }
        Ok(())
    }

    #[cfg(any(target_os = "macos", test))]
    fn element_needs_pointer(&self, live: &AppState, index: usize) -> Result<bool> {
        self.checked(live, Location::Element(index))?;
        let needs_pointer = live
            .element(index)
            .ok_or_else(stale)?
            .primary_action()
            .is_none();
        if needs_pointer {
            self.visible_element_point(live, index)?;
        }
        Ok(needs_pointer)
    }

    fn visible_element_point(&self, live: &AppState, index: usize) -> Result<Point> {
        self.checked(live, Location::Element(index))?;
        let element = live.element(index).ok_or_else(stale)?;
        if element
            .states
            .contains(computer_use::ElementStates::OFFSCREEN)
        {
            return Err(stale());
        }
        let point = element
            .frame
            .filter(|frame| !frame.is_empty())
            .map(|frame| frame.center())
            .ok_or_else(stale)?;
        if !self.window.frame.contains(point) {
            return Err(stale());
        }
        Ok(point)
    }
}

fn is_scroll_area(element: &Element) -> bool {
    let role = element.role.to_ascii_lowercase();
    let platform_role = element.platform_role.to_ascii_lowercase();
    [role.as_str(), platform_role.as_str()]
        .iter()
        .any(|role| role.contains("scroll") && !role.contains("bar"))
}

// Match the page size used by computer-use-rs. libei discrete wheel
// events express distance in whole notches, not accessibility points.
#[cfg(any(target_os = "linux", test))]
fn wayland_page_steps(
    state: &AppState,
    at: Point,
    dir: crate::ScrollDir,
    pages: f64,
) -> Result<i32> {
    anyhow::ensure!(pages.is_finite() && pages > 0., "invalid scroll distance");
    let frame = state
        .elements
        .iter()
        .filter(|e| is_scroll_area(e))
        .filter_map(|e| e.frame)
        .filter(|f| !f.is_empty() && f.contains(at))
        .min_by(|a, b| a.area().total_cmp(&b.area()))
        .unwrap_or(state.window.frame);
    let length = match dir {
        crate::ScrollDir::Up | crate::ScrollDir::Down => frame.size.height,
        crate::ScrollDir::Left | crate::ScrollDir::Right => frame.size.width,
    };
    Ok((((length * 0.8).max(40.) * pages) / 64.)
        .ceil()
        .clamp(1., 500.) as i32)
}

// The upstream multi-page accessibility path loops internally. Dispatch the
// requested number one at a time so stop/drop is observed between pages on
// every platform. Fractional/page-wheel input stays a single wheel gesture.
fn scroll_pages<B: computer_use::Backend>(
    c: &mut Computer<B>,
    app: &str,
    target: ClickTarget,
    direction: ScrollDirection,
    pages: f64,
    stopped: impl Fn() -> bool,
) -> Result<&'static str> {
    anyhow::ensure!(pages > 0. && pages <= 100., "invalid scroll distance");
    if matches!(target, ClickTarget::Element(_)) && pages.fract() == 0. {
        for delivered in 0..pages as u32 {
            let result = if stopped() {
                Err(computer_use::Error::Platform("scroll cancelled".into()))
            } else {
                c.scroll_at(app, target, direction, 1.)
            };
            if let Err(error) = result {
                if delivered == 0 {
                    return Err(error.into());
                }
                return Err(computer_use::Error::ActionFailed(format!(
                    "Scroll interrupted after {delivered} of {pages} pages. Check the visible result before continuing."
                ))
                .into());
            }
        }
        Ok("accessibility")
    } else {
        anyhow::ensure!(!stopped(), "scroll cancelled");
        c.scroll_at(app, target, direction, pages)?;
        Ok("wheel")
    }
}

fn click_options(
    location: Location,
    button: crate::MouseButton,
    count: u32,
    element_needs_pointer: bool,
) -> ClickOptions {
    let mut options = ClickOptions::default().button(button.into()).count(count);
    if matches!(location, Location::Element(_)) && !element_needs_pointer {
        options = options.method(ClickMethod::Accessibility);
    }
    options
}

fn stale() -> anyhow::Error {
    anyhow::anyhow!(
        "stale_target: missing or stale application target; inspect the current app screenshot"
    )
}

fn window_image(
    name: &str,
    window: Option<u64>,
    expected_pid: Option<u32>,
) -> Result<(Binding, WindowImage)> {
    // Preserve local visual evidence even if a lost stream required
    // falling back to a one-shot window capture.
    #[cfg(target_os = "macos")]
    let mut c = Computer::with_backend(Platform::for_screenshot())
        .delivery(computer_use::Delivery::FocusedBackground);
    #[cfg(not(target_os = "macos"))]
    let mut c = computer()?;
    let b = capture(&mut c, name, window, true, expected_pid)?;
    let state = c.state(&format!("pid:{}", b.pid)).ok_or_else(stale)?;
    let shot = state.screenshot.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "window capture unavailable: {}. Use screenshot without app for desktop pixels",
            state.notes.join(" ")
        )
    })?;
    let image = WindowImage {
        window_id: b.window.id,
        snapshot_id: b.id,
        png: shot.png().to_vec(),
        size: [shot.width(), shot.height()],
    };
    #[cfg(all(target_os = "macos", feature = "metrics"))]
    crate::metrics::still_encoded();
    Ok((b, image))
}

fn capture(
    computer: &mut Computer<Platform>,
    name: &str,
    id: Option<u64>,
    image: bool,
    expected_pid: Option<u32>,
) -> Result<Binding> {
    let pid = target(&computer.list_apps()?, name)?;
    anyhow::ensure!(
        expected_pid.is_none_or(|expected| pid == expected),
        "application changed before capture"
    );
    let mut opts = options()
        .include_screenshot(image)
        // A square image must also fit the host's pixel budget.
        .max_screenshot_dimension(Some(crate::MAX_PIXELS.isqrt() as u32));
    if let Some(id) = id {
        opts = opts.window(WindowSelector::Id(id));
    }
    // Denser AX reads are opt-in. A visual binding has no node indexes.
    #[cfg(target_os = "macos")]
    let opts = opts.include_tree(!image);
    #[cfg(target_os = "macos")]
    let enabled = !image
        && crate::appkit::is_chromium_browser(name)
        && crate::appkit::ensure_chromium_accessibility(pid);
    #[cfg(target_os = "macos")]
    if enabled {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let app = format!("pid:{pid}");
    computer.get_app_state(&app, &opts)?;
    #[cfg(target_os = "macos")]
    if enabled
        && !computer
            .state(&app)
            .is_some_and(|s| s.elements.iter().any(|e| e.platform_role == "AXWebArea"))
    {
        std::thread::sleep(std::time::Duration::from_millis(300));
        computer.get_app_state(&app, &opts)?;
    }
    #[cfg(target_os = "macos")]
    let id = if id.is_none() {
        let state = computer.state(&app).ok_or_else(stale)?;
        let panel = state
            .window
            .id
            .and_then(|parent| crate::appkit::sheet::covering(pid, parent));
        if let Some(panel) = panel {
            computer.get_app_state(&app, &opts.window(WindowSelector::Id(panel)))?;
        }
        panel
    } else {
        id
    };
    let state = computer.state(&app).ok_or_else(stale)?;
    if !app_matches(&state.app, name)
        || state.app.pid != Some(pid)
        || (id.is_some() && state.window.id != id)
    {
        return Err(stale());
    }
    #[cfg(target_os = "macos")]
    let visual_focus = (image || state.focused.is_some())
        .then(|| crate::appkit::hit::Focus::read(pid, &state.window))
        .flatten();
    Ok(Binding {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        pid,
        name: name.to_owned(),
        window: state.window.clone(),
        active: state.app.is_active,
        focused: state.focused,
        #[cfg(target_os = "macos")]
        truncated: state.truncated,
        #[cfg(target_os = "macos")]
        click_evidence: computer.backend().take_evidence(),
        #[cfg(target_os = "macos")]
        visual_focus,
        #[cfg(target_os = "macos")]
        browser_document: crate::appkit::hit::Focus::browser_document(
            name,
            pid,
            &state.window,
            visual_focus,
        ),
        elements: state.elements.iter().map(Identity::from).collect(),
        image: state.screenshot.as_ref().map(|s| [s.width(), s.height()]),
        dynamic: false,
    })
}

impl Native {
    fn bind(&self, binding: Binding) {
        #[cfg(target_os = "macos")]
        self.1.retain_target(binding.pid, &binding.window);
        self.0.lock().unwrap().replace(binding);
    }

    #[cfg(test)]
    fn take(&self, requests: &[Request], progress: Option<&BatchFeedback>) -> Result<Binding> {
        self.take_for_input(requests, progress, true)
    }

    fn take_for_input(
        &self,
        requests: &[Request],
        progress: Option<&BatchFeedback>,
        _visual: bool,
    ) -> Result<Binding> {
        let first = requests.first().ok_or_else(stale)?;
        // Parameter errors cannot dispatch input. Validate the whole batch
        // and consume its single-use token atomically, before any OS work.
        let mut slot = self.0.lock().unwrap();
        let id = first.snapshot_id;
        let Some(b) = slot.get(&first.app, id) else {
            if slot.consumed == Some(id) {
                bail!("stale_target: snapshot_id={id} was used by an earlier batch. No input sent. Check its result and take a fresh screenshot(app) before continuing.");
            }
            bail!("stale_target: snapshot_id={id} is no longer current for this app. No input sent. Inspect the latest observation or take a fresh screenshot(app).");
        };
        let mut dynamic = false;
        for (idx, request) in requests.iter().enumerate() {
            if matches!(request.action, Action::ClickNamed(..) | Action::WaitFor(..)) {
                anyhow::ensure!(b.window.id.is_some(), "live lookup requires a window id");
                dynamic = true;
            } else if dynamic
                && verification::locations(&request.action)
                    .iter()
                    .any(Option::is_some)
            {
                bail!("static target after live lookup")
            }
            #[cfg(target_os = "macos")]
            anyhow::ensure!(
                _visual || !b.requires_visual_verification(&request.action),
                "Visual verification requires screen access. No input sent, snapshot_id unchanged. Use this ID with observe=\"screenshot\" for review, or inspect a control with ui_snapshot."
            );
            b.preflight(&request.action).map_err(|err| {
                let step = progress.map_or(idx, |p| p.ends.partition_point(|&end| end <= idx));
                anyhow::anyhow!("step {}: {err}; no actions dispatched", step + 1)
            })?;
        }
        slot.consume(id).ok_or_else(stale)
    }
}

fn check_launch(lifetime: &tokio::sync::oneshot::Sender<()>, guard: &DispatchGuard) -> Result<()> {
    guard.check()?;
    anyhow::ensure!(!lifetime.is_closed(), "launch cancelled");
    Ok(())
}

#[test]
fn stopping_during_lookup_blocks_launch_even_if_the_caller_is_still_alive() {
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let guard = DispatchGuard {
        cancel: Some(cancel.clone()),
        feedback: None,
    };
    let (life, rx) = tokio::sync::oneshot::channel();
    assert!(check_launch(&life, &guard).is_ok());
    cancel.store(true, Ordering::Release);
    assert!(check_launch(&life, &guard).is_err());
    cancel.store(false, Ordering::Release);
    drop(rx);
    assert!(check_launch(&life, &guard).is_err());
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn localized_running_app_uses_unambiguous_exact_bundle_name() {
    let finder = AppInfo::new("访达")
        .with_pid(42)
        .with_path("/System/Library/CoreServices/Finder.app");
    let only = std::slice::from_ref(&finder);
    assert_eq!(target(only, "访达").unwrap(), 42);
    assert_eq!(target(only, "Finder").unwrap(), 42);
    assert!(target(only, "Find").is_err());
    assert!(target(&[finder, AppInfo::new("Finder").with_pid(55)], "Finder").is_err());
}

#[async_trait]
impl UiBackend for Native {
    async fn apps(&self) -> Result<Vec<UiApp>> {
        tokio::task::spawn_blocking(|| {
            Ok(computer()?
                .list_apps()?
                .into_iter()
                .filter(|app| app.is_running)
                .map(|app| UiApp {
                    name: app.name,
                    needs_restart: app.needs_restart,
                })
                .collect())
        })
        .await?
    }

    async fn launch(&self, app: &str) -> Result<()> {
        self.launch_guarded(app, DispatchGuard::default()).await
    }

    async fn launch_guarded(&self, app: &str, guard: DispatchGuard) -> Result<()> {
        guard.check()?;
        #[cfg(not(target_os = "macos"))]
        use computer_use::Backend;
        let name = app.to_owned();
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let c = computer()?;
            let apps = c.list_apps()?;
            let mut exact = apps.iter().filter(|a| app_matches(a, &name));
            let app = exact
                .next()
                .ok_or_else(|| anyhow::anyhow!("no installed app named {name:?}"))?;
            if exact.next().is_some() {
                bail!("ambiguous application name {name:?}")
            }
            if app.is_running {
                bail!("{name} is already running")
            }
            #[cfg(not(target_os = "macos"))]
            {
                check_launch(&lifetime, &guard)?;
                c.backend().launch_app(app)?;
            }
            // The crate's macOS launch loop polls AXFocusedApplication for
            // up to ten seconds. Keep that wait off the UI thread.
            #[cfg(target_os = "macos")]
            {
                let path = app
                    .path
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing app bundle"))?;
                check_launch(&lifetime, &guard)?;
                let status = std::process::Command::new("/usr/bin/open")
                    .arg("-g")
                    .arg("-a")
                    .arg(path)
                    .status()?;
                if !status.success() {
                    bail!("could not open {name:?}")
                }
            }
            Ok(())
        })
        .await?
    }

    async fn windows(&self, app: &str) -> Result<Vec<UiWindow>> {
        let name = app.to_owned();
        tokio::task::spawn_blocking(move || {
            let c = computer()?;
            let pid = target(&c.list_apps()?, &name)?;
            Ok(c.list_windows(&format!("pid:{pid}"))?
                .into_iter()
                .map(|w| UiWindow {
                    id: w.id,
                    title: w.title,
                })
                .collect())
        })
        .await?
    }

    async fn snapshot(&self, app: &str) -> Result<UiSnapshot> {
        self.snapshot_window(app, None).await
    }

    #[cfg(target_os = "macos")]
    async fn inspect_at(
        &self,
        app: &str,
        id: u64,
        at: [i32; 2],
        force: bool,
    ) -> Result<Option<UiNode>> {
        self.local(app, id, at, force).await
    }

    #[cfg(target_os = "macos")]
    async fn snapshot_query(
        &self,
        app: &str,
        window: Option<u64>,
        query: Option<&str>,
        role: Option<&str>,
        force: bool,
    ) -> Result<(UiSnapshot, bool)> {
        self.tree_query(app, window, query, role, force).await
    }

    async fn snapshot_window(&self, app: &str, window: Option<u64>) -> Result<UiSnapshot> {
        let name = app.to_owned();
        let (binding, tree) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut c = computer()?;
            #[cfg(target_os = "macos")]
            let browser = crate::appkit::is_chromium_browser(&name);
            let b = capture(&mut c, &name, window, false, None)?;
            let state = c.state(&format!("pid:{}", b.pid)).ok_or_else(stale)?;
            let mut notes = Vec::new();
            if let Some(id) = b.window.id {
                notes.push(format!("window_id=\"{id}\""));
                if state.elements.is_empty() {
                    notes.push(format!("No controls exposed for this window. Inspect screenshot(app, window_id=\"{id}\") before using window pixels."));
                }
            }
            #[cfg(target_os = "macos")]
            if browser && !state.elements.iter().any(|e| e.platform_role == "AXWebArea") {
                notes.push(
                    "no web page content (AXWebArea) exposed by this snapshot; use screenshot(app=...) or computer(..., observe=\"screenshot\") to read the page".to_owned(),
                );
            }
            let nodes = state
                .elements
                .iter()
                .zip(&b.elements)
                .map(|(e, key)| {
                    let mut node = UiNode {
                        index: e.index,
                        parent: e.parent,
                        depth: e.depth,
                        role: e.role.clone(),
                        name: key.title.clone(),
                        value: e.value.clone(),
                        states: e.states.labels(),
                        actions: e.actions.iter().map(|a| a.name.clone()).collect(),
                    };
                    node.redact(&e.platform_role);
                    node
                })
                .collect();
            let tree = UiSnapshot {
                snapshot_id: b.id,
                nodes,
                truncated: state.truncated,
                notes,
            };
            Ok((b, tree))
        })
        .await??;
        self.bind(binding);
        Ok(tree)
    }

    #[cfg(target_os = "macos")]
    async fn observation_window(
        &self,
        app: &str,
        original: u64,
        before: Option<WindowBaseline>,
    ) -> Result<u64> {
        let name = app.to_owned();
        tokio::task::spawn_blocking(move || {
            let pid = target(&computer()?.list_apps()?, &name)?;
            if let Some(before) = before {
                let id = crate::appkit::sheet::after_input(pid, original, &before)?;
                before.check_background()?;
                return Ok(id);
            }
            Ok(crate::appkit::sheet::covering(pid, original).unwrap_or(original))
        })
        .await?
    }

    async fn screenshot(&self, app: &str, window: Option<u64>) -> Result<WindowImage> {
        let name = app.to_owned();
        let (b, image) =
            tokio::task::spawn_blocking(move || window_image(&name, window, None)).await??;
        // An explicit screenshot replaces the model's reference image.
        // Old deltas would be relative to a different committed surface.
        self.stop_observing();
        self.bind(b);
        Ok(image)
    }

    #[cfg(target_os = "macos")]
    async fn observe_window(
        &self,
        app: &str,
        window: Option<u64>,
        feedback: Arc<dyn Feedback>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<WindowImage> {
        if !feedback.automatic_observation() {
            return self.screenshot(app, window).await;
        }
        feedback.check_observe()?;
        let session = self.1.clone();
        let name = app.to_owned();
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        let grant = feedback.clone();
        let (binding, image, watch) = tokio::task::spawn_blocking(move || -> Result<_> {
            let (pid, active) = observation_owner(&name)?;
            let surface = crate::appkit::sheet::stack(pid)
                .into_iter()
                .find(|w| window.is_none() || w.id == window);
            if let Some(surface) = surface {
                let mut watch = session.start(pid, &surface, Some(grant.clone()), cancel, None)?;
                watch.prepare_first_view(|| lifetime.is_closed())?;
                if let Some((png, size, dynamic)) = watch.keyframe()? {
                    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                    let image = WindowImage {
                        window_id: surface.id,
                        snapshot_id: id,
                        png,
                        size,
                    };
                    let b = Binding {
                        id,
                        pid,
                        browser_document: crate::appkit::hit::Focus::browser_document(
                            &name,
                            pid,
                            &surface,
                            watch.observed_focus(),
                        ),
                        name,
                        window: surface,
                        image: Some(size),
                        dynamic,
                        active,
                        focused: None,
                        elements: Vec::new(),
                        truncated: false,
                        visual_focus: watch.observed_focus(),
                        click_evidence: watch.evidence().map(Arc::new),
                    };
                    return Ok((b, image, Some(watch)));
                }
            }
            // Never carry an old committed grid across the static fallback.
            session.stop();
            grant.check_observe()?;
            anyhow::ensure!(!lifetime.is_closed(), "observation cancelled");
            let (b, image) = window_image(&name, window, Some(pid))?;
            Ok((b, image, None))
        })
        .await??;
        feedback.check_observe()?;
        if let Some(watch) = watch {
            watch.park(Some(binding.id));
        }
        self.bind(binding);
        Ok(image)
    }

    #[cfg(target_os = "macos")]
    async fn refresh_window(
        &self,
        app: &str,
        repair: bool,
        replace: bool,
    ) -> Result<Option<(WindowImage, String)>> {
        let name = app.to_owned();
        let session = self.1.clone();
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        let update = tokio::task::spawn_blocking(move || -> Result<_> {
            let Some(mut watch) = session.update(repair)? else {
                return Ok(None);
            };
            let pid = watch.source_pid();
            let (owner, active) = observation_owner(&name)?;
            anyhow::ensure!(owner == pid, "observation owner changed");
            let Some((window, png, size, dynamic, info)) =
                watch.late_view(repair, replace, || lifetime.is_closed())?
            else {
                watch.finish();
                return Ok(None);
            };
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let image = WindowImage {
                window_id: window.id,
                snapshot_id: id,
                png,
                size,
            };
            let visual_focus = watch.observed_focus();
            let binding = Binding {
                id,
                pid,
                active,
                browser_document: crate::appkit::hit::Focus::browser_document(
                    &name,
                    pid,
                    &window,
                    visual_focus,
                ),
                name,
                window,
                visual_focus,
                dynamic,
                click_evidence: watch.evidence().map(Arc::new),
                image: Some(size),
                focused: None,
                elements: Vec::new(),
                truncated: false,
            };
            Ok(Some((binding, image, info, watch)))
        })
        .await??;
        let Some((binding, image, info, watch)) = update else {
            return Ok(None);
        };
        watch.park(Some(binding.id));
        self.0.lock().unwrap().proposed = Some(binding);
        Ok(Some((image, info)))
    }

    #[cfg(target_os = "macos")]
    async fn screenshot_after_input(
        &self,
        app: &str,
        original: u64,
        mut before: WindowBaseline,
        check: &(dyn Fn() -> Result<()> + Sync),
    ) -> Result<(WindowImage, Option<String>)> {
        let Some(mut watch) = before.watch.take() else {
            let id = self.observation_window(app, original, Some(before)).await?;
            check()?;
            return Ok((self.screenshot(app, Some(id)).await?, None));
        };
        check()?;
        let name = app.to_owned();
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        let (binding, image, note, watch) = tokio::task::spawn_blocking(move || -> Result<_> {
            anyhow::ensure!(
                before.ids.contains(&original)
                    && target(&computer()?.list_apps()?, &name)? == before.pid,
                "application or window changed before observation"
            );
            // One layout replacement, one opening and one dismissal can
            // each supersede a pending image. Never repeat the input.
            for _ in 0..4 {
                let mut selected = watch.wait(original, &before, || lifetime.is_closed())?;
                anyhow::ensure!(!lifetime.is_closed(), "observation cancelled");
                if let Err(err) = watch.require_content() {
                    watch.park(None);
                    return Err(err);
                }
                before.check_background()?;
                let (mut b, image, view) = if let Some((png,size,info)) = watch.encode(&selected)? {
                    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                    let active = computer()?.list_apps()?.into_iter().any(|a| a.pid == Some(before.pid) && a.is_active);
                    let b = Binding {
                        id, pid:before.pid,name:name.clone(),window:selected.window.clone(),
                        browser_document: crate::appkit::hit::Focus::browser_document(
                            &name, before.pid, &selected.window, watch.observed_focus(),
                        ),
                        active, image:Some(size),visual_focus:watch.observed_focus(),
                        focused:None, elements:Vec::new(),truncated:false, click_evidence:None,dynamic:false,
                    };
                    let shot = WindowImage { window_id:Some(selected.id),snapshot_id:id,png,size };
                    (b,shot,Some(info))
                } else {
                    match window_image(&name, Some(selected.id), Some(before.pid)) {
                        Ok((b, image)) => (b, image, None),
                        Err(_) if watch.retry_transition(original, &before, selected.id)? => continue,
                        Err(err) => return Err(err),
                    }
                };
                if watch.confirm(original, &before, &mut selected, &b.window)? {
                    before.check_background()?;
                    b.dynamic = selected.requires_detail();
                    b.click_evidence = watch.evidence().map(Arc::new).or(b.click_evidence).or_else(||
                        selected.take_tiles().map(|map| Arc::new(crate::appkit::ClickEvidence::Stream(map))));
                    let note = match (view,selected.into_note()) {
                        (Some(view),Some(note)) => Some(format!("{view}\n{note}")),
                        (a,b) => a.or(b),
                    };
                    return Ok((b, image, note, watch));
                }
            }
            bail!("Window changed repeatedly during capture. Inspect the current window before continuing.")
        })
        .await??;
        check()?;
        watch.park(Some(binding.id));
        self.bind(binding);
        Ok((image, note))
    }

    fn screen_point(&self, app: &str, id: u64, at: Location) -> Option<ScreenPoint> {
        let slot = self.0.lock().ok()?;
        let binding = slot.get(app, id)?;
        if binding.image.is_some() && matches!(at, Location::Element(_)) {
            return None;
        }
        let p = binding.point(at)?;
        let r = binding.window.frame;
        (p.x.is_finite() && p.y.is_finite()).then_some(ScreenPoint {
            position: [p.x, p.y],
            window: binding.window.id,
            bounds: [r.min_x(), r.min_y(), r.size.width, r.size.height],
            active: binding.active,
        })
    }

    #[cfg(target_os = "macos")]
    fn acknowledge_image(&self, snapshot: u64) {
        self.1.acknowledge(snapshot);
        self.0.lock().unwrap().acknowledge(snapshot);
    }

    #[cfg(target_os = "macos")]
    fn discard_image(&self, snapshot: u64) {
        let mut slot = self.0.lock().unwrap();
        if slot.proposed.take_if(|b| b.id == snapshot).is_some() {
            drop(slot);
            self.1.discard(snapshot);
        } else if slot.image.as_ref().is_some_and(|b| b.id == snapshot) {
            *slot = Bindings::default();
            drop(slot);
            self.stop_observing();
        }
    }

    fn stop_observing(&self) {
        #[cfg(target_os = "macos")]
        {
            self.1.stop();
            *self.2.lock().unwrap() = Default::default();
        }
    }

    fn clear(&self) {
        self.stop_observing();
        *self.0.lock().unwrap() = Bindings::default();
    }

    async fn perform(
        &self,
        request: Request,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<()> {
        let report = self.perform_batch(vec![request], cancel).await?;
        match report.error {
            Some(err) => bail!(err),
            None => Ok(()),
        }
    }

    #[cfg(target_os = "macos")]
    async fn perform_for_screenshot(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: Option<BatchFeedback>,
    ) -> Result<BatchResult> {
        self.run_batch(requests, cancel, progress, true).await
    }

    async fn perform_batch(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<BatchResult> {
        self.run_batch(requests, cancel, None, false).await
    }
    async fn perform_with_feedback(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: BatchFeedback,
    ) -> Result<BatchResult> {
        self.run_batch(requests, cancel, Some(progress), false)
            .await
    }
}

impl Native {
    async fn run_batch(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: Option<BatchFeedback>,
        _visual: bool,
    ) -> Result<BatchResult> {
        let Some(first) = requests.first() else {
            return Ok(BatchResult {
                window_before: None,
                completed: 0,
                evidence: Vec::new(),
                window_id: None,
                error: None,
            });
        };
        if requests
            .iter()
            .any(|r| r.app != first.app || r.snapshot_id != first.snapshot_id)
        {
            bail!("batched application actions must share the same app and snapshot_id");
        }
        if let Some(progress) = &progress {
            if progress.ends.last() != Some(&requests.len())
                || progress.ends.first() == Some(&0)
                || progress.ends.windows(2).any(|w| w[0] >= w[1])
            {
                bail!("invalid step boundaries")
            }
        }
        let mut b = Arc::new(self.take_for_input(&requests, progress.as_ref(), _visual)?);
        #[cfg(target_os = "macos")]
        let session = self.1.clone();
        #[cfg(target_os = "macos")]
        let image_slot = Arc::downgrade(&self.0);
        let window_id = b.window.id;
        let consumed = b.id;
        let runtime = tokio::runtime::Handle::current();
        // Losing the caller while resolving the target must not deliver input.
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let lifetime = Arc::new(lifetime);
            #[cfg(target_os = "macos")]
            let background = if is_chromium_browser(&b.name) {
                let window = window_id.ok_or_else(|| {
                    anyhow::anyhow!("Browser input requires a verified window ID")
                })?;
                Some(crate::appkit::background::Target::begin(b.pid, window)?)
            } else {
                None
            };
            #[cfg(target_os = "macos")]
            let original_binding = b.clone();
            #[cfg(target_os = "macos")]
            let mut c = {
                let focus = progress
                    .as_ref()
                    .and_then(|p| p.sink.background_focus())
                    .unwrap_or_default();
                let mut backend = Platform::with_focus(focus, cancel.clone(), lifetime.clone());
                backend.dispatch.feedback = progress.as_ref().map(|p| p.sink.clone());
                backend.background = background;
                backend.browser_document = b.browser_document;
                backend.visual = b.image.is_some();
                // Chromium establishes key-window state before reading the
                // tree. Do not synthesize focus again after validating a hit.
                let delivery = if background.is_some() {
                    computer_use::Delivery::Background
                } else {
                    computer_use::Delivery::FocusedBackground
                };
                Some(Computer::with_backend(backend).delivery(delivery))
            };
            #[cfg(not(target_os = "macos"))]
            let mut c = Some(computer()?);
            let app = format!("pid:{}", b.pid);
            let total = requests.len();
            let mut report = BatchResult {
                window_before: None,
                completed: 0,
                evidence: Vec::with_capacity(total),
                window_id,
                error: None,
            };
            let mut guard = BatchGuard::new(&b);
            for (idx, request) in requests.into_iter().enumerate() {
                let logical = progress
                    .as_ref()
                    .map(|p| p.ends.partition_point(|&end| end <= idx))
                    .unwrap_or(idx);
                if let Some(p) = &progress {
                    if idx == 0 || logical > 0 && p.ends[logical - 1] == idx {
                        if lifetime.is_closed() {
                            bail!("desktop control stopped");
                        }
                        if let Err(e) = runtime.block_on(p.sink.before(logical)) {
                            report.error = Some(BatchFailure::Rejected(e.to_string()));
                            return Ok(report);
                        }
                    }
                }
                let finish = |ok: bool| {
                    if let Some(p) = &progress {
                        if !ok || p.ends[logical] == idx + 1 {
                            p.sink.after(logical, ok);
                        }
                    }
                };
                let dispatch = |requested: Action| -> Result<ActionEvidence> {
                    #[cfg(target_os = "macos")]
                    if let Some(background) = background {
                        if verification::locations(&requested).iter().any(Option::is_some) {
                            // A preceding click may have been renumbered. A later
                            // static index still addresses the caller's snapshot.
                            b = original_binding.clone();
                        }
                        let original = window_id.ok_or_else(stale)?;
                        if let Some(before) = &report.window_before {
                            crate::appkit::sheet::check_transition(b.pid, original, &before.ids)?;
                        } else if !matches!(requested, Action::WaitFor(..)) {
                            // A key-window notification can itself open a popup.
                            // Record the original windows before sending it.
                            let mut before = crate::appkit::sheet::baseline(b.pid, original)
                                .ok_or_else(|| anyhow::anyhow!("stale_target: window missing before input observation"))?;
                            before.background = Some(background);
                            report.window_before = Some(before);
                        }
                        chromium::prepare(c.as_mut().unwrap(), &b, &guard, &requested)?;
                    }
                    let mut named = false;
                    let action = match requested {
                        Action::ClickNamed(name, ms) => {
                            let (fresh, i) = lookup::resolve(
                                c.as_mut().unwrap(),
                                &b,
                                &guard,
                                &ControlTarget::Named(name),
                                ms,
                                &lifetime,
                                cancel.as_ref(),
                            )?;
                            let at = Location::Element(i);
                            let point = fresh.point(at).ok_or_else(stale)?;
                            let r = fresh.window.frame;
                            if let Some(p) = &progress {
                                runtime.block_on(p.sink.before_resolved(
                                    logical,
                                    ScreenPoint {
                                        position: [point.x, point.y],
                                        window: fresh.window.id,
                                        bounds: [r.min_x(), r.min_y(), r.size.width, r.size.height],
                                        active: fresh.active,
                                    },
                                ))?;
                            }
                            b = Arc::new(fresh);
                            named = true;
                            Action::Click(at, crate::MouseButton::Left, 1)
                        }
                        #[cfg(target_os = "macos")]
                        Action::WaitFor(ControlTarget::FocusedEditor, ms) if b.image.is_some() && b.elements.is_empty() => {
                            let focus = lookup::wait_visual_editor(&b, &guard, ms, &lifetime, cancel.as_ref())?;
                            Arc::make_mut(&mut b).visual_focus = Some(focus);
                            guard = BatchGuard::new(&b);
                            Action::Wait(0)
                        }
                        Action::WaitFor(target, ms) => {
                            let (fresh, _) = lookup::resolve(
                                c.as_mut().unwrap(),
                                &b,
                                &guard,
                                &target,
                                ms,
                                &lifetime,
                                cancel.as_ref(),
                            )?;
                            if matches!(target, ControlTarget::FocusedEditor) {
                                b = Arc::new(fresh);
                                guard = BatchGuard::new(&b);
                            }
                            Action::Wait(0)
                        }
                        other => other,
                    };
                    #[cfg(target_os = "macos")]
                    if let Some(original) = window_id {
                        if let Some(before) = &report.window_before {
                            crate::appkit::sheet::check_transition(b.pid, original, &before.ids)?;
                        } else if matches!(
                            action,
                            Action::Click(..) | Action::Invoke(..) | Action::Key(..)
                        ) || (_visual && !matches!(action, Action::Wait(_)))
                        {
                            report.window_before = crate::appkit::sheet::baseline(b.pid, original);
                        }
                        if _visual {
                            if let Some(before) = report.window_before.as_mut()
                                .filter(|b| b.watch.is_none())
                            {
                                let feedback = progress.as_ref().map(|p| p.sink.clone());
                                let restore = feedback
                                    .as_ref()
                                    .map(|f| runtime.block_on(f.before_observe(true)))
                                    .transpose()?;
                                let mut watch = session.start(
                                    b.pid,
                                    &b.window,
                                    feedback,
                                    cancel.clone(),
                                    restore,
                                )?;
                                watch.prepare(|| lifetime.is_closed())?;
                                // A panel may have opened while acquiring the first frame.
                                // Treat it just like a transition between batch steps.
                                crate::appkit::sheet::check_transition(
                                    b.pid,
                                    original,
                                    &before.ids,
                                )?;
                                if original_binding.image.is_some() && original_binding.elements.is_empty()
                                    && original_binding.click_evidence.is_some() {
                                    before.previous = Some(PreviousImage{slot:image_slot.clone(),image:original_binding.clone()});
                                }
                                before.watch = Some(watch);
                            }
                        }
                    }
                    if let Action::Wait(ms) = action {
                        sleep_blocking(ms, &lifetime, cancel.as_ref(), "wait").map(|()| {
                            ActionEvidence {
                                delivery: "wait",
                                effect: Effect::Verified,
                            }
                        })
                    } else {
                        #[cfg(target_os = "macos")]
                        let press = matches!(action, Action::Click(..) | Action::Drag(..));
                        run_app_action(
                            c.take().unwrap(),
                            &mut b,
                            action,
                            named,
                            &mut guard,
                            Dispatch {
                                #[cfg(target_os = "macos")]
                                watch: report
                                    .window_before
                                    .as_mut()
                                    .and_then(|base| base.watch.as_mut()),
                                lifetime: &lifetime,
                                cancel: cancel.clone(),
                            },
                        )
                        .map_err(classify_action_error)
                        .map(|(mut worker, probe, delivery)| {
                            #[cfg(target_os = "macos")]
                            if let Some(watch) = report.window_before.as_ref().and_then(|base| base.watch.as_ref()) {
                                watch.dispatched();
                            }
                            // Count frames received during the renderer's release
                            // delay as post-input evidence. Keep the delay off the
                            // AppKit thread and never fail an already sent press.
                            #[cfg(target_os = "macos")]
                            if press && delivery == "pointer" {
                                let _ = sleep_blocking(80, &lifetime, cancel.as_ref(), "mouse release");
                            }
                            // The backend has accepted the input. A late observation
                            // failure cannot undo delivery or justify a second click.
                            let effect = observe_effect(
                                &mut worker,
                                &b,
                                &app,
                                probe,
                                idx + 1 < total,
                                &lifetime,
                                cancel.as_ref(),
                            );
                            // An AX selection can precede the content of
                            // a new tab. Keep its visual watch armed.
                            c = Some(worker);
                            ActionEvidence { delivery, effect }
                        })
                    }
                };
                let outcome = run_step(request.action, &lifetime, cancel.as_ref(), dispatch);
                finish(outcome.is_ok());
                match outcome {
                    Ok(evidence) => {
                        report.completed += 1;
                        report.evidence.push(evidence);
                        #[cfg(target_os = "macos")]
                        if let Some(background) = background {
                            if let Err(err) = background.check_after() {
                                // Preserve the evidence for an accepted press.
                                // Replaying it could duplicate a side effect.
                                report.error = Some(BatchFailure::Rejected(format!(
                                    "{err}. Step {} was already dispatched. Inspect the result before continuing. Do not repeat it.",
                                    logical + 1
                                )));
                                return Ok(report);
                            }
                        }
                    }
                    Err(err) => {
                        let failure = err.downcast::<BatchFailure>()
                            .unwrap_or_else(|err| BatchFailure::Rejected(err.to_string()));
                        #[cfg(target_os = "macos")]
                        if let (Some(background), BatchFailure::ActionFailed(reason)) = (background, &failure) {
                            if let Err(change) = background.check_after() {
                                report.error = Some(BatchFailure::ActionFailed(format!(
                                    "{reason}. {change}. Input may have been delivered. Inspect the result before continuing."
                                )));
                                return Ok(report);
                            }
                        }
                        report.error = Some(failure);
                        return Ok(report);
                    }
                }
            }
            Ok(report)
        })
        .await
        .map_err(anyhow::Error::from)
        .and_then(|result| result)
        .map_err(|err| anyhow::anyhow!("{err}. snapshot_id={consumed} consumed. Inspect a fresh observation before continuing."))
    }
}

// A native AX operation may have opened a panel even when it returned an
// error. Permission denials, stale bindings and stop signals never opt in.
fn classify_action_error(err: anyhow::Error) -> anyhow::Error {
    if matches!(
        err.downcast_ref::<computer_use::Error>(),
        Some(computer_use::Error::ActionFailed(_))
    ) {
        BatchFailure::ActionFailed(err.to_string()).into()
    } else {
        err
    }
}

#[test]
fn only_native_action_failures_can_trigger_an_observation() {
    use computer_use::{Error, Permission};
    let err = classify_action_error(Error::ActionFailed("AXPress failed".into()).into());
    assert!(matches!(
        err.downcast_ref::<BatchFailure>(),
        Some(BatchFailure::ActionFailed(_))
    ));
    for rejected in [
        stale(),
        Error::PermissionDenied(Permission::Accessibility).into(),
        Error::Platform("desktop control stopped".into()).into(),
        anyhow::anyhow!("action failed: AXPress failed"),
    ] {
        assert!(!classify_action_error(rejected).is::<BatchFailure>());
    }
}

// A plain wait sends no input. Let a temporary popup settle before
// checking the target for the next action. Live lookups still revalidate.
fn run_step(
    action: Action,
    lifetime: &tokio::sync::oneshot::Sender<()>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
    dispatch: impl FnOnce(Action) -> Result<ActionEvidence>,
) -> Result<ActionEvidence> {
    if let Action::Wait(ms) = action {
        sleep_blocking(ms, lifetime, cancel, "wait")?;
        return Ok(ActionEvidence {
            delivery: "wait",
            effect: Effect::Verified,
        });
    }
    dispatch(action)
}

#[test]
fn session_88_wait_does_not_dispatch_or_skip_the_next_target_check() {
    let (life, _rx) = tokio::sync::oneshot::channel();
    let blocked = |_| -> Result<ActionEvidence> {
        Err(BatchFailure::PanelOpened("popup still visible".into()).into())
    };
    let wait = run_step(Action::Wait(1), &life, None, blocked).unwrap();
    assert_eq!(wait.delivery, "wait");
    let err = run_step(Action::Type("test".into()), &life, None, blocked).unwrap_err();
    assert!(err.is::<BatchFailure>());
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let err = run_step(Action::Wait(500), &life, Some(&cancelled), blocked).unwrap_err();
    assert!(err.to_string().contains("cancelled"));
}

fn sleep_blocking(
    ms: u64,
    lifetime: &tokio::sync::oneshot::Sender<()>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
    label: &str,
) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    while std::time::Instant::now() < deadline {
        if lifetime.is_closed() || cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("{label} cancelled by user");
        }
        let left = deadline - std::time::Instant::now();
        std::thread::sleep(left.min(std::time::Duration::from_millis(50)));
    }
    Ok(())
}

fn same_window(live: &WindowInfo, captured: &WindowInfo, after_mutation: bool) -> bool {
    if after_mutation && live.id.is_some() && captured.id.is_some() {
        // Opening a tab or navigating inside a batch updates the window title
        // while keeping the same native window ID and geometry.
        live.id == captured.id && live.frame == captured.frame
    } else {
        live == captured
    }
}

fn resolve_point(b: &Binding, state: &AppState, at: Location) -> Result<Point> {
    match at {
        Location::Element(i) => b.visible_element_point(state, i),
        Location::Pixel(_) => b.point(at).ok_or_else(stale),
    }
}

#[cfg(not(target_os = "macos"))]
fn verify_active(c: &mut Computer<Platform>, pid: u32, window: &WindowInfo) -> Result<()> {
    #[cfg(windows)]
    if !crate::windows::is_foreground(window.id) {
        return Err(stale());
    }
    // Do not select the requested window here: we need the OS's current choice.
    let live = c.get_app_state(&format!("pid:{pid}"), &options().include_tree(false))?;
    if !live.app.is_active
        || live.app.pid != Some(pid)
        || window.id.is_none()
        || live.window.id != window.id
        || live.window.frame != window.frame
    {
        return Err(stale());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn insert_focused(text: &str, stopped: impl Fn() -> bool) -> Result<()> {
    use computer_use::Backend;
    let mut c = computer()?;
    let app = c
        .list_apps()?
        .into_iter()
        .find(|a| a.is_running && a.is_active)
        .ok_or_else(stale)?;
    let pid = app
        .pid
        .filter(|p| *p != std::process::id())
        .ok_or_else(stale)?;
    let state = c.get_app_state(&format!("pid:{pid}"), &options())?;
    let window = state.window.clone();
    if state.focused.is_none() || c.list_windows(&format!("pid:{pid}"))?.len() != 1 {
        bail!("cannot verify a single focused text field; use ui_snapshot and set_value");
    }
    verify_active(&mut c, pid, &window)?;
    anyhow::ensure!(!stopped(), "text input cancelled");
    if !c.backend().insert_text(&app, text)? {
        bail!("this field does not accept accessibility text; use set_value");
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn app_pointer() -> Result<Box<dyn crate::pointer::Pointer>> {
    #[cfg(windows)]
    return Ok(Box::new(crate::windows::WinPointer));
    #[cfg(target_os = "linux")]
    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
        crate::libei::application_pointer()
    } else {
        Ok(Box::new(crate::x11::XPointer::open()?))
    }
}

fn window_options(b: &Binding) -> CaptureOptions {
    let mut opts = options();
    if let Some(id) = b.window.id {
        opts = opts.window(WindowSelector::Id(id));
    }
    opts
}

fn observe_effect(
    c: &mut Computer<Platform>,
    b: &Binding,
    app: &str,
    probe: Probe,
    more: bool,
    lifetime: &tokio::sync::oneshot::Sender<()>,
    cancel: Option<&Arc<std::sync::atomic::AtomicBool>>,
) -> Effect {
    if matches!(probe, Probe::Unknown) {
        if more && b.image.is_none() {
            let _ = sleep_blocking(120, lifetime, cancel, "settle");
        }
        return Effect::Unverified;
    }
    let mut effect = Effect::Unverified;
    let opts = window_options(b);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    for ms in [40, 80] {
        if sleep_blocking(ms, lifetime, cancel, "observe").is_err()
            || std::time::Instant::now() >= deadline
        {
            break;
        }
        let Ok(live) = c.get_app_state(app, &opts) else {
            continue;
        };
        if live.app.pid != Some(b.pid)
            || !app_matches(&live.app, &b.name)
            || !same_window(&live.window, &b.window, true)
        {
            return Effect::Unverified;
        }
        effect = probe.effect(b, live);
        if effect == Effect::Verified {
            break;
        }
    }
    effect
}

#[cfg(target_os = "macos")]
fn expectation(b: &Binding, action: &Action) -> crate::appkit::observe::Expect {
    use crate::appkit::observe::Expect;
    use computer_use::keys::{Key, KeyChord, Modifiers};
    let index = match action {
        Action::Click(at, ..) => b.hit(*at),
        Action::Invoke(i, _) => Some(*i),
        Action::Key(k)
            if k.parse::<KeyChord>().is_ok_and(|k| {
                k.modifiers.contains(Modifiers::META)
                    && (matches!(k.key, Key::Char('o' | 's' | 'O' | 'S'))
                        || (k.modifiers.contains(Modifiers::SHIFT)
                            && matches!(k.key, Key::Char('n' | 'N'))))
            }) =>
        {
            return Expect::Panel
        }
        Action::Key(k)
            if k.parse::<KeyChord>().is_ok_and(|k| {
                k.key == Key::Return
                    || (k.key == Key::Tab && k.modifiers.contains(Modifiers::CONTROL))
            }) =>
        {
            return Expect::Response
        }
        _ => return Expect::Ordinary,
    };
    let control = index.and_then(|i| b.elements.get(i));
    if control
        .and_then(|e| e.title.as_deref())
        .is_some_and(|title| {
            crate::appkit::sheet::panel_title(title.trim_end().trim_end_matches(['.', '…']))
        })
    {
        Expect::Panel
    } else if control.is_some_and(|e| {
        matches!(
            e.role.to_ascii_lowercase().as_str(),
            "textbox" | "textfield" | "text field" | "textarea" | "checkbox" | "radio" | "slider"
        )
    }) {
        Expect::Ordinary
    } else {
        Expect::Response
    }
}

// The observation and cancellation guards are scoped to one dispatch.
struct Dispatch<'a> {
    #[cfg(target_os = "macos")]
    watch: Option<&'a mut crate::appkit::observe::Watch>,
    lifetime: &'a Arc<tokio::sync::oneshot::Sender<()>>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
}

fn run_app_action(
    mut c: Computer<Platform>,
    binding: &mut Arc<Binding>,
    action: Action,
    named: bool,
    guard: &mut BatchGuard,
    dispatch: Dispatch<'_>,
) -> Result<(Computer<Platform>, Probe, &'static str)> {
    #[cfg(target_os = "macos")]
    let mut action = action;
    let b = &**binding;
    let app = format!("pid:{}", b.pid);
    let lifetime = dispatch.lifetime.clone();
    let cancel = dispatch.cancel;
    #[cfg(target_os = "macos")]
    let watch = dispatch.watch;
    #[cfg(not(target_os = "macos"))]
    if matches!(
        action,
        Action::Type(..) | Action::Key(..) | Action::Hover(..) | Action::Drag(..)
    ) {
        verify_active(&mut c, b.pid, &b.window)?;
    }
    #[cfg(target_os = "macos")]
    let focus = c.backend().focus.clone();
    #[cfg(target_os = "macos")]
    let background = c.backend().background;
    let opts = lookup::target_options(b, named);
    #[cfg(target_os = "macos")]
    let opts = opts.include_tree(named || b.image.is_none());
    // Focus can move asynchronously after a click. Only re-read state, never
    // re-issue the preceding action, and never wait through a window switch.
    let mut delays = [40, 80].into_iter();
    loop {
        #[cfg(target_os = "macos")]
        if let Some(background) = background {
            background.check()?;
        }
        let state = c.get_app_state(&app, &opts)?;
        let b = &**binding;
        if lifetime.is_closed() || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
            bail!("desktop control stopped before input");
        }
        guard.check_window(b, state, &action)?;
        #[cfg(target_os = "macos")]
        crate::appkit::sheet::check_unblocked(b.pid, b.window.id)?;
        #[cfg(target_os = "macos")]
        if background.is_none()
            && b.image.is_some()
            && b.elements.is_empty()
            && matches!(action, Action::Type(_) | Action::Key(_))
            && !state.app.is_active
            && state.window.id.is_some()
        {
            // AppKit can withhold the background app's AX keyboard target
            // until its existing window is made key within that process.
            // Establish that lease before verifying the intended editor.
            focus.select(Some(b.pid));
            focus.before_press(&state.app, &state.window)?;
            crate::appkit::sheet::check_unblocked(b.pid, b.window.id)?;
        }
        #[cfg(target_os = "macos")]
        let validation = if background.is_some()
            && b.image.is_none()
            && matches!(action, Action::Click(_, crate::MouseButton::Left, 1))
        {
            chromium::validate_click(guard, binding, state, &mut action)
        } else {
            guard.check(binding, state, &action)
        };
        #[cfg(not(target_os = "macos"))]
        let validation = guard.check(binding, state, &action);
        match validation {
            Ok(()) => {}
            Err(err) if guard.mutated && matches!(action, Action::Type(_) | Action::Key(_)) => {
                let Some(delay) = delays.next() else {
                    return Err(err);
                };
                sleep_blocking(delay, &lifetime, cancel.as_ref(), "focus")?;
                continue;
            }
            Err(err) => return Err(err),
        }
        if named {
            let Action::Click(Location::Element(i), ..) = action else {
                unreachable!()
            };
            let name = binding.elements[i].title.as_deref().ok_or_else(stale)?;
            anyhow::ensure!(
                lookup::unique(state, name)? == Some(i),
                "named target changed before click"
            );
        }
        break;
    }
    let b = binding.clone();
    #[cfg(target_os = "macos")]
    if let Some(background) = background {
        background.check()?;
    }
    #[cfg(target_os = "macos")]
    guard.check_visual(c.backend(), &b, &action, watch.as_deref())?;
    guard.record(&b, &action);
    let state = c.state(&app).ok_or_else(stale)?;
    let probe = Probe::new(&b, state, &action);
    let b_window = state.window.clone();
    #[cfg(target_os = "macos")]
    b.adjust_visual_pages(state, &mut action, crate::appkit::hit::scroll_viewport)?;
    #[cfg(target_os = "macos")]
    let element_needs_pointer = if let Action::Click(Location::Element(i), button, count) = action {
        let needs = match (button, count) {
            (crate::MouseButton::Left, 1) => b.element_needs_pointer(state, i)?,
            (crate::MouseButton::Right, 1) => state.elements[i].action("Show Menu").is_none(),
            _ => true,
        };
        if needs {
            b.visible_element_point(state, i)?;
            crate::macos::input_access()?;
        }
        needs
    } else {
        false
    };
    #[cfg(target_os = "macos")]
    {
        // AX may report the synthetic activation. Only the actual front
        // process can take ownership away from a continuing control turn.
        focus.select(Some(b.pid));
        if matches!(
            action,
            Action::Click(Location::Element(_), crate::MouseButton::Left, 1) | Action::Invoke(..)
        ) && !element_needs_pointer
            && background.is_none()
        {
            focus.before_press(&state.app, &b_window)?;
        }
    }
    // Resolve the click on the worker, before queuing any pointer event.
    // AXPress and a simulated click are mutually exclusive, even on error.
    #[cfg(target_os = "macos")]
    if let Action::Click(at @ Location::Pixel(_), crate::MouseButton::Left, 1) = action {
        if b.pid != std::process::id() {
            let info = state.app.clone();
            let point = b.point(at).ok_or_else(stale)?;
            // Verify the app-local AX hit even when the index was stable:
            // another control may now be covering the screenshot point.
            let expected = (background.is_some() || b.dynamic)
                .then(|| b.hit(at))
                .flatten()
                .and_then(|i| state.element(i))
                .filter(|e| {
                    !e.states.contains(computer_use::ElementStates::EDITABLE)
                        && e.primary_action().is_some_and(|a| a.name == "AXPress")
                });
            if let Some(control) = crate::appkit::resolve_press(
                c.backend(),
                &info,
                &b_window,
                point,
                expected,
                b.click_evidence.as_deref().zip(watch.as_deref()),
            )? {
                anyhow::ensure!(
                    !b.dynamic || expected.is_some() || b.elements.is_empty(),
                    "The dynamic screenshot target changed. Inspect a fresh observation."
                );
                if background.is_none() {
                    focus.before_press(&info, &b_window)?;
                }
                if lifetime.is_closed()
                    || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                {
                    bail!("desktop control stopped");
                }
                if let Some(watch) = watch {
                    let expect = if control.opens_panel() {
                        crate::appkit::observe::Expect::Panel
                    } else {
                        expectation(&b, &action)
                    };
                    watch.arm_action(expect, &action, Some(point))?;
                }
                tracing::debug!("window click via AXPress");
                control.perform(c.backend())?;
                return Ok((c, probe, "accessibility"));
            }
            if b.dynamic && expected.is_some() {
                anyhow::ensure!(watch.is_some() && matches!(b.click_evidence.as_deref(),
                    Some(crate::appkit::ClickEvidence::Stream(_))),
                    "Cannot verify a moving group target. Take a fresh app screenshot before clicking.");
            }
            crate::macos::input_access()?;
            tracing::debug!("window click via synthetic focus");
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(watch) = watch {
        let at = verification::locations(&action)[0].and_then(|at| b.point(at));
        watch.arm_action(expectation(&b, &action), &action, at)?;
    }
    #[cfg(target_os = "macos")]
    let main = requires_appkit(b.pid, &action);
    #[cfg(not(target_os = "macos"))]
    let element_needs_pointer = false;
    let deliver = move || -> Result<(Computer<Platform>, Probe, &'static str)> {
        let mut method = match action {
            Action::Click(..) | Action::Hover(..) | Action::Drag(..) => "pointer",
            Action::Scroll(..) => "wheel",
            Action::SetValue(..) | Action::SelectText(..) | Action::Invoke(..) => "accessibility",
            Action::Type(..) | Action::Key(..) => "keyboard",
            Action::Wait(..) | Action::WaitFor(..) | Action::ClickNamed(..) => unreachable!(),
        };
        (|| -> Result<()> {
            if lifetime.is_closed() || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
                bail!("desktop control stopped");
            }
            let state = c.state(&app).ok_or_else(stale)?;
            let check = |at| b.checked(state, at);
            match action {
                Action::Click(at, button, count) => {
                    let target = check(at)?;
                    // Auto is selected only before any action is attempted.
                    // It never retries an AX action after an error.
                    let opts = click_options(at, button, count, element_needs_pointer);
                    method = match c.click(&app, target, opts)? {
                        computer_use::ClickOutcome::Action(_) => "accessibility",
                        computer_use::ClickOutcome::Pointer(_) => "pointer",
                        _ => "unknown",
                    };
                }
                Action::Hover(at) => {
                    let point = resolve_point(&b, state, at)?;
                    #[cfg(target_os = "macos")]
                    {
                        crate::macos::input_access()?;
                        crate::appkit::hover(&state.app, &b_window, point, || {
                            c.backend().check_running()
                        })?;
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let pointer = app_pointer()?;
                        verify_active(&mut c, b.pid, &b_window)?;
                        if lifetime.is_closed()
                            || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                        {
                            bail!("hover cancelled")
                        }
                        pointer.motion([point.x.round() as i32, point.y.round() as i32])?;
                    }
                }
                Action::Scroll(at, dir, amount) => {
                    let stopped = || {
                        lifetime.is_closed()
                            || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                    };
                    let direction = match dir {
                        crate::ScrollDir::Up => ScrollDirection::Up,
                        crate::ScrollDir::Down => ScrollDirection::Down,
                        crate::ScrollDir::Right => ScrollDirection::Right,
                        crate::ScrollDir::Left => ScrollDirection::Left,
                    };
                    #[cfg(target_os = "linux")]
                    if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                        let point = resolve_point(&b, state, at)?;
                        let steps = match amount {
                            ScrollAmount::Steps(n) => n,
                            ScrollAmount::Pages(pages) => {
                                let target = b.scroll_target(state, at, direction, pages)?;
                                if matches!(target, ClickTarget::Element(_)) {
                                    method = scroll_pages(
                                        &mut c, &app, target, direction, pages, stopped,
                                    )?;
                                    return Ok(());
                                }
                                wayland_page_steps(state, point, dir, pages)?
                            }
                        };
                        let pos = [point.x.round() as i32, point.y.round() as i32];
                        verify_active(&mut c, b.pid, &b_window)?;
                        return crate::libei::application_scroll(pos, dir, steps, || {
                            verify_active(&mut c, b.pid, &b_window)?;
                            anyhow::ensure!(
                                !lifetime.is_closed()
                                    && !cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)),
                                "scroll cancelled"
                            );
                            Ok(())
                        });
                    }
                    match amount {
                        ScrollAmount::Pages(pages) => {
                            let target = b.scroll_target(state, at, direction, pages)?;
                            #[cfg(target_os = "macos")]
                            let stopped = {
                                let point = resolve_point(&b, state, at)?;
                                let pid = b.pid;
                                let window = b.window.clone();
                                move || {
                                    stopped()
                                        || !crate::appkit::hit::visible_at(
                                            &crate::appkit::sheet::stack(pid),
                                            &window,
                                            point,
                                        )
                                }
                            };
                            method = scroll_pages(&mut c, &app, target, direction, pages, stopped)?;
                        }
                        ScrollAmount::Steps(steps) => {
                            use computer_use::{Backend, Delivery, InputTarget};
                            let point = resolve_point(&b, state, at)?;
                            let (dx, dy) = crate::input::scroll_delta(dir, steps);
                            let delivery = if cfg!(target_os = "macos") {
                                Delivery::FocusedBackground
                            } else {
                                Delivery::Background
                            };
                            let target = InputTarget {
                                app: &state.app,
                                window: Some(&b_window),
                                delivery,
                            };
                            c.backend().scroll(target, point, dx, dy)?;
                        }
                    }
                }
                Action::Drag(from, to, duration_ms) => {
                    let start = resolve_point(&b, state, from)?;
                    let end = resolve_point(&b, state, to)?;
                    #[cfg(target_os = "macos")]
                    {
                        use computer_use::{Delivery, InputTarget};
                        crate::macos::input_access()?;
                        let target = InputTarget {
                            app: &state.app,
                            window: Some(&b_window),
                            delivery: if background.is_some() {
                                Delivery::Background
                            } else {
                                Delivery::FocusedBackground
                            },
                        };
                        crate::appkit::drag(&focus, target, start, end, duration_ms, || {
                            lifetime.is_closed()
                                || c.backend().check_running().is_err()
                                || background.is_some_and(|target| target.check().is_err())
                                || cancel
                                    .as_ref()
                                    .is_some_and(|flag| flag.load(Ordering::Acquire))
                        })?;
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let pointer = app_pointer()?;
                        verify_active(&mut c, b.pid, &b_window)?;
                        let at = |p: Point| [p.x.round() as i32, p.y.round() as i32];
                        let mut checked = std::time::Instant::now();
                        crate::pointer::travel(
                            pointer.as_ref(),
                            at(start),
                            at(end),
                            duration_ms,
                            || {
                                #[cfg(windows)]
                                if !crate::windows::is_foreground(b_window.id) {
                                    return true;
                                }
                                // Revalidate the geometry too, without walking the
                                // accessibility hierarchy for every animation frame.
                                if checked.elapsed() >= std::time::Duration::from_millis(100) {
                                    if verify_active(&mut c, b.pid, &b_window).is_err() {
                                        return true;
                                    }
                                    checked = std::time::Instant::now();
                                }
                                lifetime.is_closed()
                                    || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                            },
                        )?;
                    }
                }
                Action::SetValue(i, text) => {
                    check(Location::Element(i))?;
                    c.set_value(&app, i, &text)?;
                }
                Action::SelectText(i, text) => {
                    check(Location::Element(i))?;
                    c.select_text(&app, i, &TextSelection::new(text))?;
                }
                Action::Invoke(i, name) => {
                    check(Location::Element(i))?;
                    c.perform_secondary_action(&app, i, &name)?;
                }
                #[cfg(target_os = "macos")]
                Action::Type(text) => c.type_text(&app, &text)?,
                #[cfg(target_os = "macos")]
                Action::Key(key) => c.press_key(&app, &key)?,
                #[cfg(not(target_os = "macos"))]
                Action::Type(_) | Action::Key(_) => {
                    use computer_use::{Backend, Delivery, InputTarget};
                    let info = state.app.clone();
                    // Avoid the library's PID-wide insert_text fast path across sibling windows.
                    #[cfg(target_os = "linux")]
                    let single = c.list_windows(&app)?.len() == 1;
                    verify_active(&mut c, b.pid, &b_window)?;
                    if lifetime.is_closed()
                        || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                    {
                        bail!("input cancelled")
                    }
                    #[cfg(windows)]
                    let target = InputTarget {
                        app: &info,
                        window: Some(&b_window),
                        delivery: Delivery::Background,
                    };
                    #[cfg(target_os = "linux")]
                    let global = computer_use::AppInfo::new("verified focused window");
                    #[cfg(target_os = "linux")]
                    let target = InputTarget {
                        app: &global,
                        window: None,
                        delivery: Delivery::Global,
                    };
                    match action {
                        Action::Type(text) => {
                            #[cfg(target_os = "linux")]
                            {
                                if single && c.backend().insert_text(&info, &text)? {
                                    method = "accessibility";
                                    return Ok(());
                                }
                                if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                                    bail!("cannot verify editable Wayland field; use set_value");
                                }
                            }
                            #[cfg(target_os = "linux")]
                            if single {
                                // The accessibility insertion attempt may have blocked.
                                verify_active(&mut c, b.pid, &b_window)?;
                                anyhow::ensure!(
                                    !lifetime.is_closed()
                                        && !cancel
                                            .as_ref()
                                            .is_some_and(|c| c.load(Ordering::Acquire)),
                                    "text input cancelled"
                                );
                            }
                            c.backend().type_text(target, &text)?;
                        }
                        Action::Key(key) => {
                            #[cfg(target_os = "linux")]
                            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                                return crate::libei::application_key(&key, || {
                                    verify_active(&mut c, b.pid, &b_window)?;
                                    anyhow::ensure!(
                                        !lifetime.is_closed()
                                            && !cancel
                                                .as_ref()
                                                .is_some_and(|c| c.load(Ordering::Acquire)),
                                        "key cancelled"
                                    );
                                    Ok(())
                                });
                            }
                            c.backend().press_key(target, &key.parse()?)?;
                        }
                        _ => unreachable!(),
                    }
                }
                Action::Wait(_) | Action::WaitFor(..) | Action::ClickNamed(..) => {
                    unreachable!("Wait handled before dispatch")
                }
            }
            Ok(())
        })()?;
        Ok((c, probe, method))
    };
    #[cfg(target_os = "macos")]
    if main {
        return crate::appkit::on_main(deliver);
    }
    deliver()
}

#[test]
fn binding_is_scoped_and_single_use() {
    let backend = Native::default();
    let window = WindowInfo::new(Some(4), None, Rect::new(100., 200., 800., 600.));
    backend.0.lock().unwrap().replace(Binding {
        id: 10,
        name: "Editor".into(),
        window,
        pid: 8,
        active: true,
        focused: None,
        #[cfg(target_os = "macos")]
        truncated: false,
        #[cfg(target_os = "macos")]
        click_evidence: None,
        #[cfg(target_os = "macos")]
        visual_focus: None,
        #[cfg(target_os = "macos")]
        browser_document: None,
        elements: vec![],
        image: Some([400, 300]),
        dynamic: false,
    });
    let take = |app: &str, snapshot_id| {
        backend.take(
            &[Request {
                app: app.to_owned(),
                snapshot_id,
                action: Action::Wait(1),
            }],
            None,
        )
    };
    assert!(take("Other", 10).is_err());
    assert!(take("Editor", 11).is_err());
    assert_eq!(
        backend.screen_point("Editor", 10, Location::Pixel([200, 150])),
        Some(ScreenPoint {
            position: [500., 500.],
            window: Some(4),
            bounds: [100., 200., 800., 600.],
            active: true
        })
    );
    assert!(backend
        .screen_point("Editor", 10, Location::Pixel([400, 0]))
        .is_none());
    #[cfg(target_os = "macos")]
    {
        let click = Request {
            app: "Editor".into(),
            snapshot_id: 10,
            action: Action::Click(Location::Pixel([20, 10]), crate::MouseButton::Left, 1),
        };
        let err = backend
            .take_for_input(&[click], None, false)
            .err()
            .expect("no live grant");
        assert!(err.to_string().contains("snapshot_id unchanged"));
    }
    assert!(take("Editor", 10).is_ok());
    assert!(take("Editor", 10).is_err());
}

#[test]
fn capture_only_an_exact_running_target_without_launch_or_pixels() {
    let opts = options();
    assert!(!opts.launch_if_needed && !opts.include_screenshot && opts.include_tree);
    let apps = [
        AppInfo::new("Editor"),
        AppInfo::new("Editor Pro").with_pid(7),
    ];
    assert!(target(&apps, "Editor").is_err());
    assert!(target(&apps, "pid:7").is_err());
    assert_eq!(target(&apps, "Editor Pro").unwrap(), 7);
    assert!(target(
        &[AppInfo::new("A").with_pid(1), AppInfo::new("A").with_pid(2)],
        "A"
    )
    .is_err());
}

#[cfg(target_os = "macos")]
#[test]
fn only_reentrant_commands_are_routed_through_appkit() {
    use crate::MouseButton::Left;
    let other = std::process::id() + 1;
    assert!(!requires_appkit(
        other,
        &Action::Click(Location::Pixel([5, 5]), Left, 2)
    ));
    assert!(!requires_appkit(other, &Action::Type("text".into())));
    assert!(!requires_appkit(other, &Action::Key("Return".into())));
    assert!(requires_appkit(other, &Action::Key("super+s".into())));
    assert!(!requires_appkit(
        other,
        &Action::Click(Location::Element(1), Left, 1)
    ));
    assert!(requires_appkit(
        std::process::id(),
        &Action::SetValue(1, "text".into())
    ));
}

#[test]
fn same_window_allows_title_change_after_mutation_only() {
    let before = WindowInfo::new(
        Some(42),
        Some("Tab A".into()),
        Rect::new(0., 0., 800., 600.),
    );
    let renamed = WindowInfo::new(
        Some(42),
        Some("New Tab".into()),
        Rect::new(0., 0., 800., 600.),
    );
    let moved = WindowInfo::new(
        Some(42),
        Some("New Tab".into()),
        Rect::new(10., 0., 800., 600.),
    );
    let swapped = WindowInfo::new(
        Some(43),
        Some("New Tab".into()),
        Rect::new(0., 0., 800., 600.),
    );
    let no_id_before = WindowInfo::new(None, Some("Tab A".into()), Rect::new(0., 0., 800., 600.));
    let no_id_after = WindowInfo::new(None, Some("New Tab".into()), Rect::new(0., 0., 800., 600.));

    assert!(!same_window(&renamed, &before, false));
    assert!(same_window(&renamed, &before, true));
    assert!(!same_window(&moved, &before, true));
    assert!(!same_window(&swapped, &before, true));
    assert!(!same_window(&no_id_after, &no_id_before, true));
}

#[cfg(test)]
pub(crate) mod targeting_tests {
    use super::*;
    use computer_use::{
        keys::KeyChord, Action as AxAction, Backend, Capture, CaptureRequest, Delivery,
        ElementData, ElementStates, InputTarget, MouseButton, RawNode,
    };
    use std::sync::Arc;

    #[derive(Debug, PartialEq)]
    enum Event {
        Action(usize, String),
        Click(Point, MouseButton, u32, Delivery),
        Scroll(Point, f64, f64),
    }

    #[derive(Default)]
    pub(super) struct Fixture {
        #[cfg(target_os = "macos")]
        visual: Option<WindowInfo>,
        nodes: Vec<RawNode<usize>>,
        events: Arc<Mutex<Vec<Event>>>,
        fail_action: Arc<std::sync::atomic::AtomicBool>,
    }

    impl Backend for Fixture {
        type Handle = usize;

        fn list_apps(&self) -> computer_use::Result<Vec<AppInfo>> {
            #[cfg(target_os = "macos")]
            if self.visual.is_some() {
                return Ok(vec![AppInfo::new("Google Chrome").with_pid(7)]);
            }
            Ok(vec![AppInfo::new("Editor").with_pid(7)])
        }

        fn capture(
            &self,
            _: &AppInfo,
            req: &CaptureRequest,
        ) -> computer_use::Result<Capture<usize>> {
            #[cfg(target_os = "macos")]
            if let Some(surface) = &self.visual {
                assert_eq!(req.window, surface.id);
                assert!(!req.include_screenshot && !req.include_tree);
                // Chrome may expose the same tab with an application suffix in AX.
                let mut ax = surface.clone();
                ax.title = Some("Inbox - Google Chrome".into());
                return crate::appkit::visual_capture(
                    req,
                    || true,
                    || vec![surface.clone()],
                    || Ok(Capture::new(ax)),
                );
            }
            let mut capture = Capture::new(WindowInfo::new(
                Some(4),
                None,
                Rect::new(100., 200., 800., 600.),
            ));
            if req.include_tree {
                capture.truncated = self.nodes.len() > req.max_nodes;
                capture.nodes = self.nodes.iter().take(req.max_nodes).cloned().collect();
            }
            Ok(capture)
        }

        fn perform_action(&self, element: &usize, action: &str) -> computer_use::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Event::Action(*element, action.to_owned()));
            if self.fail_action.load(Ordering::Relaxed) {
                return Err(computer_use::Error::Unsupported("fixture refusal".into()));
            }
            Ok(())
        }

        fn set_value(&self, _: &usize, _: &str) -> computer_use::Result<()> {
            unreachable!()
        }
        fn click(
            &self,
            target: InputTarget<'_>,
            point: Point,
            button: MouseButton,
            count: u32,
        ) -> computer_use::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Event::Click(point, button, count, target.delivery));
            Ok(())
        }
        fn scroll(
            &self,
            _: InputTarget<'_>,
            point: Point,
            dx: f64,
            dy: f64,
        ) -> computer_use::Result<()> {
            self.events
                .lock()
                .unwrap()
                .push(Event::Scroll(point, dx, dy));
            Ok(())
        }
        fn drag(&self, _: InputTarget<'_>, _: Point, _: Point) -> computer_use::Result<()> {
            unreachable!()
        }
        fn type_text(&self, _: InputTarget<'_>, _: &str) -> computer_use::Result<()> {
            unreachable!()
        }
        fn press_key(&self, _: InputTarget<'_>, _: &KeyChord) -> computer_use::Result<()> {
            unreachable!()
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn button() -> Element {
        let (c, _) = fixture(false, true);
        c.state("Editor").unwrap().elements[2].clone()
    }

    pub(super) fn fixture(page_action: bool, primary_action: bool) -> (Computer<Fixture>, Binding) {
        let node = |handle, parent, role, frame| {
            let mut data = ElementData::new(role, role);
            data.frame = Some(frame);
            RawNode {
                handle,
                parent,
                data,
            }
        };
        let mut nodes = vec![
            node(0, None, "window", Rect::new(100., 200., 800., 600.)),
            node(1, Some(0), "scroll area", Rect::new(100., 240., 600., 400.)),
            node(2, Some(1), "text", Rect::new(120., 260., 80., 20.)),
        ];
        if page_action {
            nodes[1]
                .data
                .actions
                .push(AxAction::new("AXScrollDownByPage", false));
        }
        if primary_action {
            nodes[2].data.actions.push(AxAction::new("AXPress", true));
        }
        let mut computer = Computer::with_backend(Fixture {
            nodes,
            ..Default::default()
        })
        .delivery(Delivery::FocusedBackground);
        let state = computer.get_app_state("Editor", &options()).unwrap();
        let binding = Binding {
            id: 1,
            name: "Editor".into(),
            pid: 7,
            window: state.window.clone(),
            active: false,
            #[cfg(target_os = "macos")]
            truncated: state.truncated,
            #[cfg(target_os = "macos")]
            click_evidence: None,
            #[cfg(target_os = "macos")]
            visual_focus: None,
            #[cfg(target_os = "macos")]
            browser_document: None,
            elements: state.elements.iter().map(Identity::from).collect(),
            focused: None,
            image: None,
            dynamic: false,
        };
        (computer, binding)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn chrome_dispatches_once_to_the_renumbered_handle_even_on_ax_failure() {
        let (fixture, mut b) = fixture(false, true);
        let mut nodes = fixture.backend().nodes.clone();
        nodes[2].data.title = Some("Test tab".into());
        nodes[2].data.platform_role = "AXRadioButton".into();
        let capture = |nodes| {
            let mut c = Computer::with_backend(Fixture {
                nodes,
                ..Default::default()
            })
            .delivery(Delivery::Background);
            let mut state = c.get_app_state("Editor", &options()).unwrap().clone();
            state.app.name = "Google Chrome".into();
            (c, state)
        };
        let (_, before) = capture(nodes.clone());
        b.name = before.app.name.clone();
        b.elements = before.elements.iter().map(Identity::from).collect();
        let original = Arc::new(b);

        // The old index now points at another actionable control.
        let mut sibling = nodes[2].clone();
        sibling.handle = 80;
        sibling.data.title = Some("Unrelated tab".into());
        sibling.data.frame = Some(Rect::new(210., 260., 80., 20.));
        nodes.insert(2, sibling);
        for fail in [false, true] {
            let (mut c, live) = capture(nodes.clone());
            c.backend().fail_action.store(fail, Ordering::Relaxed);
            let mut guard = BatchGuard::new(&original);
            let mut b = original.clone();
            let mut action = Action::Click(Location::Element(2), crate::MouseButton::Left, 1);
            chromium::validate_click(&mut guard, &mut b, &live, &mut action).unwrap();
            let Action::Click(at, button, count) = action else {
                unreachable!()
            };
            assert!(matches!(at, Location::Element(3)));
            assert_eq!(lookup::unique(&live, "Test tab").unwrap(), Some(3));
            let target = b.checked(&live, at).unwrap();
            let result = c.click("Editor", target, click_options(at, button, count, false));
            assert_eq!(result.is_err(), fail);
            assert_eq!(
                *c.backend().events.lock().unwrap(),
                [Event::Action(2, "AXPress".into())]
            );
            assert_eq!(original.elements.len(), 3);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn panel_openers_use_the_longer_watch_for_pixels_and_controls() {
        use crate::appkit::observe::Expect;
        let (_, mut b) = fixture(false, true);
        b.image = Some([400, 300]);
        let click = |at| Action::Click(at, crate::MouseButton::Left, 1);
        for title in ["New Folder", "新建文件夹", "Open…", "Save As..."] {
            b.elements[2].title = Some(title.into());
            for at in [Location::Element(2), Location::Pixel([20, 35])] {
                assert!(expectation(&b, &click(at)) == Expect::Panel);
            }
        }
        assert!(expectation(&b, &Action::Key("cmd+shift+n".into())) == Expect::Panel);
        assert!(expectation(&b, &Action::Key("Return".into())) == Expect::Response);
        assert!(expectation(&b, &Action::Key("ctrl+Tab".into())) == Expect::Response);
        assert!(expectation(&b, &Action::Key("Tab".into())) == Expect::Ordinary);
        b.elements[2].title = Some("Continue".into());
        assert!(expectation(&b, &click(Location::Element(2))) == Expect::Response);
        b.elements[2].role = "textbox".into();
        assert!(expectation(&b, &click(Location::Element(2))) == Expect::Ordinary);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[ignore = "requires the isolated HuskTileFixture popup and Screen Recording"]
    async fn session_88_live_popup_returns_a_fresh_image() -> Result<()> {
        use crate::appkit::{background, observe::Expect, sheet};
        let app = std::env::var("HUSK_TEST_PANEL_APP")?;
        assert_eq!(app, "HuskTileFixture");
        let pid = std::env::var("HUSK_TEST_PID")?.parse()?;
        let original = std::env::var("HUSK_TEST_PARENT_ID")?.parse()?;
        let backend = Native::default();
        let first = backend.screenshot(&app, Some(original)).await?;
        let consume = |snapshot_id| {
            backend.take(
                &[Request {
                    app: app.clone(),
                    snapshot_id,
                    action: Action::Key("cmd+shift+a".into()),
                }],
                None,
            )
        };
        let b = consume(first.snapshot_id)?;
        assert_eq!(b.pid, pid);
        let mut before = sheet::baseline(pid, original).unwrap();
        before.background = Some(background::Target::begin(pid, original)?);
        let mut watch = backend.1.start(pid, &b.window, None, None, None)?;
        watch.prepare(|| false)?;
        watch.arm(Expect::Ordinary)?;
        before.watch = Some(watch);
        // The fixture shows and dismisses its own child window. No input
        // is posted to any process by this test.
        std::fs::File::create_new(std::env::var("HUSK_TEST_TRIGGER")?)?;
        assert!(before.visual_change(original).await?);
        let (image, note) = backend
            .screenshot_after_input(&app, original, before, &|| Ok(()))
            .await?;
        assert_eq!(image.window_id, Some(original));
        assert_eq!(image.size, first.size);
        assert_ne!(image.snapshot_id, first.snapshot_id);
        let note = note.unwrap_or_default();
        assert!(note.contains("reverted"), "{note}");
        assert!(!note.contains(r#""view":"delta""#));
        assert!(consume(first.snapshot_id).is_err());
        assert!(backend
            .screen_point(&app, image.snapshot_id, Location::Pixel([12, 12]))
            .is_some());
        let next = consume(image.snapshot_id)?;
        assert_eq!(next.window.id, Some(original));
        assert!(consume(image.snapshot_id).is_err());
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[ignore = "requires the isolated HuskTileFixture scroll view and Screen Recording"]
    async fn session_89_continuous_scroll_feedback() -> Result<()> {
        use crate::appkit::{background, hit, sheet};
        let app = std::env::var("HUSK_TEST_PANEL_APP")?;
        assert_eq!(app, "HuskTileFixture");
        let pid = std::env::var("HUSK_TEST_PID")?.parse()?;
        let original = std::env::var("HUSK_TEST_PARENT_ID")?.parse()?;
        let backend = Native::default();
        let mut image = backend.screenshot(&app, Some(original)).await?;
        let trigger = std::env::var("HUSK_TEST_TRIGGER")?;
        let indicator = std::env::var_os("HUSK_TEST_SCROLL_INDICATOR").is_some();
        for (x, pages, blue) in [(500, 0.7, false), (500, 0.7, true), (600, 0.8, false)] {
            let at = Location::Pixel([x, 400]);
            let request = Request {
                app: app.clone(),
                snapshot_id: image.snapshot_id,
                action: Action::Scroll(at, crate::ScrollDir::Down, ScrollAmount::Pages(pages)),
            };
            let b = backend.take(std::slice::from_ref(&request), None)?;
            assert_eq!(b.pid, pid);
            let mut before = sheet::baseline(pid, original).unwrap();
            before.background = Some(background::Target::begin(pid, original)?);
            let mut watch = backend.1.start(pid, &b.window, None, None, None)?;
            watch.prepare(|| false)?;
            BatchGuard::new(&b).check_visual(
                &Platform::default(),
                &b,
                &request.action,
                Some(&watch),
            )?;
            let point = b.point(at).unwrap();
            watch.arm_action(
                expectation(&b, &request.action),
                &request.action,
                Some(point),
            )?;
            before.watch = Some(watch);
            assert!(hit::visible_at(&sheet::stack(pid), &b.window, point));
            // Only the fixture scrolls its own NSScrollView. No input posted.
            std::fs::File::create_new(&trigger)?;
            let (next, note) = backend
                .screenshot_after_input(&app, original, before, &|| Ok(()))
                .await?;
            assert_eq!(next.window_id, Some(original));
            assert_ne!(next.snapshot_id, image.snapshot_id);
            assert!(next.png != image.png);
            if indicator {
                // The top-left status mark also changes the PNG. Only the
                // viewport itself alternates green, blue and green here.
                let frame = image::load_from_memory(&next.png)?.into_rgb8();
                let [r, g, b] = frame.get_pixel(frame.width() / 2, frame.height() * 3 / 4).0;
                let (body, other) = if blue { (b, g) } else { (g, b) };
                assert!(
                    body.saturating_sub(other.max(r)) > 30,
                    "expected the updated document below the indicator"
                );
            }
            let note = note.unwrap_or_default();
            assert!(note.contains(r#""screen_changed":true"#), "{note}");
            assert!(backend.screen_point(&app, image.snapshot_id, at).is_none());
            assert!(backend.screen_point(&app, next.snapshot_id, at).is_some());
            assert!(
                !note.contains("dynamic:"),
                "the settled viewport should be usable without another lookup"
            );
            image = next;
        }
        Ok(())
    }

    #[test]
    fn session_88_read_only_tree_and_image_share_one_input_grant() {
        let (_, mut tree) = fixture(false, true);
        tree.id = 3;
        tree.window.title = Some("Inbox - Google Chrome".into());
        let mut image = tree.clone();
        image.id = 2;
        image.window.title = Some("Inbox".into());
        image.image = Some([400, 300]);
        image.elements.clear();
        let backend = Native::default();
        let pixel = Location::Pixel([100, 50]);
        let take = |id, action| {
            backend.take(
                &[Request {
                    app: "Editor".into(),
                    snapshot_id: id,
                    action,
                }],
                None,
            )
        };
        for use_image in [true, false] {
            backend.bind(image.clone());
            backend.bind(tree.clone());
            assert!(backend.screen_point("Editor", 2, pixel).is_some());
            assert!(backend
                .screen_point("Editor", 3, Location::Element(2))
                .is_some());
            assert!(take(3, Action::Hover(pixel)).is_err());
            assert!(take(2, Action::Hover(Location::Element(2))).is_err());
            if use_image {
                let b = take(2, Action::Key("cmd+shift+a".into())).unwrap();
                assert_eq!(b.image, image.image);
            } else {
                let b = take(3, Action::Hover(Location::Element(2))).unwrap();
                assert!(b.image.is_none());
            }
            assert!(take(2, Action::Key("cmd+shift+a".into())).is_err());
            assert!(take(3, Action::Hover(Location::Element(2))).is_err());
        }

        for change in ["name", "pid", "id", "frame", "missing", "new image"] {
            let mut other = tree.clone();
            match change {
                "name" => other.name = "Other".into(),
                "pid" => other.pid += 1,
                "id" => other.window.id = Some(7),
                "frame" => other.window.frame = other.window.frame.offset(1., 0.),
                "missing" => other.window.id = None,
                _ => other.image = Some([400, 300]),
            }
            backend.bind(image.clone());
            backend.bind(other);
            assert!(
                backend.screen_point("Editor", 2, pixel).is_none(),
                "{change}"
            );
            assert!(take(2, Action::Key("cmd+shift+a".into())).is_err());
        }
        backend.bind(image);
        backend.bind(tree.clone());
        tree.id = 4;
        backend.bind(tree);
        assert!(take(3, Action::Hover(Location::Element(2))).is_err());
        backend.clear();
        assert!(take(2, Action::Hover(pixel)).is_err());
        assert!(take(4, Action::Hover(Location::Element(2))).is_err());
    }

    #[tokio::test]
    async fn mixed_or_out_of_bounds_batch_fails_before_dispatch() {
        let (computer, mut b) = fixture(false, true);
        let backend = Native::default();
        let request = |action| Request {
            app: "Editor".into(),
            snapshot_id: 1,
            action,
        };
        for action in [
            Action::Click(Location::Pixel([10, 10]), crate::MouseButton::Left, 1),
            Action::Drag(Location::Element(2), Location::Pixel([10, 10]), None),
            Action::Invoke(99, "Press".into()),
            Action::Key("control+not-a-real-key".into()),
        ] {
            backend.0.lock().unwrap().replace(b.clone());
            let batch = vec![
                request(Action::Click(
                    Location::Element(2),
                    crate::MouseButton::Left,
                    1,
                )),
                request(Action::Wait(5)),
                request(action),
            ];
            let error = backend.perform_batch(batch, None).await.err().unwrap();
            assert!(error.to_string().contains("step 3"));
            assert!(backend
                .screen_point("Editor", 1, Location::Element(2))
                .is_some());
        }
        b.image = Some([400, 300]);
        assert!(b
            .preflight(&Action::Hover(Location::Pixel([400, 0])))
            .is_err());
        assert!(b.preflight(&Action::SetValue(2, "hello".into())).is_err());
        assert!(b.preflight(&Action::Hover(Location::Pixel([0, 0]))).is_ok());
        assert!(computer.backend().events.lock().unwrap().is_empty());
    }

    #[test]
    fn live_lookup_requires_one_visible_exact_name_and_same_window() {
        let (c, b) = fixture(false, true);
        let mut state = c.state("Editor").unwrap().clone();
        let guard = BatchGuard::new(&b);
        let target = ControlTarget::Named("New".into());
        let find = |state: &AppState| lookup::find(&b, &guard, state, &target);
        state.elements[2].title = Some("New document".into());
        assert_eq!(find(&state).unwrap(), None);
        state.elements[2].title = Some("New".into());
        assert_eq!(find(&state).unwrap(), Some(2));
        state.elements[1].title = Some("New".into());
        assert!(find(&state).is_err());
        state.elements[1].states.insert(ElementStates::DISABLED);
        assert_eq!(find(&state).unwrap(), Some(2));
        state.elements[2].states.insert(ElementStates::OFFSCREEN);
        assert_eq!(find(&state).unwrap(), None);
        state.truncated = true;
        assert!(find(&state).is_err());
        state.truncated = false;
        state.app.pid = Some(8);
        assert!(find(&state).is_err());
        state.app.pid = Some(7);
        state.window.id = Some(9);
        assert!(find(&state).is_err());
    }

    #[test]
    fn named_click_can_find_a_late_title_only_when_the_whole_tree_fits() {
        let (original, b) = fixture(false, true);
        let (life, _rx) = tokio::sync::oneshot::channel();
        let guard = BatchGuard::new(&b);
        let title = "A late page title";
        let target = ControlTarget::Named(title.into());
        for (count, duplicate) in [(MAX_NODES + 4, false), (MAX_NODES + 4, true), (1201, false)] {
            let mut nodes = original.backend().nodes.clone();
            for i in nodes.len()..count {
                let mut row = nodes[2].clone();
                row.handle = i;
                if i == MAX_NODES + 1 || (duplicate && i == MAX_NODES + 2) {
                    row.data.title = Some(title.into());
                }
                nodes.push(row);
            }
            let mut c = Computer::with_backend(Fixture {
                nodes,
                ..Default::default()
            });
            assert!(
                c.get_app_state("pid:7", &window_options(&b))
                    .unwrap()
                    .truncated
            );
            let result = lookup::resolve(&mut c, &b, &guard, &target, 1500, &life, None);
            if count > 1200 || duplicate {
                assert!(result.is_err());
                assert!(c.backend().events.lock().unwrap().is_empty());
                continue;
            }
            let (fresh, i) = result.unwrap();
            assert_eq!(i, MAX_NODES + 1);
            let live = c
                .get_app_state("pid:7", &lookup::target_options(&fresh, true))
                .unwrap();
            assert_eq!(lookup::unique(live, title).unwrap(), Some(i));
            let at = Location::Element(i);
            let checked = fresh.checked(live, at).unwrap();
            c.click(
                "pid:7",
                checked,
                click_options(at, crate::MouseButton::Left, 1, false),
            )
            .unwrap();
            assert_eq!(
                *c.backend().events.lock().unwrap(),
                vec![Event::Action(i, "AXPress".into())]
            );
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn only_acknowledged_replacements_can_change_the_input_binding() {
        let (_, mut b) = fixture(false, true);
        b.image = Some([800, 600]);
        b.id = 11;
        let backend = Native::default();
        backend.bind(b.clone());
        b.id = 12;
        backend.0.lock().unwrap().proposed = Some(b.clone());
        assert!(backend.0.lock().unwrap().get(&b.name, 12).is_none());
        backend.discard_image(12);
        assert!(backend.0.lock().unwrap().get(&b.name, 11).is_some());
        b.id = 13;
        backend.0.lock().unwrap().proposed = Some(b.clone());
        backend.acknowledge_image(12);
        assert!(backend.0.lock().unwrap().get(&b.name, 11).is_some());
        backend.acknowledge_image(13);
        backend.discard_image(12);
        assert!(backend.0.lock().unwrap().get(&b.name, 13).is_some());
        assert!(backend.0.lock().unwrap().get(&b.name, 11).is_none());
    }

    #[test]
    fn ordinary_ax_text_field_is_an_editor_candidate() {
        let (c, mut b) = fixture(false, true);
        b.image = Some([800, 600]);
        b.elements.clear();
        let mut state = c.state("Editor").unwrap().clone();
        let mut guard = BatchGuard::new(&b);
        guard.record(
            &b,
            &Action::Click(Location::Pixel([60, 70]), crate::MouseButton::Left, 1),
        );
        state.focused = Some(2);
        let editor = &mut state.elements[2];
        editor
            .states
            .insert(ElementStates::EDITABLE | ElementStates::FOCUSED);
        editor.role = "text field".into();
        editor.platform_role = "AXTextField".into();
        assert!(guard.editor_matches(&b, &state, &state.elements[2]));
        assert_eq!(
            lookup::find(&b, &guard, &state, &ControlTarget::FocusedEditor).unwrap(),
            Some(2)
        );
    }

    #[test]
    fn editor_wait_requires_click_and_rejects_existing_sibling_or_sensitive_focus() {
        let (c, mut b) = fixture(false, true);
        let mut state = c.state("Editor").unwrap().clone();
        let mut guard = BatchGuard::new(&b);
        let find = |guard: &BatchGuard, state: &AppState| {
            lookup::find(&b, guard, state, &ControlTarget::FocusedEditor).unwrap()
        };
        state.elements[1].states.insert(ElementStates::EDITABLE);
        state.focused = Some(1);
        assert_eq!(find(&guard, &state), None);
        guard.record(
            &b,
            &Action::Click(Location::Element(2), crate::MouseButton::Left, 1),
        );
        assert_eq!(find(&guard, &state), Some(1)); // enclosing editor
        state.elements[2].parent = Some(0);
        b.elements[2].parent = Some(0);
        let find = |guard: &BatchGuard, state: &AppState| {
            lookup::find(&b, guard, state, &ControlTarget::FocusedEditor).unwrap()
        };
        assert_eq!(find(&guard, &state), None); // sibling
        state.elements[1].platform_role = "AXTextArea".into();
        assert_eq!(find(&guard, &state), Some(1));
        state.elements[1].platform_role = "AXSecureTextField".into();
        assert!(lookup::find(&b, &guard, &state, &ControlTarget::FocusedEditor).is_err());
    }

    #[test]
    fn named_menu_click_refreshes_image_binding_and_waits_for_a_new_editor() {
        let (original, mut b) = fixture(false, true);
        b.image = Some([400, 300]);
        let mut nodes = original.backend().nodes.clone();
        nodes[2].data.title = Some("New document".into());
        let mut c = Computer::with_backend(Fixture {
            nodes,
            ..Default::default()
        })
        .delivery(Delivery::FocusedBackground);
        let (life, _rx) = tokio::sync::oneshot::channel();
        let mut guard = BatchGuard::new(&b);
        let (fresh, i) = lookup::resolve(
            &mut c,
            &b,
            &guard,
            &ControlTarget::Named("New document".into()),
            1500,
            &life,
            None,
        )
        .unwrap();
        assert_eq!(fresh.image, None);
        let at = Location::Element(i);
        let mut state = c.state("pid:7").unwrap().clone();
        let target = fresh.checked(&state, at).unwrap();
        c.click(
            "pid:7",
            target,
            click_options(at, crate::MouseButton::Left, 1, false),
        )
        .unwrap();
        assert_eq!(
            *c.backend().events.lock().unwrap(),
            vec![Event::Action(2, "AXPress".into())]
        );
        guard.record(&fresh, &Action::Click(at, crate::MouseButton::Left, 1));
        let editor = &mut state.elements[1];
        editor.frame = Some(Rect::new(350., 350., 180., 80.));
        editor.platform_role = "AXTextArea".into();
        editor.states.insert(ElementStates::EDITABLE);
        state.focused = Some(1);
        let find = |state: &AppState| {
            lookup::find(&fresh, &guard, state, &ControlTarget::FocusedEditor).unwrap()
        };
        assert_eq!(find(&state), None);
        state.elements.pop();
        assert_eq!(find(&state), Some(1));
    }

    #[test]
    fn lookup_timeout_and_cancellation_do_not_dispatch() {
        let (mut c, b) = fixture(false, true);
        let guard = BatchGuard::new(&b);
        let (life, _rx) = tokio::sync::oneshot::channel();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut run = || {
            lookup::resolve(
                &mut c,
                &b,
                &guard,
                &ControlTarget::Named("Missing".into()),
                10,
                &life,
                Some(&cancel),
            )
            .err()
            .unwrap()
        };
        assert!(matches!(
            run().downcast_ref::<BatchFailure>(),
            Some(BatchFailure::LookupTimeout)
        ));
        cancel.store(true, Ordering::Release);
        let cancelled = run();
        assert!(cancelled.to_string().contains("cancelled"));
        assert!(!cancelled.is::<BatchFailure>());
        assert!(c.backend().events.lock().unwrap().is_empty());
    }

    #[test]
    fn changed_focus_after_click_does_not_authorize_typing_elsewhere() {
        let (computer, b) = fixture(false, true);
        let mut state = computer.state("Editor").unwrap().clone();
        let click = Action::Click(Location::Element(2), crate::MouseButton::Left, 1);
        let mut guard = BatchGuard::new(&b);
        assert!(guard.check_focus(&b, &state).is_err());
        guard.record(&b, &click);
        state.focused = Some(1);
        assert!(guard.check_focus(&b, &state).is_err());
        state.focused = Some(2);
        assert!(guard.check_focus(&b, &state).is_ok());
        guard.record(&b, &Action::Type("hello".into()));
        state.elements[2].identifier = Some("other".into());
        assert!(guard.check_focus(&b, &state).is_err());
        state.focused = None;
        assert!(guard.check_focus(&b, &state).is_err());
    }

    #[test]
    fn picker_can_focus_its_editor_but_not_a_sibling_or_replacement() {
        let (computer, mut b) = fixture(false, false);
        let mut state = computer.state("Editor").unwrap().clone();
        state.elements[1].platform_role = "AXComboBox".into();
        state.elements[1].role = "combo box".into();
        state.elements[1].frame = state.elements[2].frame;
        state.elements[1].identifier = Some("picker".into());
        state.elements[1].title = Some("Old option".into());
        state.elements[1]
            .actions
            .push(AxAction::new("AXPress", true));
        state.elements[2].states.insert(ElementStates::EDITABLE);
        b.elements = state.elements.iter().map(Identity::from).collect();
        let mut guard = BatchGuard::new(&b);
        let click = Action::Click(Location::Element(1), crate::MouseButton::Left, 1);
        let probe = Probe::new(&b, &state, &click);
        guard.record(&b, &click);
        assert!(guard.check_focus(&b, &state).is_err());
        state.focused = Some(2);
        state.elements[1].title = Some("New option".into());
        state.elements[1].states.insert(ElementStates::EXPANDED);
        assert!(guard.check_focus(&b, &state).is_ok());
        assert_eq!(probe.effect(&b, &state), Effect::Verified);
        // A new explicit click still requires a fresh observation of the title.
        assert!(b.checked(&state, Location::Element(1)).is_err());
        state.elements[2].parent = Some(0);
        assert!(guard.check_focus(&b, &state).is_err());
        state.elements[2].parent = Some(1);
        state.elements[1].identifier = Some("other".into());
        assert!(guard.check_focus(&b, &state).is_err());
        assert_eq!(probe.effect(&b, &state), Effect::Unverified);
    }

    #[test]
    fn dynamic_screenshot_revalidates_clicks_and_both_drag_endpoints() {
        let (computer, mut b) = fixture(false, true);
        b.image = Some([400, 300]);
        b.dynamic = true;
        let mut state = computer.state("Editor").unwrap().clone();
        let button = Location::Pixel([30, 35]);
        let blank = Location::Pixel([390, 285]);
        let click = |at| Action::Click(at, crate::MouseButton::Left, 1);
        let mut guard = BatchGuard::new(&b);
        assert!(guard.check(&b, &state, &click(button)).is_ok());
        assert!(guard.check(&b, &state, &click(blank)).is_err());
        for (from, to) in [(blank, button), (button, blank)] {
            assert!(guard
                .check(&b, &state, &Action::Drag(from, to, None))
                .is_err());
        }
        let scroll = Action::Scroll(blank, crate::ScrollDir::Down, ScrollAmount::Pages(1.));
        assert!(guard.check(&b, &state, &scroll).is_ok());
        assert!(!guard.mutated);
        state.elements[2].title = Some("unrelated".into());
        assert!(guard.check(&b, &state, &click(button)).is_err());
        state.elements.clear();
        b.elements.clear();
        assert!(guard.check(&b, &state, &click(blank)).is_err());
        b.dynamic = false;
        assert!(guard.check(&b, &state, &click(blank)).is_ok());
    }

    #[test]
    fn screenshot_rejects_replaced_controls_and_unbound_points_after_mutation() {
        let (computer, mut b) = fixture(false, true);
        b.image = Some([400, 300]);
        let mut state = computer.state("Editor").unwrap().clone();
        let button = Location::Pixel([30, 35]);
        let blank = Location::Pixel([390, 285]);
        assert!(b.check_pixel(&state, blank, false).is_ok());
        assert!(b.check_pixel(&state, blank, true).is_err());
        assert!(b.check_pixel(&state, button, true).is_ok());
        state.elements[2].title = Some("different".into());
        assert!(b.check_pixel(&state, button, true).is_err());
        assert!(b.check_pixel(&state, button, false).is_err());
    }

    #[test]
    fn click_requires_a_target_state_change_for_verified_effect() {
        let (computer, b) = fixture(false, true);
        let before = computer.state("Editor").unwrap();
        let mut after = before.clone();
        let click = Action::Click(Location::Element(2), crate::MouseButton::Left, 1);
        let probe = Probe::new(&b, before, &click);
        after.elements[1].states.insert(ElementStates::CHECKED);
        after.focused = Some(2);
        assert!(!matches!(probe.effect(&b, &after), Effect::Verified));
        after.elements[2].states.insert(ElementStates::CHECKED);
        assert!(matches!(probe.effect(&b, &after), Effect::Verified));
        after.elements[2].identifier = Some("other".into());
        assert!(matches!(probe.effect(&b, &after), Effect::Unverified));
    }

    #[test]
    fn text_evidence_requires_a_matching_target_and_observed_value() {
        let (computer, b) = fixture(false, false);
        let mut before = computer.state("Editor").unwrap().clone();
        before.focused = Some(2);
        before.elements[2].value = Some("old".into());
        let mut after = before.clone();
        let typed = Probe::new(&b, &before, &Action::Type("new".into()));
        let value = Probe::new(&b, &before, &Action::SetValue(2, "new".into()));
        let selection = Probe::new(&b, &before, &Action::SelectText(2, "new".into()));
        assert!(matches!(typed.effect(&b, &after), Effect::Unchanged));
        after.elements[2].value = Some("oldnew".into());
        assert!(matches!(typed.effect(&b, &after), Effect::Verified));
        assert!(!matches!(value.effect(&b, &after), Effect::Verified));
        after.elements[2].value = Some("different new document".into());
        assert_eq!(typed.effect(&b, &after), Effect::Unverified);
        before.elements[2].value = None;
        let unreadable = Probe::new(&b, &before, &Action::Type("new".into()));
        assert_eq!(unreadable.effect(&b, &after), Effect::Unverified);
        after.elements[2].value = Some("new".into());
        assert!(matches!(value.effect(&b, &after), Effect::Verified));
        after.selected_text = Some("new".into());
        assert!(matches!(selection.effect(&b, &after), Effect::Verified));
        after.focused = Some(1);
        assert!(matches!(selection.effect(&b, &after), Effect::Unverified));
    }

    #[test]
    fn scroll_evidence_tracks_identified_content_inside_the_same_viewport() {
        let (computer, mut b) = fixture(false, false);
        let mut before = computer.state("Editor").unwrap().clone();
        before.elements[2].identifier = Some("item".into());
        b.elements[2] = Identity::from(&before.elements[2]);
        let scroll = Action::Scroll(
            Location::Element(2),
            crate::ScrollDir::Down,
            ScrollAmount::Steps(1),
        );
        let probe = Probe::new(&b, &before, &scroll);
        assert!(matches!(probe.effect(&b, &before), Effect::Unchanged));
        let mut after = before.clone();
        after.elements[2].frame = Some(Rect::new(120., 270., 80., 20.));
        assert!(!matches!(probe.effect(&b, &after), Effect::Verified));
        after.elements[2].frame = Some(Rect::new(120., 250., 80., 20.));
        assert!(matches!(probe.effect(&b, &after), Effect::Verified));
        after.elements[2].identifier = Some("different".into());
        assert!(matches!(probe.effect(&b, &after), Effect::Unverified));
    }

    #[test]
    fn wayland_wheel_uses_visible_scroll_area_and_fractional_pages() {
        let (computer, _) = fixture(false, false);
        let state = computer.state("Editor").unwrap();
        let steps = |pages| {
            wayland_page_steps(state, Point::new(160., 270.), crate::ScrollDir::Down, pages)
        };
        assert_eq!(steps(1.).unwrap(), 5);
        assert_eq!(steps(0.5).unwrap(), 3);
        assert!(steps(0.).is_err());
    }

    #[test]
    fn dropped_request_cancels_between_page_actions() {
        let (mut computer, _) = fixture(true, false);
        let events = computer.backend().events.clone();
        let (lifetime, guard) = tokio::sync::oneshot::channel::<()>();
        let guard = Mutex::new(Some(guard));
        let result = scroll_pages(
            &mut computer,
            "Editor",
            ClickTarget::Element(1),
            ScrollDirection::Down,
            12.,
            || {
                if !events.lock().unwrap().is_empty() {
                    guard.lock().unwrap().take();
                }
                lifetime.is_closed()
            },
        );
        let error = classify_action_error(result.unwrap_err());
        assert!(matches!(
            error.downcast_ref::<BatchFailure>(),
            Some(BatchFailure::ActionFailed(_))
        ));
        assert_eq!(
            *events.lock().unwrap(),
            vec![Event::Action(1, "AXScrollDownByPage".into())]
        );
    }

    #[test]
    fn a_failed_page_after_an_accepted_page_is_not_a_preflight_refusal() {
        for accepted in [0, 1] {
            let (mut computer, _) = fixture(true, false);
            let events = computer.backend().events.clone();
            let fail = computer.backend().fail_action.clone();
            let err = scroll_pages(
                &mut computer,
                "Editor",
                ClickTarget::Element(1),
                ScrollDirection::Down,
                2.,
                || {
                    fail.store(events.lock().unwrap().len() == accepted, Ordering::Relaxed);
                    false
                },
            )
            .unwrap_err();
            assert_eq!(events.lock().unwrap().len(), accepted + 1);
            assert_eq!(
                matches!(
                    err.downcast_ref::<computer_use::Error>(),
                    Some(computer_use::Error::ActionFailed(_))
                ),
                accepted > 0
            );
        }
    }

    #[test]
    fn scroll_uses_containing_viewport_instead_of_text_height() {
        let (mut computer, binding) = fixture(false, false);
        let state = computer.state("Editor").unwrap();
        let point = Point::new(160., 270.);
        let target = binding
            .scroll_target(state, Location::Element(2), ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(
            target,
            ClickTarget::Screen {
                x: point.x,
                y: point.y
            }
        );
        computer
            .scroll_at("Editor", target, ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(
            *computer.backend().events.lock().unwrap(),
            vec![Event::Scroll(point, 0., 320.)]
        );
    }

    #[test]
    fn scroll_prefers_the_targets_own_page_action_and_preserves_fractions() {
        let (mut computer, binding) = fixture(true, false);
        let state = computer.state("Editor").unwrap();
        let target = binding
            .scroll_target(state, Location::Element(2), ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(target, ClickTarget::Element(1));
        computer
            .scroll_at("Editor", target, ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(
            *computer.backend().events.lock().unwrap(),
            vec![Event::Action(1, "AXScrollDownByPage".into())]
        );
        let state = computer.state("Editor").unwrap();
        let target = binding
            .scroll_target(state, Location::Element(2), ScrollDirection::Down, 0.5)
            .unwrap();
        assert_eq!(target, ClickTarget::Screen { x: 160., y: 270. });
    }

    #[test]
    fn pointer_fallback_requires_a_fresh_visible_element() {
        let (computer, binding) = fixture(false, false);
        let mut state = computer.state("Editor").unwrap().clone();
        assert!(binding.element_needs_pointer(&state, 2).unwrap());
        state.elements[2].states.insert(ElementStates::OFFSCREEN);
        assert!(binding.element_needs_pointer(&state, 2).is_err());
        state.elements[2].states = ElementStates::DISABLED;
        assert!(binding.element_needs_pointer(&state, 2).is_err());
        state.elements[2].states = ElementStates::empty();
        state.elements[2].frame = Some(Rect::new(2000., 2000., 20., 20.));
        assert!(binding.element_needs_pointer(&state, 2).is_err());

        let (computer, binding) = fixture(false, true);
        assert!(!binding
            .element_needs_pointer(computer.state("Editor").unwrap(), 2)
            .unwrap());
    }

    #[test]
    fn click_dispatches_exactly_one_accessibility_or_background_action() {
        for (primary, expected) in [
            (true, Event::Action(2, "AXPress".into())),
            (
                false,
                Event::Click(
                    Point::new(160., 270.),
                    MouseButton::Left,
                    1,
                    Delivery::FocusedBackground,
                ),
            ),
        ] {
            let (mut computer, binding) = fixture(false, primary);
            let state = computer.state("Editor").unwrap();
            let at = Location::Element(2);
            let needs_pointer = binding.element_needs_pointer(state, 2).unwrap();
            let target = binding.checked(state, at).unwrap();
            let opts = click_options(at, crate::MouseButton::Left, 1, needs_pointer);
            computer.click("Editor", target, opts).unwrap();
            assert_eq!(*computer.backend().events.lock().unwrap(), vec![expected]);
        }
    }

    #[test]
    fn failed_accessibility_click_never_retries_as_pointer_input() {
        let (mut computer, binding) = fixture(false, true);
        computer
            .backend()
            .fail_action
            .store(true, Ordering::Relaxed);
        let state = computer.state("Editor").unwrap();
        let at = Location::Element(2);
        let target = binding.checked(state, at).unwrap();
        let needs_pointer = binding.element_needs_pointer(state, 2).unwrap();
        let opts = click_options(at, crate::MouseButton::Left, 1, needs_pointer);
        assert!(computer.click("Editor", target, opts).is_err());
        assert_eq!(
            *computer.backend().events.lock().unwrap(),
            vec![Event::Action(2, "AXPress".into())]
        );
    }

    #[test]
    fn inner_scroll_area_is_not_skipped_for_an_outer_page_action() {
        let (computer, mut binding) = fixture(true, false);
        let mut state = computer.state("Editor").unwrap().clone();
        // The original scroller is now nested inside a scrollable root.
        state.elements[0]
            .actions
            .push(AxAction::new("AXScrollDownByPage", false));
        state.elements[1].actions.clear();
        binding.elements = state.elements.iter().map(Identity::from).collect();
        let target = binding
            .scroll_target(&state, Location::Element(2), ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(target, ClickTarget::Screen { x: 160., y: 270. });
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn session_87_scroll_from_a_visual_chrome_window() -> Result<()> {
        let (_, mut b) = fixture(false, false);
        b.name = "Google Chrome".into();
        b.window = WindowInfo::new(
            Some(89),
            Some("Inbox".into()),
            Rect::new(0., 25., 1710., 1012.),
        );
        b.image = Some([1072, 634]);
        b.elements.clear();
        let mut c = Computer::with_backend(Fixture {
            visual: Some(b.window.clone()),
            ..Default::default()
        })
        .delivery(Delivery::Background);
        let app = "pid:7";
        let at = Location::Pixel([600, 400]);
        let mut action = Action::Scroll(at, crate::ScrollDir::Down, ScrollAmount::Pages(0.7));
        b.preflight(&action)?;
        let mut guard = BatchGuard::new(&b);
        let state = c.get_app_state(app, &window_options(&b).include_tree(false))?;
        b.check_window(state, guard.mutated)?;
        guard.check(&b, state, &action)?;
        b.adjust_visual_pages(state, &mut action, |_, _, _, _| None)?;
        assert!(matches!(
            action,
            Action::Scroll(_, _, ScrollAmount::Pages(0.7))
        ));
        let target = b.scroll_target(state, at, ScrollDirection::Down, 0.7)?;
        assert_eq!(
            scroll_pages(&mut c, app, target, ScrollDirection::Down, 0.7, || false)?,
            "wheel"
        );
        let point = Point::new(600. * 1710. / 1072., 25. + 400. * 1012. / 634.);
        assert_eq!(
            *c.backend().events.lock().unwrap(),
            [Event::Scroll(point, 0., 1012. * 0.8 * 0.7)]
        );
        // A nested list is shorter and narrower than the captured window.
        // Keep the wheel at the original point, including on scaled displays.
        for (dir, direction, expected) in [
            (crate::ScrollDir::Down, ScrollDirection::Down, (0., 168.)),
            (crate::ScrollDir::Left, ScrollDirection::Left, (-280., 0.)),
        ] {
            let mut action = Action::Scroll(at, dir, ScrollAmount::Pages(0.7));
            let state = c.state(app).unwrap();
            b.adjust_visual_pages(state, &mut action, |pid, window, p, axis| {
                assert_eq!((pid, window.id, p, axis), (7, Some(89), point, dir));
                Some(Rect::new(800., 500., 500., 300.))
            })?;
            let Action::Scroll(_, _, ScrollAmount::Pages(pages)) = action else {
                unreachable!()
            };
            scroll_pages(&mut c, app, target, direction, pages, || false)?;
            let events = c.backend().events.lock().unwrap();
            let Some(Event::Scroll(p, dx, dy)) = events.last() else {
                unreachable!()
            };
            assert_eq!(*p, point);
            assert!((dx - expected.0).abs() < 1e-6 && (dy - expected.1).abs() < 1e-6);
        }
        let mut steps = Action::Scroll(at, crate::ScrollDir::Down, ScrollAmount::Steps(2));
        b.adjust_visual_pages(
            c.state(app).unwrap(),
            &mut steps,
            |_, _, _, _| unreachable!(),
        )?;
        Ok(())
    }

    #[test]
    fn stale_window_errors_distinguish_what_changed_without_echoing_titles() {
        let (c, mut b) = fixture(false, false);
        let mut state = c.state("Editor").unwrap().clone();
        b.window.title = Some("Captured tab".into());
        state.window.title = Some("Private tab".into());
        let denied = |state: &AppState, reason: &str| {
            let message = b.check_window(state, false).unwrap_err().to_string();
            assert!(message.contains("stale_target") && message.contains(reason));
            assert!(!message.contains("Private") && !message.contains("Captured"));
        };
        denied(&state, "title");
        b.check_window(&state, true).unwrap();
        state.window.frame = state.window.frame.offset(1., 0.);
        denied(&state, "moved");
        assert!(b.check_window(&state, true).is_err());
        state.window.id = Some(89);
        denied(&state, "window ID");
        state.app.pid = Some(17);
        denied(&state, "application");
    }

    #[test]
    fn pixel_scroll_uses_screenshot_scale_and_area() {
        let (mut computer, mut binding) = fixture(false, false);
        binding.image = Some([400, 300]);
        let state = computer.state("Editor").unwrap();
        let target = binding
            .scroll_target(state, Location::Pixel([200, 50]), ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(target, ClickTarget::Screen { x: 500., y: 300. });
        computer
            .scroll_at("Editor", target, ScrollDirection::Down, 1.)
            .unwrap();
        assert_eq!(
            *computer.backend().events.lock().unwrap(),
            vec![Event::Scroll(Point::new(500., 300.), 0., 320.)]
        );
    }

    #[test]
    fn step_scroll_delivers_exact_wheel_delta_without_page_rounding() {
        let (computer, binding) = fixture(true, false);
        let state = computer.state("Editor").unwrap();
        let point = binding.visible_element_point(state, 2).unwrap();
        let (dx, dy) = crate::input::scroll_delta(crate::ScrollDir::Down, 12);
        let target = InputTarget {
            app: &state.app,
            window: Some(&binding.window),
            delivery: Delivery::FocusedBackground,
        };
        computer.backend().scroll(target, point, dx, dy).unwrap();
        let expected_y = if cfg!(target_os = "linux") {
            768.
        } else {
            720.
        };
        assert_eq!(
            *computer.backend().events.lock().unwrap(),
            vec![Event::Scroll(point, 0., expected_y)]
        );
    }
}
