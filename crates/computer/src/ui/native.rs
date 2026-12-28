use super::*;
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

fn target(apps: &[AppInfo], name: &str) -> Result<u32> {
    // The crate also accepts window-title substrings. Only capture the exact
    // running application named on the approval card.
    let mut matches = apps.iter().filter(|a| a.is_running && a.name == name);
    let Some(app) = matches.next() else {
        bail!("{name} is not running")
    };
    if matches.next().is_some() {
        bail!("multiple running applications named {name}");
    }
    app.pid
        .ok_or_else(|| anyhow::anyhow!("no process ID available for {name}"))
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

// Keep only the latest binding in this parent session. Re-capture before
// dispatch rather than replaying stale OS handles or retaining text values.
#[derive(Default)]
pub(super) struct Native(Mutex<Option<Binding>>);

#[derive(Clone)]
struct Binding {
    id: u64,
    name: String,
    pid: u32,
    window: WindowInfo,
    active: bool,
    elements: Vec<Identity>,
    focused: Option<usize>,
    image: Option<[u32; 2]>,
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
            anyhow::ensure!(!stopped(), "scroll cancelled after {delivered} pages");
            c.scroll_at(app, target, direction, 1.)?;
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
        "missing or stale application target; take a fresh ui_snapshot or app screenshot"
    )
}

fn capture(
    computer: &mut Computer<Platform>,
    name: &str,
    id: Option<u64>,
    image: bool,
) -> Result<Binding> {
    let pid = target(&computer.list_apps()?, name)?;
    let mut opts = options()
        .include_screenshot(image)
        // A square image must also fit the host's pixel budget.
        .max_screenshot_dimension(Some(crate::MAX_PIXELS.isqrt() as u32));
    if let Some(id) = id {
        opts = opts.window(WindowSelector::Id(id));
    }
    // Resolve Chromium's AX content before either kind of binding. Enabling
    // it on first click would change the tree under the captured coordinates.
    #[cfg(target_os = "macos")]
    let enabled = crate::appkit::is_chromium_browser(name)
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
    let state = computer.state(&app).ok_or_else(stale)?;
    if state.app.name != name
        || state.app.pid != Some(pid)
        || (id.is_some() && state.window.id != id)
    {
        return Err(stale());
    }
    Ok(Binding {
        id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        pid,
        name: name.to_owned(),
        window: state.window.clone(),
        active: state.app.is_active,
        focused: state.focused,
        elements: state.elements.iter().map(Identity::from).collect(),
        image: state.screenshot.as_ref().map(|s| [s.width(), s.height()]),
    })
}

impl Native {
    fn take(&self, app: &str, id: u64) -> Result<Binding> {
        self.0
            .lock()
            .unwrap()
            .take_if(|b| b.matches(app, id))
            .ok_or_else(stale)
    }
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
        #[cfg(not(target_os = "macos"))]
        use computer_use::Backend;
        let name = app.to_owned();
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let c = computer()?;
            let apps = c.list_apps()?;
            let mut exact = apps.iter().filter(|a| a.name == name);
            let app = exact
                .next()
                .ok_or_else(|| anyhow::anyhow!("no installed app named {name:?}"))?;
            if exact.next().is_some() {
                bail!("ambiguous application name {name:?}")
            }
            if app.is_running {
                bail!("{name} is already running")
            }
            if lifetime.is_closed() {
                bail!("launch cancelled")
            }
            #[cfg(not(target_os = "macos"))]
            c.backend().launch_app(app)?;
            // The crate's macOS launch loop polls AXFocusedApplication for
            // up to ten seconds. Keep that wait off the UI thread.
            #[cfg(target_os = "macos")]
            {
                let path = app
                    .path
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("missing app bundle"))?;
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

    async fn snapshot_window(&self, app: &str, window: Option<u64>) -> Result<UiSnapshot> {
        let name = app.to_owned();
        let (binding, tree) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut c = computer()?;
            #[cfg(target_os = "macos")]
            let browser = crate::appkit::is_chromium_browser(&name);
            let b = capture(&mut c, &name, window, false)?;
            let state = c.state(&format!("pid:{}", b.pid)).ok_or_else(stale)?;
            #[cfg_attr(not(target_os="macos"),allow(unused_mut))]
            let mut notes = Vec::new();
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
        self.0.lock().unwrap().replace(binding);
        Ok(tree)
    }

    async fn screenshot(&self, app: &str, window: Option<u64>) -> Result<WindowImage> {
        let name = app.to_owned();
        let (b, image) = tokio::task::spawn_blocking(move || -> Result<_> {
            let mut c = computer()?;
            let b = capture(&mut c, &name, window, true)?;
            let state = c.state(&format!("pid:{}", b.pid)).ok_or_else(stale)?;
            let shot = state.screenshot.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "window capture unavailable: {}. Use screenshot without app for desktop pixels",
                    state.notes.join(" ")
                )
            })?;
            let image = WindowImage {
                snapshot_id: b.id,
                png: shot.png().to_vec(),
                size: [shot.width(), shot.height()],
            };
            Ok((b, image))
        })
        .await??;
        self.0.lock().unwrap().replace(b);
        Ok(image)
    }

    fn screen_point(&self, app: &str, id: u64, at: Location) -> Option<ScreenPoint> {
        let slot = self.0.lock().ok()?;
        let binding = slot.as_ref().filter(|b| b.matches(app, id))?;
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

    fn clear(&self) {
        self.0.lock().unwrap().take();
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

    async fn perform_batch(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<BatchResult> {
        self.run_batch(requests, cancel, None).await
    }
    async fn perform_with_feedback(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: BatchFeedback,
    ) -> Result<BatchResult> {
        self.run_batch(requests, cancel, Some(progress)).await
    }
}

impl Native {
    async fn run_batch(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: Option<BatchFeedback>,
    ) -> Result<BatchResult> {
        let Some(first) = requests.first() else {
            return Ok(BatchResult {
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
        let b = Arc::new(self.take(&first.app, first.snapshot_id)?);
        for (idx, request) in requests.iter().enumerate() {
            b.preflight(&request.action).map_err(|err| {
                let step = progress
                    .as_ref()
                    .map_or(idx, |p| p.ends.partition_point(|&end| end <= idx));
                anyhow::anyhow!("step {}: {err}; no actions dispatched", step + 1)
            })?;
        }
        let window_id = b.window.id;
        let runtime = tokio::runtime::Handle::current();
        // Losing the caller while resolving the target must not deliver input.
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let lifetime = Arc::new(lifetime);
            #[cfg(target_os = "macos")]
            let mut c = {
                let focus = progress
                    .as_ref()
                    .and_then(|p| p.sink.background_focus())
                    .unwrap_or_default();
                Some(
                    Computer::with_backend(Platform::with_focus(
                        focus,
                        cancel.clone(),
                        lifetime.clone(),
                    ))
                    .delivery(computer_use::Delivery::FocusedBackground),
                )
            };
            #[cfg(not(target_os = "macos"))]
            let mut c = Some(computer()?);
            let app = format!("pid:{}", b.pid);
            let total = requests.len();
            let mut report = BatchResult {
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
                            report.error = Some(e.to_string());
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
                let outcome = if let Action::Wait(ms) = request.action {
                    sleep_blocking(ms, &lifetime, cancel.as_ref(), "wait").map(|()| {
                        ActionEvidence {
                            delivery: "wait",
                            effect: Effect::Verified,
                        }
                    })
                } else {
                    run_app_action(
                        c.take().unwrap(),
                        b.clone(),
                        app.clone(),
                        request.action,
                        &mut guard,
                        lifetime.clone(),
                        cancel.clone(),
                    )
                    .map(|(mut worker, probe, delivery)| {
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
                        c = Some(worker);
                        ActionEvidence { delivery, effect }
                    })
                };
                finish(outcome.is_ok());
                match outcome {
                    Ok(evidence) => {
                        report.completed += 1;
                        report.evidence.push(evidence);
                    }
                    Err(err) => {
                        report.error = Some(err.to_string());
                        return Ok(report);
                    }
                }
            }
            Ok(report)
        })
        .await?
    }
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
        if more {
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
            || live.app.name != b.name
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

fn run_app_action(
    mut c: Computer<Platform>,
    b: Arc<Binding>,
    app: String,
    action: Action,
    guard: &mut BatchGuard,
    lifetime: Arc<tokio::sync::oneshot::Sender<()>>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(Computer<Platform>, Probe, &'static str)> {
    #[cfg(not(target_os = "macos"))]
    if matches!(
        action,
        Action::Type(..) | Action::Key(..) | Action::Hover(..) | Action::Drag(..)
    ) {
        verify_active(&mut c, b.pid, &b.window)?;
    }
    #[cfg(target_os = "macos")]
    let focus = c.backend().focus.clone();
    let opts = window_options(&b);
    // Focus can move asynchronously after a click. Only re-read state, never
    // re-issue the preceding action, and never wait through a window switch.
    let mut delays = [40, 80].into_iter();
    loop {
        let state = c.get_app_state(&app, &opts)?;
        if state.app.name != b.name
            || state.app.pid != Some(b.pid)
            || !same_window(&state.window, &b.window, guard.mutated)
            || lifetime.is_closed()
            || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
        {
            return Err(stale());
        }
        match guard.check(&b, state, &action) {
            Ok(()) => break,
            Err(err) if guard.mutated && matches!(action, Action::Type(_) | Action::Key(_)) => {
                let Some(delay) = delays.next() else {
                    return Err(err);
                };
                sleep_blocking(delay, &lifetime, cancel.as_ref(), "focus")?;
            }
            Err(err) => return Err(err),
        }
    }
    guard.record(&b, &action);
    let state = c.state(&app).ok_or_else(stale)?;
    let probe = Probe::new(&b, state, &action);
    let b_window = state.window.clone();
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
        {
            focus.before_press(&state.app, &b_window)?;
        }
    }
    // Resolve the click on the worker, before queuing any pointer event.
    // AXPress and a simulated click are mutually exclusive, even on error.
    #[cfg(target_os = "macos")]
    if let Action::Click(at @ Location::Pixel(_), crate::MouseButton::Left, 1) = action {
        if b.pid != std::process::id() {
            use computer_use::Backend;
            let info = state.app.clone();
            let point = b.point(at).ok_or_else(stale)?;
            if let Some(control) =
                crate::appkit::resolve_press(c.backend(), &info, &b_window, point)?
            {
                focus.before_press(&info, &b_window)?;
                if lifetime.is_closed()
                    || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
                {
                    bail!("desktop control stopped");
                }
                tracing::debug!(pid = b.pid, "window click via AXPress");
                c.backend().perform_action(&control, "AXPress")?;
                return Ok((c, probe, "accessibility"));
            }
            crate::macos::input_access()?;
            tracing::debug!(pid = b.pid, "window click via synthetic focus");
        }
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
            Action::Wait(..) => unreachable!(),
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
                        crate::appkit::hover(&state.app, &b_window, point)?;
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
                            delivery: Delivery::FocusedBackground,
                        };
                        crate::appkit::drag(&focus, target, start, end, duration_ms, || {
                            lifetime.is_closed()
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
                Action::Wait(_) => unreachable!("Wait handled before dispatch"),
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
        elements: vec![],
        image: Some([400, 300]),
    });
    assert!(backend.take("Other", 10).is_err());
    assert!(backend.take("Editor", 11).is_err());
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
    assert!(backend.take("Editor", 10).is_ok());
    assert!(backend.take("Editor", 10).is_err());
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
mod targeting_tests {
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

    struct Fixture {
        nodes: Vec<RawNode<usize>>,
        events: Arc<Mutex<Vec<Event>>>,
        fail_action: std::sync::atomic::AtomicBool,
    }

    impl Backend for Fixture {
        type Handle = usize;

        fn list_apps(&self) -> computer_use::Result<Vec<AppInfo>> {
            Ok(vec![AppInfo::new("Editor").with_pid(7)])
        }

        fn capture(
            &self,
            _: &AppInfo,
            req: &CaptureRequest,
        ) -> computer_use::Result<Capture<usize>> {
            let mut capture = Capture::new(WindowInfo::new(
                Some(4),
                None,
                Rect::new(100., 200., 800., 600.),
            ));
            if req.include_tree {
                capture.nodes = self.nodes.clone();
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

    fn fixture(page_action: bool, primary_action: bool) -> (Computer<Fixture>, Binding) {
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
            events: Arc::new(Mutex::new(Vec::new())),
            fail_action: std::sync::atomic::AtomicBool::new(false),
        })
        .delivery(Delivery::FocusedBackground);
        let state = computer.get_app_state("Editor", &options()).unwrap();
        let binding = Binding {
            id: 1,
            name: "Editor".into(),
            pid: 7,
            window: state.window.clone(),
            active: false,
            elements: state.elements.iter().map(Identity::from).collect(),
            focused: None,
            image: None,
        };
        (computer, binding)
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
        assert!(result.is_err());
        assert_eq!(
            *events.lock().unwrap(),
            vec![Event::Action(1, "AXScrollDownByPage".into())]
        );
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
