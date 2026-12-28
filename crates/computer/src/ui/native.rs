use super::*;
use computer_use::{AppInfo, CaptureOptions, Computer};
use std::sync::atomic::{AtomicU64, Ordering};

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

// FocusedBackground consults AXFocusedApplication for window clicks
// as well as keyboard input. That can re-enter Husk's foreground WebView.
#[cfg(target_os = "macos")]
fn requires_appkit(pid: u32, action: &Action) -> bool {
    pid == std::process::id()
        || matches!(
            action,
            Action::Type(_)
                | Action::Key(_)
                | Action::Click(Location::Pixel(_), crate::MouseButton::Left, _)
        )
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
        .include_tree(!image)
        .include_screenshot(image)
        // A square image must also fit the host's pixel budget.
        .max_screenshot_dimension(Some(crate::MAX_PIXELS.isqrt() as u32));
    if let Some(id) = id {
        opts = opts.window(WindowSelector::Id(id));
    }
    let state = computer.get_app_state(&format!("pid:{pid}"), &opts)?;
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
            #[cfg(target_os = "macos")]
            let flipped = if browser {
                let pid = target(&c.list_apps()?, &name)?;
                let changed = crate::appkit::ensure_chromium_accessibility(pid);
                if changed {
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                changed
            } else {
                false
            };
            let mut b = capture(&mut c, &name, window, false)?;
            #[cfg(target_os = "macos")]
            if browser
                && flipped
                && !c
                    .state(&format!("pid:{}", b.pid))
                    .is_some_and(|s| s.elements.iter().any(|e| e.platform_role == "AXWebArea"))
            {
                std::thread::sleep(std::time::Duration::from_millis(300));
                b = capture(&mut c, &name, window, false)?;
            }
            let state = c.state(&format!("pid:{}", b.pid)).ok_or_else(stale)?;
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
        let Some(first) = requests.first() else {
            return Ok(BatchResult {
                completed: 0,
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
        let b = Arc::new(self.take(&first.app, first.snapshot_id)?);
        let window_id = b.window.id;
        // Losing the caller while resolving the target must not deliver input.
        let (lifetime, guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let _guard = guard;
            let mut c = Some(computer()?);
            let app = format!("pid:{}", b.pid);
            let total = requests.len();
            let mut completed = 0usize;
            let mut mutated = false;
            for (idx, request) in requests.into_iter().enumerate() {
                if let Action::Wait(ms) = request.action {
                    if let Err(err) = sleep_blocking(ms, &lifetime, cancel.as_ref(), "wait") {
                        return Ok(BatchResult {
                            completed,
                            window_id,
                            error: Some(err.to_string()),
                        });
                    }
                    completed += 1;
                    continue;
                }
                let action = request.action;
                let settle_after = match action {
                    Action::Click(..) | Action::Drag(..) | Action::Invoke(..) | Action::Key(..) => {
                        Some(120u64)
                    }
                    Action::Type(..) | Action::Scroll(..) | Action::SetValue(..) => Some(40u64),
                    Action::Hover(..) | Action::SelectText(..) | Action::Wait(..) => None,
                };
                let (next_c, outcome) = match run_app_action(
                    c.take().unwrap(),
                    b.clone(),
                    app.clone(),
                    action,
                    mutated,
                    lifetime.is_closed(),
                    cancel.clone(),
                ) {
                    Ok(pair) => pair,
                    Err(err) => {
                        return Ok(BatchResult {
                            completed,
                            window_id,
                            error: Some(err.to_string()),
                        });
                    }
                };
                c = Some(next_c);
                if let Err(err) = outcome {
                    return Ok(BatchResult {
                        completed,
                        window_id,
                        error: Some(err.to_string()),
                    });
                }
                mutated = true;
                completed += 1;
                if idx + 1 < total {
                    if let Some(ms) = settle_after {
                        if let Err(err) = sleep_blocking(ms, &lifetime, cancel.as_ref(), "settle")
                        {
                            return Ok(BatchResult {
                                completed,
                                window_id,
                                error: Some(err.to_string()),
                            });
                        }
                    }
                }
            }
            Ok(BatchResult {
                completed,
                window_id,
                error: None,
            })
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

fn run_app_action(
    mut c: Computer<Platform>,
    b: Arc<Binding>,
    app: String,
    action: Action,
    after_mutation: bool,
    caller_closed: bool,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
) -> Result<(Computer<Platform>, Result<()>)> {
    // Pixel scrolling also needs the tree: the wheel distance is based
    // on the scroll area under the point, not just the window size.
    let mut opts = options()
        .include_tree(b.image.is_none() || matches!(action, Action::Scroll(..)));
    if let Some(id) = b.window.id {
        opts = opts.window(WindowSelector::Id(id));
    }
    let state = match c.get_app_state(&app, &opts) {
        Ok(state) => state,
        Err(err) => return Ok((c, Err(err.into()))),
    };
    if state.app.name != b.name
        || state.app.pid != Some(b.pid)
        || !same_window(&state.window, &b.window, after_mutation)
        || caller_closed
        || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire))
    {
        return Ok((c, Err(stale())));
    }
    let check = |at| b.checked(state, at);
    // Standalone Type/Key must match the captured focused element. Inside a
    // batch after an earlier click/action, focus may legitimately have moved
    // within the same validated window of the same PID.
    if !after_mutation && matches!(action, Action::Type(_) | Action::Key(_)) {
        if b.focused != state.focused {
            return Ok((c, Err(stale())));
        }
        if let Some(i) = b.focused {
            if let Err(err) = check(Location::Element(i)) {
                return Ok((c, Err(err)));
            }
        }
    }
    #[cfg(target_os = "macos")]
    let element_needs_pointer =
        if let Action::Click(Location::Element(index), crate::MouseButton::Left, 1) = action {
            let needs_pointer = match b.element_needs_pointer(state, index) {
                Ok(v) => v,
                Err(err) => return Ok((c, Err(err))),
            };
            if needs_pointer {
                if let Err(err) = crate::macos::input_access() {
                    return Ok((c, Err(err)));
                }
            }
            needs_pointer
        } else {
            false
        };
    // Resolve the click on the worker, before queuing any pointer event.
    // AXPress and a simulated click are mutually exclusive, even on error.
    #[cfg(target_os = "macos")]
    if let Action::Click(at @ Location::Pixel(_), crate::MouseButton::Left, 1) = action {
        if !state.app.is_active && b.pid != std::process::id() {
            use computer_use::Backend;
            let info = state.app.clone();
            let point = match b.point(at).ok_or_else(stale) {
                Ok(p) => p,
                Err(err) => return Ok((c, Err(err))),
            };
            match crate::appkit::resolve_press(c.backend(), &info, &b.window, point) {
                Ok(Some(control)) => {
                    if caller_closed || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
                        return Ok((c, Err(anyhow::anyhow!("desktop control stopped"))));
                    }
                    tracing::debug!(pid = b.pid, "background window click via AXPress");
                    let res = c
                        .backend()
                        .perform_action(&control, "AXPress")
                        .map_err(Into::into);
                    return Ok((c, res));
                }
                Ok(None) => {}
                Err(err) => return Ok((c, Err(err))),
            }
            if let Err(err) = crate::macos::input_access() {
                return Ok((c, Err(err)));
            }
            tracing::debug!(pid = b.pid, "background window click via synthetic focus");
        }
    }
    #[cfg(target_os = "macos")]
    let main = requires_appkit(b.pid, &action) || element_needs_pointer;
    #[cfg(not(target_os = "macos"))]
    let element_needs_pointer = false;
    let b_window = b.window.clone();
    let deliver = move || -> (Computer<Platform>, Result<()>) {
        let outcome = (|| -> Result<()> {
            if caller_closed || cancel.as_ref().is_some_and(|c| c.load(Ordering::Acquire)) {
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
                c.click(&app, target, opts)?;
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
                    let _ = point;
                    bail!(
                        "application hover is not supported on this platform yet; use global hover"
                    );
                }
            }
            Action::Scroll(at, dir, amount) => {
                let direction = match dir {
                    crate::ScrollDir::Up => ScrollDirection::Up,
                    crate::ScrollDir::Down => ScrollDirection::Down,
                    crate::ScrollDir::Right => ScrollDirection::Right,
                    crate::ScrollDir::Left => ScrollDirection::Left,
                };
                match amount {
                    ScrollAmount::Pages(pages) => {
                        let target = b.scroll_target(state, at, direction, pages)?;
                        c.scroll_at(&app, target, direction, pages)?;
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
                    crate::appkit::drag(target, start, end, duration_ms)?;
                }
                #[cfg(not(target_os = "macos"))]
                {
                    let _ = duration_ms;
                    c.drag_screen(&app, start, end)?;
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
            Action::Type(text) => c.type_text(&app, &text)?,
            Action::Key(key) => c.press_key(&app, &key)?,
            Action::Wait(_) => unreachable!("Wait handled before dispatch"),
        }
        Ok(())
        })();
        (c, outcome)
    };
    #[cfg(target_os = "macos")]
    if main {
        return crate::appkit::on_main(move || Ok(deliver()));
    }
    Ok(deliver())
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
fn synthetic_focus_checks_are_routed_through_appkit() {
    use crate::MouseButton::Left;
    let other = std::process::id() + 1;
    assert!(requires_appkit(
        other,
        &Action::Click(Location::Pixel([5, 5]), Left, 2)
    ));
    assert!(requires_appkit(other, &Action::Type("text".into())));
    assert!(requires_appkit(other, &Action::Key("Return".into())));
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
    let before = WindowInfo::new(Some(42), Some("Tab A".into()), Rect::new(0., 0., 800., 600.));
    let renamed = WindowInfo::new(Some(42), Some("New Tab".into()), Rect::new(0., 0., 800., 600.));
    let moved = WindowInfo::new(Some(42), Some("New Tab".into()), Rect::new(10., 0., 800., 600.));
    let swapped = WindowInfo::new(Some(43), Some("New Tab".into()), Rect::new(0., 0., 800., 600.));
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
