//! AXFocusedApplication can synchronously re-enter the host's own NSWindow
//! and WKWebView. In a GUI host that query must run on AppKit's thread.
use computer_use::{
    keys::KeyChord, AppInfo, Backend, Capture, CaptureRequest, Error, InputTarget, MacBackend,
    MacElement, MouseButton, Point, Result, WindowInfo,
};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};

pub(crate) mod background;
pub(crate) mod hit;
pub(crate) mod observe;
mod patch;
mod pointer;
mod scroll;
pub(crate) mod sheet;
pub(crate) use hit::{
    ensure_chromium_accessibility, focused_window_id, is_chromium_browser, resolve as resolve_press,
};
pub use pointer::BackgroundFocus;
pub(crate) use pointer::{drag, foreground_window, hover};

pub(crate) enum ClickEvidence {
    Still(patch::PixelMap),
    Stream(observe::TileMap),
    Physical(patch::PixelMap, observe::Reference),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClickCheck {
    Direct,
    // A first drag, multi-click or non-primary press on a static view.
    Precise,
    Dynamic,
    Batch,
    Detailed,
}

impl ClickCheck {
    fn plain(self) -> bool {
        matches!(self, Self::Direct | Self::Dynamic | Self::Batch)
    }

    fn needs_detail(self) -> bool {
        !matches!(self, Self::Direct | Self::Precise)
    }
}

type Job = Box<dyn FnOnce() + Send>;
type Schedule = dyn Fn(Job) -> std::result::Result<(), String> + Send + Sync;
static MAIN: OnceLock<(std::thread::ThreadId, Box<Schedule>)> = OnceLock::new();

/// Install from the UI thread before starting any desktop sessions.
pub fn install_main_thread(
    schedule: impl Fn(Job) -> std::result::Result<(), String> + Send + Sync + 'static,
) {
    assert!(MAIN
        .set((std::thread::current().id(), Box::new(schedule)))
        .is_ok());
}

// Only called inside spawn_blocking, or reentrantly on the UI thread.
// CLI hosts without AppKit have no main event loop to dispatch to.
pub(crate) fn on_main<T: Send + 'static>(
    work: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let Some((id, schedule)) = MAIN.get() else {
        return work();
    };
    if *id == std::thread::current().id() {
        return work();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    schedule(Box::new(move || {
        let _ = tx.send(work());
    }))
    .map_err(anyhow::Error::msg)?;
    rx.recv()?
}

// Computer::get_app_state and list_windows both resolve the PID through
// Backend::list_apps internally. Intercept that boundary, keeping remote AX
// walks, PNG encoding and other expensive operations on the worker.
#[derive(Default)]
pub(crate) struct GuiBackend {
    native: MacBackend,
    pub(crate) expected_focus: std::sync::Mutex<Option<hit::Focus>>,
    pub(crate) browser_document: Option<usize>,
    pub(crate) focus: Arc<BackgroundFocus>,
    pub(crate) background: Option<background::Target>,
    // Keep the same window metadata source for the entire input batch,
    // including any live control lookups starting from an image.
    pub(crate) visual: bool,
    // Standalone window screenshots are encoded by computer-use. Borrow
    // their raw pixels once before encoding and hand only a summary to Binding.
    pixels: Option<std::sync::Mutex<Option<patch::PixelMap>>>,
    pub(crate) dispatch: crate::ui::DispatchGuard,
    pub(crate) foreground: Option<(u32, u64)>,
    cancel: Option<Arc<AtomicBool>>,
    lifetime: Option<Arc<tokio::sync::oneshot::Sender<()>>>,
}

impl GuiBackend {
    pub(crate) fn for_screenshot() -> Self {
        Self {
            visual: true,
            pixels: Some(Default::default()),
            ..Self::default()
        }
    }

    pub(crate) fn with_focus(
        focus: Arc<BackgroundFocus>,
        cancel: Option<Arc<AtomicBool>>,
        lifetime: Arc<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        Self {
            native: MacBackend::default(),
            expected_focus: Default::default(),
            browser_document: None,
            focus,
            background: None,
            visual: false,
            pixels: None,
            dispatch: Default::default(),
            foreground: None,
            cancel,
            lifetime: Some(lifetime),
        }
    }

    pub(crate) fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub(crate) fn take_evidence(&self) -> Option<Arc<ClickEvidence>> {
        self.pixels
            .as_ref()?
            .lock()
            .ok()?
            .take()
            .map(|map| Arc::new(ClickEvidence::Still(map)))
    }

    fn stopped(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
            || self.lifetime.as_ref().is_some_and(|tx| tx.is_closed())
    }

    fn check_authorization(&self) -> Result<()> {
        if self.stopped() {
            return Err(Error::Platform("desktop control stopped".into()));
        }
        self.dispatch
            .check()
            .map_err(|e| Error::Platform(e.to_string()))
    }

    // A managed lease may require a round trip to the session owner. Check
    // the foreground, keyboard destination and local stop after that trip.
    pub(crate) fn check_running(&self) -> Result<()> {
        self.check_authorization()?;
        self.check_target()
    }

    fn check_target(&self) -> Result<()> {
        if let Some(expected) = self.foreground {
            crate::macos::verify_global(expected, expected.0, foreground_window(expected.0))
                .map_err(|e| Error::Platform(e.to_string()))?;
        }
        if let Some(target) = self.background {
            target.check().map_err(|e| Error::Platform(e.to_string()))?;
        }
        if self.stopped() {
            return Err(Error::Platform("desktop control stopped".into()));
        }
        Ok(())
    }

    fn interrupt_input(&self) -> bool {
        self.check_running().is_err()
    }
}

#[test]
fn dropped_batch_and_manual_stop_block_pending_input() {
    let (lifetime, guard) = tokio::sync::oneshot::channel();
    let flag = Arc::new(AtomicBool::new(false));
    let backend = GuiBackend::with_focus(Arc::default(), Some(flag.clone()), Arc::new(lifetime));
    assert!(backend.check_running().is_ok());
    flag.store(true, Ordering::Release);
    assert!(backend.check_running().is_err());
    flag.store(false, Ordering::Release);
    drop(guard);
    assert!(backend.check_running().is_err());
}

/// Global events follow the real foreground. Never target the host chat
/// implicitly, even if an earlier action addressed a different application.
pub(crate) fn global_target(apps: Vec<AppInfo>) -> anyhow::Result<AppInfo> {
    apps.into_iter()
        .find(|app| app.is_running && app.is_active && app.pid.is_some())
        .filter(|app| app.pid != Some(std::process::id()))
        .ok_or_else(|| anyhow::anyhow!(
            "No external foreground target. Keep the chat in front. Use ui_snapshot(app) or screenshot(app), then computer with that app and snapshot_id for background input."
        ))
}

#[test]
fn global_events_cannot_target_the_chat_or_guess_a_background_app() {
    let host = AppInfo::new("Host")
        .with_pid(std::process::id())
        .with_active(true);
    let other = AppInfo::new("Editor").with_pid(std::process::id() + 1);
    assert!(global_target(vec![host, other.clone()]).is_err());
    assert!(global_target(vec![]).is_err());
    assert_eq!(
        global_target(vec![other.with_active(true)]).unwrap().name,
        "Editor"
    );
}

// Screenshots and streamed frames are bound to WindowServer. AXTitle can
// include an application suffix even for the very same Chrome window.
// A metadata-only input check needs neither an AX walk nor a new image.
pub(crate) fn visual_capture<H>(
    req: &CaptureRequest,
    accessibility: impl FnOnce() -> bool,
    windows: impl FnOnce() -> Vec<WindowInfo>,
    native: impl FnOnce() -> Result<Capture<H>>,
) -> Result<Capture<H>> {
    let missing = || {
        Error::Platform(
            "stale_target: screenshot window is no longer visible in the application".into(),
        )
    };
    let current = |id: Option<u64>| {
        let id = id.ok_or_else(missing)?;
        windows()
            .into_iter()
            .find(|w| w.id == Some(id))
            .ok_or_else(missing)
    };
    if !req.include_tree && !req.include_screenshot {
        if !accessibility() {
            return Err(Error::PermissionDenied(
                computer_use::Permission::Accessibility,
            ));
        }
        return Ok(Capture::new(current(req.window)?));
    }

    // Native screenshot fallback and explicit AX lookups still need the
    // native payload. Never attach it to a different or moved surface.
    let mut capture = native()?;
    let window = current(req.window.or(capture.window.id))?;
    if capture.window.id != window.id || capture.window.frame != window.frame {
        return Err(Error::Platform(
            "stale_target: window identity or geometry changed during capture".into(),
        ));
    }
    capture.window = window;
    Ok(capture)
}

#[test]
fn visual_metadata_requires_accessibility_and_the_exact_visible_window() {
    let req = CaptureRequest::new(false, false, 0, 0).with_window(Some(89));
    let window = WindowInfo::new(
        Some(89),
        Some("Tab".into()),
        computer_use::Rect::new(0., 0., 800., 600.),
    );
    let sibling = WindowInfo::new(Some(90), window.title.clone(), window.frame);
    let read = |req: &CaptureRequest, permitted, stack| {
        visual_capture::<()>(
            req,
            || permitted,
            || stack,
            || panic!("unexpected native capture"),
        )
    };
    assert!(matches!(
        read(&req, false, vec![window.clone()]),
        Err(Error::PermissionDenied(
            computer_use::Permission::Accessibility
        ))
    ));
    assert!(read(&req, true, vec![sibling.clone()]).is_err());
    assert!(read(&req.with_window(None), true, vec![window.clone()]).is_err());
    let capture = read(&req, true, vec![sibling, window.clone()]).unwrap();
    assert_eq!(capture.window, window);
    assert!(capture.screenshot.is_none() && capture.nodes.is_empty());
}

#[test]
fn visual_fallback_keeps_the_native_payload_only_on_the_matching_surface() {
    let window = WindowInfo::new(
        Some(89),
        Some("Tab".into()),
        computer_use::Rect::new(0., 0., 800., 600.),
    );
    let mut ax = window.clone();
    ax.title = Some("Tab - Google Chrome".into());
    for (tree, image) in [(false, true), (true, false)] {
        let req = CaptureRequest::new(tree, image, 1, 1).with_window(window.id);
        let capture = |live: WindowInfo| {
            visual_capture(
                &req,
                || unreachable!(),
                || vec![live],
                || {
                    let mut c = Capture::<()>::new(ax.clone());
                    c.notes.push("payload".into());
                    Ok(c)
                },
            )
        };
        let result = capture(window.clone()).unwrap();
        assert_eq!(result.window, window);
        assert_eq!(result.notes, ["payload"]);
        assert!(capture(WindowInfo::new(Some(90), None, window.frame)).is_err());
        assert!(capture(WindowInfo::new(
            window.id,
            None,
            window.frame.offset(1., 0.)
        ))
        .is_err());
    }
}

impl Backend for GuiBackend {
    type Handle = MacElement;

    fn list_apps(&self) -> Result<Vec<AppInfo>> {
        static APPS: OnceLock<MacBackend> = OnceLock::new();
        on_main(|| Ok(APPS.get_or_init(MacBackend::default).list_apps()?))
            .map_err(|e| Error::Platform(e.to_string()))
    }

    fn list_windows(&self, app: &AppInfo) -> Result<Vec<WindowInfo>> {
        if app.pid == Some(std::process::id()) {
            let app = app.clone();
            return on_main(move || Ok(MacBackend::default().list_windows(&app)?))
                .map_err(|e| Error::Platform(e.to_string()));
        }
        self.native.list_windows(app)
    }

    fn capture(&self, app: &AppInfo, req: &CaptureRequest) -> Result<Capture<MacElement>> {
        #[cfg(feature = "metrics")]
        crate::metrics::request(req.include_tree, req.include_screenshot);
        let summary = self.pixels.as_ref().filter(|_| req.include_screenshot);
        if let Some(summary) = summary {
            summary.lock().unwrap().take();
        }
        let remember = |capture: &Capture<MacElement>| {
            if let Some(summary) = summary {
                *summary.lock().unwrap() = capture
                    .screenshot
                    .as_ref()
                    .and_then(|image| patch::PixelMap::from_image(&capture.window, image));
            }
        };
        if app.pid == Some(std::process::id()) {
            let (app, req) = (app.clone(), *req);
            let capture = on_main(move || Ok(MacBackend::default().capture(&app, &req)?))
                .map_err(|e| Error::Platform(e.to_string()))?;
            remember(&capture);
            return Ok(capture);
        }
        let chromium = is_chromium_browser(&app.name);
        // The upstream macOS backend restores minimized windows on lookup.
        // Never implicitly bring a hidden browser back to the desktop.
        if chromium && (!self.visual || req.include_tree || req.include_screenshot) {
            let visible = app.pid.is_some_and(|pid| {
                sheet::stack(pid)
                    .iter()
                    .any(|w| req.window.is_none() || w.id == req.window)
            });
            if !visible {
                return Err(Error::Platform(
                    "Browser window is not on screen. Inspect visible windows before continuing."
                        .into(),
                ));
            }
        }
        let panel = app
            .pid
            .filter(|_| req.include_screenshot)
            .and_then(|pid| {
                // A visual read of the front surface can be served by
                // WindowServer even when the app exposes no AX objects.
                // Preserve the normal selection for named non-front windows.
                if !req.include_tree {
                    sheet::stack(pid).into_iter().next()
                } else {
                    sheet::front_panel(pid)
                }
            })
            .filter(|w| req.window.is_none() || w.id == req.window);
        // Even if direct capture is unavailable, keep the native fallback
        // pinned to the resolved panel rather than the AX main window.
        let selected = (*req).with_window(panel.as_ref().and_then(|p| p.id).or(req.window));
        let req = &selected;
        if let (Some(pid), Some(panel)) = (app.pid, panel) {
            let permissions = self.native.permissions();
            if let Some(pixels) = permissions
                .screen_recording
                .then(|| sheet::pixels(pid, &panel))
                .flatten()
            {
                // Pixels require Screen Recording. The control tree and all input
                // still require Accessibility and a fresh window check.
                let mut capture = if permissions.accessibility && req.include_tree {
                    let mut tree = *req;
                    tree.include_screenshot = false;
                    let mut capture = self.native.capture(app, &tree)?;
                    if capture.window.id != panel.id || capture.window.frame != panel.frame {
                        return Err(Error::Platform("Panel moved during capture".into()));
                    }
                    sheet::scope_tree(&mut capture);
                    capture
                } else {
                    Capture::new(panel)
                };
                capture.screenshot = Some(pixels);
                remember(&capture);
                return Ok(capture);
            }
        }
        let native = || self.native.capture(app, req);
        let mut capture = if self.visual {
            let pid = app
                .pid
                .ok_or_else(|| Error::Platform("Missing process ID".into()))?;
            visual_capture(
                req,
                || self.native.permissions().accessibility,
                || sheet::stack(pid),
                native,
            )?
        } else {
            native()?
        };
        if capture
            .screenshot
            .as_ref()
            .is_some_and(|shot| !sheet::fits(capture.window.frame, shot.width, shot.height))
        {
            return Err(Error::Platform(
                "Screenshot does not match the selected window. Inspect the window list again."
                    .into(),
            ));
        }
        if req.window.is_some() || chromium {
            sheet::scope_tree(&mut capture);
        }
        remember(&capture);
        Ok(capture)
    }

    fn perform_action(&self, e: &MacElement, action: &str) -> Result<()> {
        self.check_running()?;
        if self.background.is_some() && action == "AXRaise" {
            return Err(Error::Platform(
                "Cannot raise a window during background input".into(),
            ));
        }
        self.native.perform_action(e, action)
    }
    fn set_value(&self, e: &MacElement, value: &str) -> Result<()> {
        self.check_running()?;
        self.native.set_value(e, value)
    }
    fn value(&self, e: &MacElement) -> Result<Option<String>> {
        self.native.value(e)
    }
    fn select_text(
        &self,
        e: &MacElement,
        value: &str,
        range: std::ops::Range<usize>,
    ) -> Result<()> {
        self.check_running()?;
        self.native.select_text(e, value, range)
    }
    fn click(&self, t: InputTarget<'_>, p: Point, button: MouseButton, count: u32) -> Result<()> {
        pointer::click(&self.focus, t, p, button, count, || self.interrupt_input())
    }
    fn scroll(&self, t: InputTarget<'_>, p: Point, dx: f64, dy: f64) -> Result<()> {
        scroll::send(t, p, dx, dy, || self.interrupt_input())
    }
    fn drag(&self, t: InputTarget<'_>, from: Point, to: Point) -> Result<()> {
        pointer::drag(&self.focus, t, from, to, None, || self.interrupt_input())
    }
    // Keep Backend::insert_text's default Ok(false). That API only knows the
    // PID and could write into a sibling window before we can check focus.
    fn type_text(&self, t: InputTarget<'_>, text: &str) -> Result<()> {
        self.check_running()?;
        let target = pointer::keyboard_target(&self.focus, t)?;
        // Match the native UTF-16 event size. A Tab/Return can change focus,
        // so check it again before sending any following text.
        type_chunks(text, |chunk| {
            self.check_authorization()?;
            target.check_focus()?;
            target.check_visual_focus(*self.expected_focus.lock().unwrap())?;
            self.check_target()?;
            self.native
                .type_text(target.input, chunk)
                .map_err(keyboard_error)
        })
    }
    fn press_key(&self, t: InputTarget<'_>, chord: &KeyChord) -> Result<()> {
        self.check_running()?;
        let menu_shortcut = chord
            .modifiers
            .contains(computer_use::keys::Modifiers::META)
            && matches!(chord.key, computer_use::keys::Key::Char(_));
        // Chromium already holds a verified key-window lease for this step.
        let target = pointer::keyboard_target(&self.focus, t)?;
        self.check_authorization()?;
        target.check_focus()?;
        let expected = *self.expected_focus.lock().unwrap();
        if target.input.window.is_some()
            && hit::browser_window(&target.input.app.name)
            && browser_window_command(chord)
        {
            target.check_window_command(expected, self.browser_document, self.visual)?;
        } else {
            target.check_visual_focus(expected)?;
        }
        self.check_target()?;
        let result = self
            .native
            .press_key(target.input, chord)
            .map_err(keyboard_error);
        if menu_shortcut {
            self.focus.menu_finished(target.input);
        }
        result
    }
}

// Zoom and Find commands belong to a browser window. They
// work even on a canvas that exposes no AXFocusedUIElement. Selection,
// clipboard, submission and arbitrary key chords remain control-specific.
pub(crate) fn browser_window_command(chord: &KeyChord) -> bool {
    use computer_use::keys::{Key, Modifiers};
    (chord.modifiers == Modifiers::META
        && matches!(chord.key, Key::Char('-' | '=' | '+' | '0' | 'f' | 'g')))
        || (chord.modifiers == (Modifiers::META | Modifiers::SHIFT)
            && matches!(chord.key, Key::Char('=' | '+' | 'g')))
}

// The native sender can fail between key-down and key-up, even on the
// first chunk. Keep pre-dispatch focus and permission failures separate.
fn keyboard_error(error: Error) -> Error {
    match error {
        Error::Platform(_) => Error::ActionFailed(
            "Keyboard delivery interrupted. Inspect the result before continuing.".into(),
        ),
        other => other,
    }
}

fn type_chunks(mut text: &str, mut emit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut sent = false;
    while !text.is_empty() {
        let mut units = 0;
        let mut len = 0;
        for ch in text.chars() {
            let control = matches!(ch, '\t' | '\n' | '\r');
            if (control && len > 0) || units + ch.len_utf16() > 16 {
                break;
            }
            units += ch.len_utf16();
            len += ch.len_utf8();
            if control {
                break;
            }
        }
        if let Err(error) = emit(&text[..len]) {
            return Err(if sent {
                Error::ActionFailed(
                    "Text input interrupted after an earlier chunk was sent. Check the current field before continuing.".into(),
                )
            } else {
                error
            });
        }
        sent = true;
        text = &text[len..];
    }
    Ok(())
}

#[test]
fn text_rechecks_before_control_keys_and_never_replays_a_chunk() {
    let mut chunks = Vec::new();
    let result = type_chunks("123456789012345🦀啊\tnext\nend", |chunk| {
        if chunk == "next" {
            return Err(Error::Platform("focus lost".into()));
        }
        chunks.push(chunk.to_owned());
        Ok(())
    });
    assert!(matches!(result, Err(Error::ActionFailed(_))));
    assert_eq!(chunks, ["123456789012345", "🦀啊", "\t"]);
    let refused = type_chunks("first", |_| Err(Error::Platform("focus lost".into())));
    assert!(matches!(refused, Err(Error::Platform(_))));
    assert!(matches!(
        keyboard_error(Error::Platform("key up failed".into())),
        Error::ActionFailed(_)
    ));
    assert!(matches!(
        keyboard_error(Error::InvalidArgument("unsupported key".into())),
        Error::InvalidArgument(_)
    ));
}

#[test]
fn worker_dispatches_to_registered_thread_and_nested_calls_run_inline() {
    use std::{sync::mpsc, thread, time::Duration};
    let owner = thread::current().id();
    let (tx, rx) = mpsc::channel();
    install_main_thread(move |job| tx.send(job).map_err(|e| e.to_string()));
    let worker = thread::spawn(|| on_main(|| on_main(|| Ok(thread::current().id()))));
    rx.recv_timeout(Duration::from_secs(2)).unwrap()();
    assert_eq!(worker.join().unwrap().unwrap(), owner);
    assert!(rx.try_recv().is_err());
}
