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

mod hit;
mod pointer;
mod scroll;
pub(crate) use hit::{
    ensure_chromium_accessibility, focused_window_id, is_chromium_browser, resolve as resolve_press,
};
pub use pointer::BackgroundFocus;
pub(crate) use pointer::{drag, hover};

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
    pub(crate) focus: Arc<BackgroundFocus>,
    cancel: Option<Arc<AtomicBool>>,
    lifetime: Option<Arc<tokio::sync::oneshot::Sender<()>>>,
}

impl GuiBackend {
    pub(crate) fn with_focus(
        focus: Arc<BackgroundFocus>,
        cancel: Option<Arc<AtomicBool>>,
        lifetime: Arc<tokio::sync::oneshot::Sender<()>>,
    ) -> Self {
        Self {
            native: MacBackend::default(),
            focus,
            cancel,
            lifetime: Some(lifetime),
        }
    }

    pub(crate) fn with_cancel(mut self, cancel: Arc<AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    fn stopped(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
            || self.lifetime.as_ref().is_some_and(|tx| tx.is_closed())
    }

    fn check_running(&self) -> Result<()> {
        if self.stopped() {
            return Err(Error::Platform("desktop control stopped".into()));
        }
        Ok(())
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
        if app.pid == Some(std::process::id()) {
            let (app, req) = (app.clone(), *req);
            return on_main(move || Ok(MacBackend::default().capture(&app, &req)?))
                .map_err(|e| Error::Platform(e.to_string()));
        }
        self.native.capture(app, req)
    }

    fn perform_action(&self, e: &MacElement, action: &str) -> Result<()> {
        self.check_running()?;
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
        pointer::click(&self.focus, t, p, button, count, || self.stopped())
    }
    fn scroll(&self, t: InputTarget<'_>, p: Point, dx: f64, dy: f64) -> Result<()> {
        scroll::send(t, p, dx, dy, || self.stopped())
    }
    fn drag(&self, t: InputTarget<'_>, from: Point, to: Point) -> Result<()> {
        pointer::drag(&self.focus, t, from, to, None, || self.stopped())
    }
    // Keep Backend::insert_text's default Ok(false). That API only knows the
    // PID and could write into a sibling window before we can check focus.
    fn type_text(&self, t: InputTarget<'_>, text: &str) -> Result<()> {
        self.check_running()?;
        let target = pointer::keyboard_target(&self.focus, t, false)?;
        // Match the native UTF-16 event size. A Tab/Return can change focus,
        // so check it again before sending any following text.
        type_chunks(text, |chunk| {
            target.check_focus()?;
            self.check_running()?;
            self.native.type_text(target.input, chunk)
        })
    }
    fn press_key(&self, t: InputTarget<'_>, chord: &KeyChord) -> Result<()> {
        self.check_running()?;
        let menu_shortcut = chord
            .modifiers
            .contains(computer_use::keys::Modifiers::META)
            && matches!(chord.key, computer_use::keys::Key::Char(_));
        let target = pointer::keyboard_target(&self.focus, t, menu_shortcut)?;
        target.check_focus()?;
        self.check_running()?;
        self.native.press_key(target.input, chord)
    }
}

fn type_chunks(mut text: &str, mut emit: impl FnMut(&str) -> Result<()>) -> Result<()> {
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
        emit(&text[..len])?;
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
    assert!(result.is_err());
    assert_eq!(chunks, ["123456789012345", "🦀啊", "\t"]);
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
