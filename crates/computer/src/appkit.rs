//! AXFocusedApplication can synchronously re-enter the host's own NSWindow
//! and WKWebView. In a GUI host that query must run on AppKit's thread.
use computer_use::{
    keys::KeyChord, AppInfo, Backend, Capture, CaptureRequest, Error, InputTarget, MacBackend,
    MacElement, MouseButton, Point, Result, WindowInfo,
};
use std::sync::OnceLock;

mod hit;
mod pointer;
mod scroll;
pub(crate) use hit::{
    ensure_chromium_accessibility, is_chromium_browser, resolve as resolve_press,
};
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
pub(crate) struct GuiBackend(MacBackend);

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
        self.0.list_windows(app)
    }

    fn capture(&self, app: &AppInfo, req: &CaptureRequest) -> Result<Capture<MacElement>> {
        if app.pid == Some(std::process::id()) {
            let (app, req) = (app.clone(), *req);
            return on_main(move || Ok(MacBackend::default().capture(&app, &req)?))
                .map_err(|e| Error::Platform(e.to_string()));
        }
        self.0.capture(app, req)
    }

    fn perform_action(&self, e: &MacElement, action: &str) -> Result<()> {
        self.0.perform_action(e, action)
    }
    fn set_value(&self, e: &MacElement, value: &str) -> Result<()> {
        self.0.set_value(e, value)
    }
    fn value(&self, e: &MacElement) -> Result<Option<String>> {
        self.0.value(e)
    }
    fn select_text(
        &self,
        e: &MacElement,
        value: &str,
        range: std::ops::Range<usize>,
    ) -> Result<()> {
        self.0.select_text(e, value, range)
    }
    fn insert_text(&self, app: &AppInfo, text: &str) -> Result<bool> {
        self.0.insert_text(app, text)
    }
    fn click(&self, t: InputTarget<'_>, p: Point, button: MouseButton, count: u32) -> Result<()> {
        if t.delivery == computer_use::Delivery::Global && !t.app.is_active {
            return self.0.click(t, p, button, count);
        }
        pointer::click(t, p, button, count)
    }
    fn scroll(&self, t: InputTarget<'_>, p: Point, dx: f64, dy: f64) -> Result<()> {
        if matches!(
            t.delivery,
            computer_use::Delivery::Background | computer_use::Delivery::FocusedBackground
        ) {
            return scroll::send(t, p, dx, dy);
        }
        self.0.scroll(t, p, dx, dy)
    }
    fn drag(&self, t: InputTarget<'_>, from: Point, to: Point) -> Result<()> {
        if t.delivery == computer_use::Delivery::Global && !t.app.is_active {
            return self.0.drag(t, from, to);
        }
        pointer::drag(t, from, to, None)
    }
    fn type_text(&self, t: InputTarget<'_>, text: &str) -> Result<()> {
        self.0.type_text(t, text)
    }
    fn press_key(&self, t: InputTarget<'_>, chord: &KeyChord) -> Result<()> {
        self.0.press_key(t, chord)
    }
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
