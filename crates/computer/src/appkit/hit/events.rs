//! Scoped AX notifications. The callback only advances a cursor; callers
//! re-read focus from the authorized window before attaching any metadata.
use super::*;
use core_foundation::runloop::{
    kCFRunLoopDefaultMode, CFRunLoop, CFRunLoopRunResult, CFRunLoopSource, CFRunLoopSourceRef,
};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXObserverCreate(
        pid: i32,
        callback: extern "C" fn(CFTypeRef, CFTypeRef, CFTypeRef, *mut c_void),
        out: *mut CFTypeRef,
    ) -> i32;
    fn AXObserverAddNotification(
        observer: CFTypeRef,
        element: CFTypeRef,
        notification: CFTypeRef,
        data: *mut c_void,
    ) -> i32;
    fn AXObserverGetRunLoopSource(observer: CFTypeRef) -> CFRunLoopSourceRef;
}

#[derive(Default)]
struct Signal {
    revision: AtomicU64,
    focus: AtomicU64,
    value: AtomicU64,
    wake: Option<Box<dyn Fn() + Send + Sync>>,
    invalidated: AtomicU64,
    subscribed: AtomicBool,
    tree_subscribed: AtomicBool,
    stopped: AtomicBool,
    run_loop: OnceLock<CFRunLoop>,
}

enum Change {
    Focus,
    Value,
    Invalidate,
    Tree,
}

impl Signal {
    fn notify(&self, change: &Change) {
        if self.stopped.load(Ordering::Acquire) {
            return;
        }
        // One run loop is the only writer. Publish a complete cursor after
        // stamping the specific event, so a later action can ignore old focus.
        let next = self.revision.load(Ordering::Relaxed) + 1;
        match change {
            Change::Focus => self.focus.store(next, Ordering::Release),
            Change::Value => self.value.store(next, Ordering::Release),
            Change::Invalidate => self.invalidated.store(next, Ordering::Release),
            // An app-wide event may belong to a sibling. Invalidate query
            // reuse without publishing it as evidence for an input action.
            Change::Tree => {
                self.revision.store(next, Ordering::Release);
                return;
            }
        }
        self.revision.store(next, Ordering::Release);
        if let Some(wake) = &self.wake {
            wake();
        }
    }
}

struct Token<'a>(&'a Signal, Change);

extern "C" fn callback(_: CFTypeRef, _: CFTypeRef, _: CFTypeRef, data: *mut c_void) {
    // SAFETY: The observer is scheduled on exactly one private run loop.
    // Tokens outlive its source and all callbacks run on its owning thread.
    let token = unsafe { &*data.cast::<Token<'_>>() };
    token.0.notify(&token.1);
}

// Focused-editor subscriptions cannot cover changes to a sibling. Register
// on the application for tree invalidation only. Unsupported notifications
// disable the fast path without affecting input or reading any AX text.
fn subscribe_tree(mut add: impl FnMut(&str) -> bool) -> bool {
    [
        "AXMainWindowChanged",
        "AXWindowMoved",
        "AXWindowResized",
        "AXSheetCreated",
        "AXCreated",
        "AXUIElementDestroyed",
        "AXLayoutChanged",
        "AXTitleChanged",
        "AXValueChanged",
        "AXMoved",
        "AXResized",
        "AXSelectedChildrenChanged",
        "AXSelectedRowsChanged",
        "AXSelectedTextChanged",
        "AXRowCountChanged",
        "AXRowExpanded",
        "AXRowCollapsed",
    ]
    .into_iter()
    .all(&mut add)
}

fn run(pid: i32, window: u64, signal: &Signal, ready: mpsc::SyncSender<()>) -> Option<()> {
    let app = application(pid as u32)?;
    let focus = Token(signal, Change::Focus);
    let invalidate = Token(signal, Change::Invalidate);
    let value = Token(signal, Change::Value);
    let tree = Token(signal, Change::Tree);
    let mut raw = std::ptr::null();
    // SAFETY: The application PID is positive, the callback has the system
    // ABI and the created observer is released on all exits, including
    // unsupported-notification failures.
    let observer = unsafe {
        if AXObserverCreate(pid, callback, &mut raw) != 0 || raw.is_null() {
            return None;
        }
        CFType::wrap_under_create_rule(raw)
    };
    let add = |element: &CFType, name: &str, token: &Token<'_>| {
        if signal.stopped.load(Ordering::Acquire) {
            return false;
        }
        // SAFETY: All three objects live through the registration. Timeout
        // applies only to the local AX reference, never the system object.
        unsafe {
            AXUIElementSetMessagingTimeout(element.as_CFTypeRef(), 0.05);
            AXObserverAddNotification(
                observer.as_CFTypeRef(),
                element.as_CFTypeRef(),
                CFString::new(name).as_CFTypeRef(),
                std::ptr::from_ref(token).cast_mut().cast(),
            ) == 0
        }
    };
    // For action feedback, value and destruction events must belong to
    // the pre-input target in the bound window.
    let transitions = [
        add(&app, "AXFocusedUIElementChanged", &focus),
        add(&app, "AXFocusedWindowChanged", &invalidate),
        add(&app, "AXWindowCreated", &invalidate),
    ];
    if signal.stopped.load(Ordering::Acquire) {
        return None;
    }
    let target =
        element_attribute(&app, "AXFocusedUIElement").filter(|e| local::owner(e) == Some(window));
    let observed = target.as_ref().map_or([false; 2], |target| {
        [
            add(target, "AXValueChanged", &value),
            add(target, "AXUIElementDestroyed", &invalidate),
        ]
    });
    let subscriptions = transitions.iter().chain(&observed);
    if !subscriptions.clone().any(|&ok| ok) || signal.stopped.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: Only the worker installs and removes this observer's source.
    // AXObserver owns the source. Hold an extra reference while it is in use.
    let (source, mode) = unsafe {
        let raw = AXObserverGetRunLoopSource(observer.as_CFTypeRef());
        if raw.is_null() {
            return None;
        }
        (
            CFRunLoopSource::wrap_under_get_rule(raw),
            kCFRunLoopDefaultMode,
        )
    };
    let run_loop = signal.run_loop.get_or_init(CFRunLoop::get_current);
    run_loop.add_source(&source, mode);
    // Partial subscriptions are useful feedback, but cannot establish that
    // the same focused element's value is still current for query reuse.
    signal
        .subscribed
        .store(subscriptions.clone().all(|&ok| ok), Ordering::Release);
    let _ = ready.send(());
    let started = std::time::Instant::now();
    let covered = transitions.into_iter().all(|ok| ok)
        && subscribe_tree(|name| {
            started.elapsed() < Duration::from_millis(50) && add(&app, name, &tree)
        });
    signal.tree_subscribed.store(covered, Ordering::Release);
    while !signal.stopped.load(Ordering::Acquire) {
        if matches!(
            CFRunLoop::run_in_mode(mode, Duration::from_millis(50), true),
            CFRunLoopRunResult::Finished | CFRunLoopRunResult::Stopped
        ) {
            break;
        }
    }
    signal.subscribed.store(false, Ordering::Release);
    signal.tree_subscribed.store(false, Ordering::Release);
    run_loop.remove_source(&source, mode);
    // Releasing the observer unregisters all its notifications.
    Some(())
}

#[derive(Default)]
pub(crate) struct Events {
    signal: Arc<Signal>,
    identity: OnceLock<u64>,
    worker: Option<JoinHandle<()>>,
}

impl Events {
    pub(crate) fn start(
        pid: u32,
        window: &WindowInfo,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> Self {
        let mut events = Self {
            signal: Arc::new(Signal {
                wake: Some(Box::new(wake)),
                ..Default::default()
            }),
            identity: OnceLock::new(),
            worker: None,
        };
        let (Ok(pid), Some(id)) = (i32::try_from(pid), window.id) else {
            return events;
        };
        if pid <= 0 || id == 0 || pid as u32 == std::process::id() {
            return events;
        }
        let (ready, started) = mpsc::sync_channel(1);
        let signal = events.signal.clone();
        events.worker = thread::Builder::new()
            .name("window-ax".into())
            .spawn(move || {
                run(pid, id, &signal, ready);
            })
            .ok();
        // The source is normally installed before dispatch. An app which
        // ignores or does not implement AX cannot hold up the visual path.
        let _ = started.recv_timeout(Duration::from_millis(16));
        events
    }

    pub(crate) fn revision(&self) -> u64 {
        self.signal.revision.load(Ordering::Acquire)
    }

    pub(crate) fn identity(&self) -> u64 {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        *self
            .identity
            .get_or_init(|| NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) fn tree_active(&self) -> bool {
        self.signal.tree_subscribed.load(Ordering::Acquire)
            && !self.signal.stopped.load(Ordering::Acquire)
    }

    pub(crate) fn active(&self) -> bool {
        self.signal.subscribed.load(Ordering::Acquire)
            && !self.focus_changed_since(0)
            && !self.invalidated_since(0)
    }

    pub(crate) fn value_changed_since(&self, cursor: u64) -> bool {
        // The value subscription belongs to the original focused element.
        !self.focus_changed_since(0)
            && !self.invalidated_since(0)
            && self.signal.value.load(Ordering::Acquire) > cursor
    }

    pub(crate) fn focus_changed_since(&self, cursor: u64) -> bool {
        self.signal.focus.load(Ordering::Acquire) > cursor
    }

    pub(crate) fn invalidated_since(&self, cursor: u64) -> bool {
        self.signal.invalidated.load(Ordering::Acquire) > cursor
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.signal.stopped.store(true, Ordering::Release);
        if let Some(run_loop) = self.signal.run_loop.get() {
            run_loop.stop();
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tree_events_require_app_coverage_and_are_never_input_evidence() {
        let events = Events::default();
        let signal = &events.signal;
        signal.subscribed.store(true, Ordering::Release);
        assert!(events.active() && !events.tree_active());
        assert!(!subscribe_tree(|name| name != "AXLayoutChanged"));
        assert!(!subscribe_tree(|name| name != "AXValueChanged"));
        signal
            .tree_subscribed
            .store(subscribe_tree(|_| true), Ordering::Release);
        assert!(events.tree_active());
        assert_ne!(events.identity(), Events::default().identity());
        let before = events.revision();
        signal.notify(&Change::Tree);
        assert!(events.revision() > before);
        assert!(!events.focus_changed_since(before));
        assert!(!events.invalidated_since(before));
        assert!(!events.value_changed_since(before));
        signal.stopped.store(true, Ordering::Release);
        assert!(!events.tree_active());
    }

    #[test]
    fn observer_cursor_is_local_and_stops_on_drop() {
        let events = Events::default();
        let untouched = Events::default();
        let signal = events.signal.clone();
        for _ in 0..1000 {
            signal.notify(&Change::Value);
        }
        assert_eq!(events.revision(), 1000);
        assert!(events.value_changed_since(999));
        assert!(!events.value_changed_since(1000));
        assert!(!events.focus_changed_since(0) && !events.invalidated_since(0));
        assert!(!events.active());
        signal.subscribed.store(true, Ordering::Release);
        assert!(events.active());
        signal.notify(&Change::Focus);
        assert!(events.focus_changed_since(1000) && !events.invalidated_since(0));
        assert!(!events.value_changed_since(999));
        assert!(!events.active());
        let next = events.revision();
        signal.notify(&Change::Invalidate);
        assert!(events.invalidated_since(next));
        assert!(!events.focus_changed_since(next));
        drop(events);
        signal.notify(&Change::Focus);
        assert_eq!(signal.revision.load(Ordering::Acquire), 1002);
        assert_eq!(untouched.revision(), 0);
    }
}
