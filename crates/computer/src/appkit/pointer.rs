//! macOS pointer input with a settle gap between positioning and pressing.
//!
//! Background window clicks must preserve `computer-use-rs`'s SkyLight
//! synthetic focus path (`SLPSPostEventRecordTo`, window fields,
//! `CGEventSetWindowLocation`). Never send a preliminary outside click.
//! `CGEventPostToPid` and `SLEventPostToPid` resolve to the same function on
//! macOS, so posting through both sends every event twice to the target app.
//! Synthetic `CGEvent`s also start with timestamp `0`, which `post_to_pid`
//! does not fill in, and `computer-use-rs` mislabeled event field `58`
//! (actually the event timestamp) as a click group, overwriting it with
//! `SystemTime::subsec_nanos()` (< 1 s). That trips Chromium's
//! SoftNavigationContext monotonic timestamp CHECK (`错误代码：5`). Stamp
//! `CLOCK_UPTIME_RAW` nanoseconds and never overwrite field `58`.
use computer_use::{Delivery, InputTarget, MouseButton, Point, Result, WindowInfo};
use core_foundation::{
    base::{CFTypeRef, TCFType},
    string::CFString,
};
use core_graphics::{
    event::{CGEvent, CGEventTapLocation, CGEventType, CGMouseButton, EventField},
    event_source::{CGEventSource, CGEventSourceStateID},
    geometry::CGPoint,
};
use foreign_types::ForeignType;
use std::{
    ffi::{c_void, CStr},
    sync::{Mutex, OnceLock, PoisonError},
    thread,
    time::Duration,
};

/// Allow AppKit tracking areas and Chromium/Electron hit-testing to settle
/// after moving before a press or drag starts (~3-4 frames at 60 Hz).
pub(super) const POINTER_SETTLE: Duration = Duration::from_millis(60);
const EVENT_GAP: Duration = Duration::from_millis(12);
const DRAG_STEPS: u32 = 24;
const MAX_DRAG_STEPS: u32 = 200;
const MAX_DRAG_DURATION_MS: u64 = 10_000;

fn drag_plan(duration_ms: Option<u64>) -> (u32, Duration) {
    let Some(ms) = duration_ms else {
        return (DRAG_STEPS, EVENT_GAP);
    };
    let total_ms = ms.clamp(1, MAX_DRAG_DURATION_MS);
    let steps = (total_ms / 12).clamp(1, u64::from(MAX_DRAG_STEPS)) as u32;
    let step_wait = Duration::from_micros(((total_ms * 1000) / u64::from(steps)).max(1000));
    (steps, step_wait)
}

/// Longer than `computer-use-rs`'s scaled timings (10 ms / 0.2x) so
/// background apps finish activating, hovering, and consuming mouse-up.
const FOCUS_SETTLE: Duration = Duration::from_millis(25);
const CLICK_DOWN_MS: u64 = 15;
const DOUBLE_CLICK_GAP_MS: u64 = 60;
const FOCUS_RELEASE_DELAY: Duration = Duration::from_millis(80);

const SKYLIGHT_PATH: &CStr = c"/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight";
const APP_SERVICES_PATH: &CStr =
    c"/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices";

mod field {
    pub(super) const CLICK_STATE: u32 = 1;
    pub(super) const BUTTON_NUMBER: u32 = 3;
    pub(super) const SUBTYPE: u32 = 7;
    pub(super) const TARGET_PID: u32 = 40;
    pub(super) const WINDOW_NUMBER: u32 = 51;
    // Field 58 is `CGEvent`'s timestamp in nanoseconds, not a click group.
    pub(super) const WINDOW_UNDER_POINTER: u32 = 91;
    pub(super) const HANDLING_WINDOW_UNDER_POINTER: u32 = 92;
}

type SetWindowLocation = unsafe extern "C" fn(*const c_void, CGPoint);
type PostEventRecord = unsafe extern "C" fn(*const u8, *const u8) -> i32;
// HIServices uses two UInt32 fields for ProcessSerialNumber. GetFrontProcess
// returns an OSErr, while GetProcessForPID returns the wider OSStatus.
type Psn = [u32; 2];
type FrontProcess = unsafe extern "C" fn(*mut Psn) -> i16;
type ProcessForPid = unsafe extern "C" fn(i32, *mut Psn) -> i32;

struct SkyLight {
    set_window_location: Option<SetWindowLocation>,
    post_event_record: Option<PostEventRecord>,
    process_for_pid: Option<ProcessForPid>,
    front_process: Option<FrontProcess>,
}

fn skylight() -> &'static SkyLight {
    static INSTANCE: OnceLock<SkyLight> = OnceLock::new();
    INSTANCE.get_or_init(SkyLight::load)
}

fn open(path: &CStr) -> *mut c_void {
    // SAFETY: `path` is a valid C string; system frameworks remain loaded.
    unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_GLOBAL) }
}

/// # Safety
///
/// `F` must match the resolved symbol's exact C ABI.
unsafe fn resolve<F: Copy>(handle: *mut c_void, symbol: &CStr) -> Option<F> {
    if handle.is_null() {
        return None;
    }
    let ptr = unsafe { libc::dlsym(handle, symbol.as_ptr()) };
    if ptr.is_null() {
        return None;
    }
    debug_assert_eq!(std::mem::size_of::<F>(), std::mem::size_of::<*mut c_void>());
    Some(unsafe { std::mem::transmute_copy::<*mut c_void, F>(&ptr) })
}

impl SkyLight {
    fn load() -> Self {
        let sky = open(SKYLIGHT_PATH);
        let services = open(APP_SERVICES_PATH);
        Self {
            // SAFETY: symbol signatures match `computer-use-rs`'s SkyLight bridge.
            set_window_location: unsafe { resolve(sky, c"CGEventSetWindowLocation") },
            post_event_record: unsafe { resolve(sky, c"SLPSPostEventRecordTo") },
            process_for_pid: unsafe { resolve(services, c"GetProcessForPID") },
            front_process: unsafe { resolve(services, c"GetFrontProcess") },
        }
    }

    fn is_front(&self, pid: i32) -> Option<bool> {
        let lookup = self.process_for_pid?;
        let front = self.front_process?;
        let mut psn = [0; 2];
        let mut current = [0; 2];
        // SAFETY: both buffers hold an 8-byte ProcessSerialNumber.
        if unsafe { lookup(pid, &mut psn) } == 0 && unsafe { front(&mut current) } == 0 {
            Some(psn == current)
        } else {
            None
        }
    }

    fn window_event_available(&self) -> bool {
        self.set_window_location.is_some()
    }

    fn focus(
        &self,
        scope: &BackgroundFocus,
        pid: i32,
        window_id: u32,
        refocus: bool,
    ) -> Result<()> {
        let (Some(process_for_pid), Some(post)) = (self.process_for_pid, self.post_event_record)
        else {
            return Err(computer_use::Error::Platform(
                "window-specific background focus is unavailable".into(),
            ));
        };
        let mut state = scope.0.lock().unwrap_or_else(PoisonError::into_inner);
        if state.closed {
            return Err(computer_use::Error::Platform(
                "desktop control stopped".into(),
            ));
        }
        let mut psn = [0; 2];
        // SAFETY: psn is an 8-byte ProcessSerialNumber out-buffer.
        let status = unsafe { process_for_pid(pid, &mut psn) };
        if status != 0 {
            return Err(computer_use::Error::Platform(format!(
                "could not resolve pid {pid} to a process (OSStatus {status})"
            )));
        }
        if let Some(current) = state.current.as_mut() {
            if current.pid == pid && current.psn == psn {
                if current.needs_activation {
                    current.activate(window_id)?;
                } else if current.window_id != window_id || refocus {
                    // A separately observed popup can have its own window ID.
                    // Change the key window without deactivating the whole app.
                    current.key_window(window_id)?;
                }
                return Ok(());
            }
        }
        state.current.take();
        let mut guard = FocusGuard {
            post_record: post,
            relinquished: false,
            needs_activation: false,
            front_process: self.front_process,
            pid,
            psn,
            window_id,
        };
        guard.activate(window_id)?;
        state.current = Some(guard);
        Ok(())
    }

    fn stamp(
        &self,
        event: &CGEvent,
        pid: i32,
        window_id: u32,
        local: Point,
        button_number: i64,
        click_state: i64,
    ) {
        let Some(locate) = self.set_window_location else {
            return;
        };
        let window = i64::from(window_id);
        for (key, value) in [
            (field::CLICK_STATE, click_state),
            (field::BUTTON_NUMBER, button_number),
            (field::SUBTYPE, 3),
            (field::TARGET_PID, i64::from(pid)),
            (field::WINDOW_NUMBER, window),
            (field::WINDOW_UNDER_POINTER, window),
            (field::HANDLING_WINDOW_UNDER_POINTER, window),
        ] {
            event.set_integer_value_field(key, value);
        }
        // SAFETY: `event.as_ptr()` points to a live CGEvent for the duration of the call.
        unsafe { locate(event.as_ptr().cast(), CGPoint::new(local.x, local.y)) };
    }

    fn post_to_pid(&self, pid: i32, event: &CGEvent) {
        // `CGEventPostToPid` is the same underlying symbol as `SLEventPostToPid`.
        // Post once so Chromium/AppKit never receives duplicate down/up pairs.
        event.post_to_pid(pid);
    }
}

/// One desktop-control turn, shared across batches and observation gaps.
/// It never holds a mutex guard while the agent waits for a model response.
#[derive(Default)]
pub struct BackgroundFocus(Mutex<FocusState>);

#[derive(Default)]
struct FocusState {
    current: Option<FocusGuard>,
    closed: bool,
}

impl BackgroundFocus {
    // computer-use-rs can open its own focus interval for a Command
    // shortcut. Its guard deactivates the process on drop even if AX still
    // names the same window. Reestablish our lease on the next approved
    // press, after the window is verified, never by replaying the key.
    pub(super) fn menu_finished(&self, input: InputTarget<'_>) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(current) = &mut state.current {
            if input.app.pid == Some(current.pid as u32)
                && input.window.and_then(|w| w.id) == Some(u64::from(current.window_id))
            {
                current.needs_activation = true;
            }
        }
    }

    /// Stop and turn teardown may race. Neither may reactivate an old turn.
    pub fn finish(&self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.closed = true;
        state.current.take();
    }

    /// AXPress can also open a focus-sensitive menu. Start the same interval
    /// without sending a mouse event or activating the real foreground app.
    pub(crate) fn before_press(
        &self,
        app: &computer_use::AppInfo,
        window: &WindowInfo,
    ) -> Result<()> {
        if app.pid == Some(std::process::id()) || is_front(app) {
            return Ok(());
        }
        let pid = target_pid(app)?;
        let id = target_window_id(window)?;
        // Read AX before acquiring the focus mutex: AX can synchronously
        // re-enter AppKit while a stop request is tearing down the turn.
        let refocus = match super::focused_window_id(pid as u32) {
            Some(actual) => actual != u64::from(id),
            // A prior synthetic lease does not prove Chromium still has a
            // key window after its renderer or AX tree has been replaced.
            None => super::is_chromium_browser(&app.name),
        };
        if is_front(app) {
            return Ok(());
        }
        skylight().focus(self, pid, id, refocus)
    }

    /// Release a previous background application before directing input elsewhere.
    pub fn select(&self, pid: Option<u32>) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(guard) = state.current.as_mut() {
            if guard.is_front() {
                // Disarm before dropping so even a concurrent app switch
                // cannot make cleanup deactivate the user's window.
                guard.relinquished = true;
                state.current.take();
            } else if Some(guard.pid as u32) != pid {
                state.current.take();
            }
        }
    }
}

struct FocusGuard {
    post_record: PostEventRecord,
    relinquished: bool,
    needs_activation: bool,
    front_process: Option<FrontProcess>,
    pid: i32,
    psn: Psn,
    window_id: u32,
}

impl FocusGuard {
    fn activate(&mut self, id: u32) -> Result<()> {
        self.post(&activation_record(id, true))?;
        thread::sleep(FOCUS_SETTLE);
        self.key_window(id)?;
        self.needs_activation = false;
        Ok(())
    }

    fn key_window(&mut self, id: u32) -> Result<()> {
        for record in key_window_records(id) {
            self.post(&record)?;
        }
        self.window_id = id;
        thread::sleep(FOCUS_SETTLE);
        Ok(())
    }

    fn post(&self, record: &[u8; RECORD_LEN]) -> Result<()> {
        let post = self.post_record;
        // SAFETY: `psn` is an 8-byte PSN and `record` is a full 0xF8-byte event record.
        let status = unsafe { post(self.psn.as_ptr().cast(), record.as_ptr()) };
        if status == 0 {
            Ok(())
        } else {
            Err(computer_use::Error::Platform(format!(
                "synthetic focus record failed (OSStatus {status})"
            )))
        }
    }
}

impl FocusGuard {
    fn is_front(&self) -> bool {
        // Avoid querying AX or waiting for AppKit during turn teardown.
        self.front_process.is_some_and(|get_front| {
            let mut front = [0; 2];
            // SAFETY: front is a ProcessSerialNumber out-buffer.
            (unsafe { get_front(&mut front) }) == 0 && front == self.psn
        })
    }
}

impl Drop for FocusGuard {
    fn drop(&mut self) {
        if self.relinquished || self.is_front() {
            return;
        }
        let _ = self.post(&activation_record(self.window_id, false));
        thread::sleep(FOCUS_SETTLE);
    }
}

const RECORD_LEN: usize = 0xF8;

fn write_window(record: &mut [u8; RECORD_LEN], window_id: u32) {
    record[0x3C..0x40].copy_from_slice(&window_id.to_le_bytes());
}

fn activation_record(window_id: u32, focused: bool) -> [u8; RECORD_LEN] {
    let mut record = [0u8; RECORD_LEN];
    record[0x04] = 0xF8;
    record[0x08] = 0x0D;
    write_window(&mut record, window_id);
    record[0x8A] = if focused { 0x01 } else { 0x02 };
    record
}

fn key_window_records(window_id: u32) -> [[u8; RECORD_LEN]; 2] {
    let mut record = [0u8; RECORD_LEN];
    record[0x04] = 0xF8;
    record[0x3A] = 0x10;
    write_window(&mut record, window_id);
    record[0x20..0x30].fill(0xFF);
    let mut first = record;
    first[0x08] = 0x01;
    record[0x08] = 0x02;
    [first, record]
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGEventSetTimestamp(event: *mut c_void, timestamp: u64);
    fn CGEventSourceCounterForEventType(state: CGEventSourceStateID, kind: CGEventType) -> u32;
}

extern "C" {
    fn clock_gettime_nsec_np(clock_id: libc::clockid_t) -> u64;
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXUIElementCreateSystemWide() -> CFTypeRef;
    fn AXUIElementCopyAttributeValue(
        element: CFTypeRef,
        attribute: CFTypeRef,
        value: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementGetPid(element: CFTypeRef, pid: *mut i32) -> i32;
    fn CFRelease(cf: CFTypeRef);
}

pub(super) fn uptime_ns() -> u64 {
    // SAFETY: `CLOCK_UPTIME_RAW` is a valid macOS clock ID matching
    // `NSProcessInfo.systemUptime` / `CACurrentMediaTime` in nanoseconds.
    unsafe { clock_gettime_nsec_np(libc::CLOCK_UPTIME_RAW) }
}

pub(super) fn stamp_timestamp(event: &CGEvent) {
    let now = uptime_ns();
    if now != 0 {
        // SAFETY: `event.as_ptr()` is a live CGEventRef for the duration of the call.
        unsafe { CGEventSetTimestamp(event.as_ptr().cast(), now) };
    }
}

fn frontmost_pid() -> Option<i32> {
    super::on_main(|| {
        // SAFETY: Create/Copy follow the CF Create rule; every non-null result is released.
        unsafe {
            let sys = AXUIElementCreateSystemWide();
            if sys.is_null() {
                return Ok(None);
            }
            let attr = CFString::new("AXFocusedApplication");
            let mut app: CFTypeRef = std::ptr::null();
            let err = AXUIElementCopyAttributeValue(sys, attr.as_CFTypeRef(), &mut app);
            CFRelease(sys);
            if err != 0 || app.is_null() {
                return Ok(None);
            }
            let mut pid = 0i32;
            let pid_err = AXUIElementGetPid(app, &mut pid);
            CFRelease(app);
            Ok((pid_err == 0 && pid > 0).then_some(pid))
        }
    })
    .ok()
    .flatten()
}

fn button_spec(button: MouseButton) -> (CGEventType, CGEventType, CGMouseButton, i64) {
    match button {
        MouseButton::Right => (
            CGEventType::RightMouseDown,
            CGEventType::RightMouseUp,
            CGMouseButton::Right,
            1,
        ),
        MouseButton::Middle => (
            CGEventType::OtherMouseDown,
            CGEventType::OtherMouseUp,
            CGMouseButton::Center,
            2,
        ),
        _ => (
            CGEventType::LeftMouseDown,
            CGEventType::LeftMouseUp,
            CGMouseButton::Left,
            0,
        ),
    }
}

fn target_pid(app: &computer_use::AppInfo) -> Result<i32> {
    app.pid
        .and_then(|p| i32::try_from(p).ok())
        .filter(|&p| p > 0)
        .ok_or_else(|| computer_use::Error::Platform("missing input target process".into()))
}

fn target_window_id(window: &WindowInfo) -> Result<u32> {
    window
        .id
        .and_then(|id| u32::try_from(id).ok())
        .filter(|&id| id > 0)
        .ok_or_else(|| computer_use::Error::Platform("missing input target window ID".into()))
}

fn target_window(target: InputTarget<'_>) -> Result<&WindowInfo> {
    target
        .window
        .ok_or_else(|| computer_use::Error::Platform("missing input target window".into()))
}

fn is_front(app: &computer_use::AppInfo) -> bool {
    let Ok(pid) = target_pid(app) else {
        return false;
    };
    front_pid(pid)
}

fn front_pid(pid: i32) -> bool {
    // AXFocusedApplication can reflect synthetic activation. Prefer the
    // real foreground process and only use AX when the PSN API is absent.
    skylight()
        .is_front(pid)
        .unwrap_or_else(|| frontmost_pid() == Some(pid))
}

/// Read the key window of the original process before rechecking the real
/// foreground. An AX read can block while the user moves to another app.
pub(crate) fn foreground_window(pid: u32) -> Option<u64> {
    let id = super::focused_window_id(pid)?;
    front_pid(i32::try_from(pid).ok()?).then_some(id)
}

pub(super) fn check_target(target: InputTarget<'_>, stopped: bool) -> Result<()> {
    if stopped {
        return Err(computer_use::Error::Platform(
            "desktop control stopped".into(),
        ));
    }
    if target.delivery == Delivery::Global
        && (target.app.pid == Some(std::process::id()) || !is_front(target.app))
    {
        return Err(computer_use::Error::Platform(
            "The foreground app changed. Refresh the desktop snapshot.".into(),
        ));
    }
    Ok(())
}

// Read counts, never key values. The native per-PID keyboard path uses
// CombinedSessionState so its own synthetic events aren't hardware input.
fn hardware_input() -> [u32; 5] {
    [
        CGEventType::KeyDown,
        CGEventType::FlagsChanged,
        CGEventType::LeftMouseDown,
        CGEventType::RightMouseDown,
        CGEventType::OtherMouseDown,
    ]
    // SAFETY: each kind is a documented event type; no event tap is installed.
    .map(|kind| unsafe {
        CGEventSourceCounterForEventType(CGEventSourceStateID::HIDSystemState, kind)
    })
}

pub(super) struct KeyboardTarget<'a> {
    pub(super) input: InputTarget<'a>,
    window: u64,
    foreground: Option<ForegroundKeyboard>,
}

struct ForegroundKeyboard {
    counts: [u32; 5],
    element: Option<core_foundation::base::CFType>,
}

impl ForegroundKeyboard {
    fn check(
        &self,
        element: Option<core_foundation::base::CFType>,
        active: bool,
        counts: [u32; 5],
    ) -> Result<()> {
        if !active || self.element != element || self.counts != counts {
            return Err(computer_use::Error::Platform(
                "User input or keyboard focus changed. Refresh the desktop snapshot.".into(),
            ));
        }
        Ok(())
    }
}

impl KeyboardTarget<'_> {
    pub(super) fn check_visual_focus(&self, expected: Option<super::hit::Focus>) -> Result<()> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let pid = target_pid(self.input.app)? as u32;
        let window = target_window(self.input)?;
        if !super::hit::Focus::read(pid, window)
            .is_some_and(|live| live.same_destination(expected) && live.unobscured(pid, window))
        {
            return Err(computer_use::Error::Platform(
                "The focused control changed. Input stopped.".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn check_window_command(
        &self,
        expected: Option<super::hit::Focus>,
        document: Option<usize>,
        visual: bool,
    ) -> Result<()> {
        let pid = target_pid(self.input.app)? as u32;
        let window = target_window(self.input)?;
        if let Some(bound) = document {
            let current =
                super::hit::Focus::browser_document(&self.input.app.name, pid, window, None);
            if current.is_some_and(|doc| doc != bound) {
                return Err(computer_use::Error::Platform(
                    "The bound browser document changed. Shortcut stopped.".into(),
                ));
            }
        }
        let stack = super::sheet::stack(pid);
        let live = stack
            .iter()
            .find(|w| w.id == window.id && w.frame == window.frame)
            .ok_or_else(|| {
                computer_use::Error::Platform("The bound browser window moved or closed.".into())
            })?;
        if live.title == window.title
            || (!visual && super::hit::Focus::same_browser_title(pid, window))
        {
            return Ok(());
        }
        // A page can change its title while the same editor stays focused.
        // Without a stable control, a changed title may mean another tab.
        if expected.is_some() {
            return self.check_visual_focus(expected);
        }
        Err(computer_use::Error::Platform(
            "The bound browser window changed before the shortcut. Input stopped.".into(),
        ))
    }

    pub(super) fn check_focus(&self) -> Result<()> {
        let pid = target_pid(self.input.app)? as u32;
        verify_keyboard_window(self.window, super::focused_window_id(pid))?;
        if let Some(foreground) = &self.foreground {
            foreground.check(
                super::hit::focused_element(pid),
                is_front(self.input.app),
                hardware_input(),
            )?;
        }
        Ok(())
    }
}

/// Keep arrow keys, Return and text in the same focus interval as clicks.
/// The native command-menu lookup manages its own synthetic focus.
pub(super) fn keyboard_target<'a>(
    scope: &BackgroundFocus,
    mut target: InputTarget<'a>,
) -> Result<KeyboardTarget<'a>> {
    let (window, foreground) = if target.delivery == Delivery::Global {
        let counts = hardware_input();
        check_target(target, false)?;
        let pid = target_pid(target.app)? as u32;
        let id = super::focused_window_id(pid).ok_or_else(|| {
            computer_use::Error::Platform("Cannot verify the foreground keyboard window.".into())
        })?;
        (
            id,
            Some(ForegroundKeyboard {
                counts,
                element: super::hit::focused_element(pid),
            }),
        )
    } else {
        (u64::from(target_window_id(target_window(target)?)?), None)
    };
    if target.delivery == Delivery::FocusedBackground {
        scope.before_press(target.app, target_window(target)?)?;
    }
    // Even in global mode direct keys to the verified foreground PID. The
    // upstream global path can otherwise raise an app after a focus change.
    target.delivery = Delivery::Background;
    Ok(KeyboardTarget {
        input: target,
        window,
        foreground,
    })
}

fn verify_keyboard_window(expected: u64, actual: Option<u64>) -> Result<()> {
    if actual == Some(expected) {
        return Ok(());
    }
    Err(computer_use::Error::Platform(
        "Cannot verify keyboard focus in the target window. Refresh the application snapshot."
            .into(),
    ))
}

struct Sink<'a> {
    window: Option<(i32, &'a WindowInfo, u32)>,
    source: CGEventSource,
    mouse_number: std::cell::Cell<i64>,
}

impl<'a> Sink<'a> {
    fn new(target: InputTarget<'a>) -> Result<Self> {
        let window = if target.delivery == Delivery::Global {
            None
        } else {
            if !skylight().window_event_available() {
                return Err(computer_use::Error::Platform(
                    "window-specific pointer delivery is unavailable".into(),
                ));
            }
            let window = target_window(target)?;
            Some((target_pid(target.app)?, window, target_window_id(window)?))
        };
        let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState).map_err(|_| {
            computer_use::Error::Platform("could not create a CGEventSource".into())
        })?;
        Ok(Self {
            window,
            source,
            mouse_number: std::cell::Cell::new(0),
        })
    }

    fn event(
        &self,
        kind: CGEventType,
        point: Point,
        button: MouseButton,
        clicks: i64,
    ) -> Result<CGEvent> {
        let (_, _, cg_button, button_number) = button_spec(button);
        let event = CGEvent::new_mouse_event(
            self.source.clone(),
            kind,
            CGPoint::new(point.x, point.y),
            cg_button,
        )
        .map_err(|_| computer_use::Error::Platform("could not create a mouse event".into()))?;
        // CGEvent field 0 is the event number. Keep it stable from down to
        // up (including drag motion), and distinct from the next press.
        if matches!(
            kind,
            CGEventType::LeftMouseDown | CGEventType::RightMouseDown | CGEventType::OtherMouseDown
        ) {
            use std::sync::atomic::{AtomicU32, Ordering};
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let number = NEXT.fetch_add(1, Ordering::Relaxed) % (i16::MAX as u32) + 1;
            self.mouse_number.set(i64::from(number));
        }
        if !matches!(kind, CGEventType::MouseMoved) {
            event.set_integer_value_field(EventField::MOUSE_EVENT_NUMBER, self.mouse_number.get());
        }
        if let Some((pid, window, id)) = self.window {
            let local = Point::new(
                point.x - window.frame.min_x(),
                point.y - window.frame.min_y(),
            );
            skylight().stamp(&event, pid, id, local, button_number, clicks);
        } else {
            event.set_integer_value_field(field::CLICK_STATE, clicks);
        }
        Ok(event)
    }

    fn post(&self, event: &CGEvent) {
        stamp_timestamp(event);
        match self.window {
            Some((pid, _, _)) => skylight().post_to_pid(pid, event),
            None => event.post(CGEventTapLocation::HID),
        }
    }

    fn mouse(
        &self,
        kind: CGEventType,
        point: Point,
        button: MouseButton,
        clicks: i64,
    ) -> Result<()> {
        self.post(&self.event(kind, point, button, clicks)?);
        Ok(())
    }
}

// Prepare each pair before pressing. Cancellation may stop after movement
// or between clicks, but must never strand an already pressed button.
fn click_path<E>(
    button: MouseButton,
    count: u32,
    check: impl Fn() -> Result<()>,
    prepare: impl Fn(CGEventType, i64) -> Result<E>,
    post: impl Fn(E),
    wait: impl Fn(Duration),
) -> Result<()> {
    check()?;
    post(prepare(CGEventType::MouseMoved, 0)?);
    wait(POINTER_SETTLE);
    let (down, up, _, _) = button_spec(button);
    for n in 1..=count.max(1) {
        // An earlier pair may already have activated a control or dismissed
        // the window. Preserve that fact if the next target check fails.
        let interrupted = |error| {
            if n == 1 {
                error
            } else {
                computer_use::Error::ActionFailed(format!(
                    "Click sequence interrupted after {} of {count} presses. Inspect the result before continuing.",
                    n - 1
                ))
            }
        };
        let down = prepare(down, i64::from(n)).map_err(interrupted)?;
        let up = prepare(up, i64::from(n)).map_err(interrupted)?;
        check().map_err(interrupted)?;
        post(down);
        wait(Duration::from_millis(CLICK_DOWN_MS));
        post(up);
        if n < count {
            wait(Duration::from_millis(DOUBLE_CLICK_GAP_MS));
        }
    }
    Ok(())
}

pub(super) fn click(
    focus: &BackgroundFocus,
    target: InputTarget<'_>,
    point: Point,
    button: MouseButton,
    count: u32,
    stopped: impl Fn() -> bool,
) -> Result<()> {
    check_target(target, stopped())?;
    let sink = Sink::new(target)?;
    if target.delivery == Delivery::FocusedBackground {
        focus.before_press(target.app, target_window(target)?)?;
    }
    let previous = std::cell::Cell::new(None);
    click_path(
        button,
        count,
        || {
            check_target(target, stopped())?;
            if let Some((pid, window, _)) = sink.window {
                let live = super::hit::PointerTarget::read(pid as u32, window, point, true)
                    .map_err(|err| computer_use::Error::Platform(err.to_string()))?;
                if previous
                    .replace(Some(live))
                    .is_some_and(|before| before != live)
                {
                    return Err(computer_use::Error::Platform(
                        "The target changed during pointer movement. No further press sent.".into(),
                    ));
                }
                check_target(target, stopped())?;
            }
            Ok(())
        },
        |kind, clicks| sink.event(kind, point, button, clicks),
        |event| sink.post(&event),
        thread::sleep,
    )?;
    // Let asynchronous renderers consume the final mouse-up before observation.
    if sink.window.is_some() {
        thread::sleep(FOCUS_RELEASE_DELAY);
    }
    Ok(())
}

fn drag_path(
    from: Point,
    to: Point,
    steps: u32,
    wait: Duration,
    stopped: impl Fn() -> bool,
    emit: impl Fn(CGEventType, Point) -> Result<()>,
) -> Result<()> {
    let check = || {
        if stopped() {
            Err(computer_use::Error::Platform("desktop drag stopped".into()))
        } else {
            Ok(())
        }
    };
    check()?;
    emit(CGEventType::MouseMoved, from)?;
    thread::sleep(POINTER_SETTLE);
    check()?;
    // Sink::mouse only fails while creating the event, before posting.
    // Pair every dispatched down with an up at the last delivered point.
    emit(CGEventType::LeftMouseDown, from)?;
    let mut last = from;
    let result = (|| {
        thread::sleep(EVENT_GAP * 4);
        for step in 1..=steps {
            check()?;
            let point = from.lerp(to, f64::from(step) / f64::from(steps));
            emit(CGEventType::LeftMouseDragged, point)?;
            last = point;
            thread::sleep(wait);
        }
        check()
    })();
    let release = emit(CGEventType::LeftMouseUp, last);
    result.and(release).map_err(|_| {
        computer_use::Error::ActionFailed(
            "Drag interrupted after mouse-down. Check the result before continuing.".into(),
        )
    })
}

pub(crate) fn drag(
    focus: &BackgroundFocus,
    target: InputTarget<'_>,
    from: Point,
    to: Point,
    duration_ms: Option<u64>,
    stopped: impl Fn() -> bool,
) -> Result<()> {
    check_target(target, stopped())?;
    let (steps, step_wait) = drag_plan(duration_ms);
    let sink = Sink::new(target)?;
    if target.delivery == Delivery::FocusedBackground {
        focus.before_press(target.app, target_window(target)?)?;
    }
    drag_path(
        from,
        to,
        steps,
        step_wait,
        || stopped() || check_target(target, false).is_err(),
        |kind, point| {
            let clicks = if matches!(kind, CGEventType::MouseMoved) {
                0
            } else {
                1
            };
            sink.mouse(kind, point, MouseButton::Left, clicks)
        },
    )?;
    if sink.window.is_some() {
        thread::sleep(FOCUS_RELEASE_DELAY);
    }
    Ok(())
}

/// Emit a background pointer move targeted at a specific window without
/// moving the user's real cursor or stealing focus.
pub(crate) fn hover(app: &computer_use::AppInfo, window: &WindowInfo, point: Point) -> Result<()> {
    let sink = Sink::new(InputTarget {
        app,
        window: Some(window),
        delivery: Delivery::Background,
    })?;
    sink.mouse(CGEventType::MouseMoved, point, MouseButton::Left, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_use::{AppInfo, Rect};

    #[test]
    fn drag_cancel_releases_once_at_last_position() {
        let log = std::cell::RefCell::new(Vec::new());
        let result = drag_path(
            Point::new(0., 0.),
            Point::new(100., 0.),
            10,
            Duration::ZERO,
            || log.borrow().len() == 3,
            |kind, p| {
                log.borrow_mut().push((kind as u32, p.x));
                Ok(())
            },
        );
        assert!(matches!(result, Err(computer_use::Error::ActionFailed(_))));
        assert_eq!(log.borrow().len(), 4);
        assert_eq!(log.borrow()[3], (CGEventType::LeftMouseUp as u32, 10.));
    }

    #[test]
    fn failed_drag_press_never_sends_an_orphan_release() {
        let log = std::cell::RefCell::new(Vec::new());
        let err = drag_path(
            Point::new(0., 0.),
            Point::new(100., 0.),
            10,
            Duration::ZERO,
            || false,
            |kind, _| {
                if matches!(kind, CGEventType::LeftMouseDown) {
                    return Err(computer_use::Error::Platform("creation failed".into()));
                }
                log.borrow_mut().push(kind as u32);
                Ok(())
            },
        )
        .unwrap_err();
        assert!(matches!(err, computer_use::Error::Platform(_)));
        assert_eq!(*log.borrow(), [CGEventType::MouseMoved as u32]);
    }

    #[test]
    fn drag_plan_scales_steps_and_caps_step_count() {
        assert_eq!(drag_plan(None), (DRAG_STEPS, EVENT_GAP));
        let (fast_steps, fast_wait) = drag_plan(Some(60));
        assert_eq!(fast_steps, 5);
        assert_eq!(fast_wait, Duration::from_millis(12));
        let (slow_steps, slow_wait) = drag_plan(Some(5000));
        assert_eq!(slow_steps, MAX_DRAG_STEPS);
        assert_eq!(slow_wait, Duration::from_millis(25));
        let (tiny_steps, tiny_wait) = drag_plan(Some(1));
        assert_eq!(tiny_steps, 1);
        assert_eq!(tiny_wait, Duration::from_millis(1));
    }

    #[test]
    fn focus_must_be_the_exact_snapshot_window() {
        assert!(verify_keyboard_window(55, Some(55)).is_ok());
        assert!(verify_keyboard_window(55, Some(56)).is_err());
        assert!(verify_keyboard_window(55, None).is_err());
    }

    #[test]
    fn global_keyboard_stops_on_user_input_or_focus_change() {
        let field = CFString::new("field").as_CFType();
        let guest = ForegroundKeyboard {
            counts: [0; 5],
            element: Some(field.clone()),
        };
        assert!(guest.check(Some(field.clone()), true, [0; 5]).is_ok());
        assert!(guest.check(None, true, [0; 5]).is_err());
        assert!(guest.check(Some(field.clone()), false, [0; 5]).is_err());
        for i in 0..5 {
            let mut changed = [0; 5];
            changed[i] = 1;
            assert!(guest.check(Some(field.clone()), true, changed).is_err());
        }
    }

    #[test]
    fn clicks_settle_once_and_deliver_only_the_requested_pairs() {
        for button in [MouseButton::Left, MouseButton::Right, MouseButton::Middle] {
            for count in [1, 2] {
                let log = std::cell::RefCell::new(Vec::new());
                let waits = std::cell::RefCell::new(Vec::new());
                click_path(
                    button,
                    count,
                    || Ok(()),
                    |kind, n| Ok((kind as u32, n)),
                    |event| log.borrow_mut().push(event),
                    |wait| waits.borrow_mut().push(wait),
                )
                .unwrap();
                let (down, up, _, _) = button_spec(button);
                let mut expected = vec![(CGEventType::MouseMoved as u32, 0)];
                for n in 1..=i64::from(count) {
                    expected.push((down as u32, n));
                    expected.push((up as u32, n));
                }
                assert_eq!(*log.borrow(), expected);
                assert_eq!(waits.borrow()[0], POINTER_SETTLE);
                assert_eq!(waits.borrow()[1], Duration::from_millis(CLICK_DOWN_MS));
                if count == 2 {
                    assert_eq!(
                        waits.borrow()[2],
                        Duration::from_millis(DOUBLE_CLICK_GAP_MS)
                    );
                }
            }
        }
    }

    #[test]
    fn click_cancellation_never_strands_a_button_or_starts_another_pair() {
        for (stop_at, expected) in [(0, 0), (1, 1), (2, 3), (3, 3)] {
            let log = std::cell::RefCell::new(Vec::new());
            let result = click_path(
                MouseButton::Left,
                2,
                || {
                    if log.borrow().len() >= stop_at {
                        return Err(computer_use::Error::Platform("stopped".into()));
                    }
                    Ok(())
                },
                |kind, _| Ok(kind as u32),
                |event| log.borrow_mut().push(event),
                |_| {},
            );
            let err = result.unwrap_err();
            assert_eq!(
                matches!(err, computer_use::Error::ActionFailed(_)),
                expected == 3
            );
            assert_eq!(log.borrow().len(), expected);
            if expected == 3 {
                assert_eq!(log.borrow()[2], CGEventType::LeftMouseUp as u32);
            }
        }
    }

    #[test]
    fn failed_release_preparation_prevents_the_press() {
        let log = std::cell::RefCell::new(Vec::new());
        let result = click_path(
            MouseButton::Left,
            1,
            || Ok(()),
            |kind, _| {
                if matches!(kind, CGEventType::LeftMouseUp) {
                    return Err(computer_use::Error::Platform("creation failed".into()));
                }
                Ok(kind as u32)
            },
            |event| log.borrow_mut().push(event),
            |_| {},
        );
        assert!(result.is_err());
        assert_eq!(*log.borrow(), [CGEventType::MouseMoved as u32]);
    }

    // A menu that dismisses on deactivation must survive the gap between
    // the click, a fresh observation, and choosing an item in another call.
    #[test]
    fn dropdown_survives_between_background_actions() {
        use std::sync::atomic::{AtomicBool, Ordering};
        static MENU_OPEN: AtomicBool = AtomicBool::new(false);
        unsafe extern "C" fn lookup(_: i32, _: *mut Psn) -> i32 {
            0
        }
        unsafe extern "C" fn post(_: *const u8, record: *const u8) -> i32 {
            // SAFETY: the SkyLight bridge supplies a full event record.
            let record = unsafe { std::slice::from_raw_parts(record, RECORD_LEN) };
            if record[8] == 0x0d && record[0x8a] == 2 {
                MENU_OPEN.store(false, Ordering::SeqCst);
            }
            0
        }
        let sky = SkyLight {
            post_event_record: Some(post),
            process_for_pid: Some(lookup),
            set_window_location: None,
            front_process: None,
        };
        let turn = BackgroundFocus::default();
        {
            sky.focus(&turn, 42, 99, false).unwrap();
            MENU_OPEN.store(true, Ordering::SeqCst);
        }
        assert!(
            MENU_OPEN.load(Ordering::SeqCst),
            "dropdown dismissed before observation"
        );
        sky.focus(&turn, 42, 99, false).unwrap();
        sky.focus(&turn, 42, 100, false).unwrap();
        assert!(MENU_OPEN.load(Ordering::SeqCst), "popup changed window");
        turn.finish();
        assert!(!MENU_OPEN.load(Ordering::SeqCst));
        assert!(sky.focus(&turn, 42, 99, false).is_err());
    }

    #[test]
    fn a_background_menu_shortcut_invalidates_only_its_own_lease() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static POSTED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn lookup(_: i32, _: *mut Psn) -> i32 {
            0
        }
        unsafe extern "C" fn post(_: *const u8, _: *const u8) -> i32 {
            POSTED.fetch_add(1, Ordering::SeqCst);
            0
        }
        let sky = SkyLight {
            post_event_record: Some(post),
            process_for_pid: Some(lookup),
            set_window_location: None,
            front_process: None,
        };
        let turn = BackgroundFocus::default();
        let app = AppInfo::new("Google Chrome").with_pid(42);
        let menu = |id| {
            turn.menu_finished(InputTarget {
                app: &app,
                window: Some(&WindowInfo::new(
                    Some(id),
                    None,
                    Rect::new(10., 20., 300., 200.),
                )),
                delivery: Delivery::Background,
            })
        };
        sky.focus(&turn, 42, 99, false).unwrap();
        menu(100);
        sky.focus(&turn, 42, 99, false).unwrap();
        assert_eq!(POSTED.load(Ordering::SeqCst), 3);
        menu(99);
        assert_eq!(POSTED.load(Ordering::SeqCst), 3);
        sky.focus(&turn, 42, 99, false).unwrap();
        sky.focus(&turn, 42, 99, false).unwrap();
        assert_eq!(POSTED.load(Ordering::SeqCst), 6);
        turn.finish();
        menu(99);
        assert!(sky.focus(&turn, 42, 99, false).is_err());
        assert_eq!(POSTED.load(Ordering::SeqCst), 7);
    }

    #[test]
    fn relinquishing_focus_never_deactivates_a_user_owned_window() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static POSTED: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn front(_: *mut Psn) -> i16 {
            0
        }
        unsafe extern "C" fn post(_: *const u8, _: *const u8) -> i32 {
            POSTED.fetch_add(1, Ordering::SeqCst);
            0
        }
        let turn = BackgroundFocus::default();
        let guard = |psn| FocusGuard {
            post_record: post,
            relinquished: false,
            needs_activation: false,
            front_process: Some(front),
            pid: 42,
            psn,
            window_id: 99,
        };
        turn.0.lock().unwrap().current = Some(guard([1; 2]));
        turn.select(Some(42));
        assert_eq!(POSTED.load(Ordering::SeqCst), 0);
        turn.select(Some(43));
        assert_eq!(POSTED.load(Ordering::SeqCst), 1);
        turn.0.lock().unwrap().current = Some(guard([0; 2]));
        turn.select(Some(42));
        assert!(turn.0.lock().unwrap().current.is_none());
        turn.0.lock().unwrap().current = Some(guard([0; 2]));
        turn.finish();
        turn.finish();
        assert_eq!(POSTED.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn skylight_symbols_and_records_match_reference() {
        let sky = skylight();
        assert!(sky.post_event_record.is_some() && sky.process_for_pid.is_some());
        assert!(sky.front_process.is_some());
        assert!(sky.window_event_available());
        let a = activation_record(0x0102_0304, true);
        assert_eq!((a[0x04], a[0x08], a[0x8A]), (0xF8, 0x0D, 0x01));
        assert_eq!(&a[0x3C..0x40], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(activation_record(1, false)[0x8A], 0x02);
        let [k1, k2] = key_window_records(7);
        assert_eq!(
            (k1[0x08], k2[0x08], k1[0x3A], k1[0x3C]),
            (0x01, 0x02, 0x10, 7)
        );
        assert!(k1[0x20..0x30].iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn foreground_and_background_mouse_events_target_the_window_fields() {
        for active in [true, false] {
            let app = AppInfo::new("Editor").with_pid(42).with_active(active);
            let window = WindowInfo::new(Some(99), None, Rect::new(10., 20., 300., 200.));
            let sink = Sink::new(InputTarget {
                app: &app,
                window: Some(&window),
                delivery: Delivery::FocusedBackground,
            })
            .unwrap();
            let event = sink
                .event(
                    CGEventType::MouseMoved,
                    Point::new(120., 80.),
                    MouseButton::Left,
                    0,
                )
                .unwrap();
            assert_eq!((event.location().x, event.location().y), (120., 80.));
            assert_eq!(
                event.get_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE),
                0
            );
            assert_eq!(
                event.get_integer_value_field(EventField::MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER),
                99
            );
            assert_eq!(
                event.get_integer_value_field(
                    EventField::MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_THAT_CAN_HANDLE_THIS_EVENT
                ),
                99
            );
            stamp_timestamp(&event);
            assert_eq!(event.get_integer_value_field(field::TARGET_PID), 42);
            assert_eq!(event.get_integer_value_field(field::WINDOW_NUMBER), 99);
            assert_eq!(event.get_integer_value_field(field::SUBTYPE), 3);
            let number = |kind| {
                sink.event(kind, Point::new(120., 80.), MouseButton::Left, 1)
                    .unwrap()
                    .get_integer_value_field(EventField::MOUSE_EVENT_NUMBER)
            };
            let down = number(CGEventType::LeftMouseDown);
            assert!(down > 0);
            assert_eq!(number(CGEventType::LeftMouseDragged), down);
            assert_eq!(number(CGEventType::LeftMouseUp), down);
            assert_ne!(number(CGEventType::LeftMouseDown), down);
            extern "C" {
                fn CGEventGetWindowLocation(event: *const c_void) -> CGPoint;
                fn CGEventGetTimestamp(event: *const c_void) -> u64;
            }
            // SAFETY: `event` is live until after the getters return.
            let local = unsafe { CGEventGetWindowLocation(event.as_ptr().cast()) };
            assert_eq!((local.x, local.y), (110., 60.));
            let ts = unsafe { CGEventGetTimestamp(event.as_ptr().cast()) };
            let now = uptime_ns();
            assert!(ts > 0 && ts <= now && now - ts < 5_000_000_000);
        }
    }
}
