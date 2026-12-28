//! macOS pointer input with a settle gap between positioning and pressing.
//!
//! Background window clicks must preserve `computer-use-rs`'s SkyLight
//! synthetic focus path (`SLPSPostEventRecordTo`, window fields,
//! `CGEventSetWindowLocation`, and the unfocused-window primer).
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
const PRIMER_DOWN_MS: u64 = 12;
const PRIMER_SETTLE_MS: u64 = 60;
const CLICK_DOWN_MS: u64 = 15;
const DOUBLE_CLICK_GAP_MS: u64 = 60;
const FOCUS_RELEASE_DELAY: Duration = Duration::from_millis(80);

const SKYLIGHT_PATH: &CStr = c"/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight";
const APP_SERVICES_PATH: &CStr =
    c"/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices";

mod field {
    pub(super) const GESTURE_PHASE: u32 = 0;
    pub(super) const CLICK_STATE: u32 = 1;
    pub(super) const BUTTON_NUMBER: u32 = 3;
    pub(super) const SUBTYPE: u32 = 7;
    pub(super) const TARGET_PID: u32 = 40;
    pub(super) const WINDOW_NUMBER: u32 = 51;
    // Field 58 is `CGEvent`'s timestamp in nanoseconds, not a click group.
    pub(super) const WINDOW_UNDER_POINTER: u32 = 91;
    pub(super) const HANDLING_WINDOW_UNDER_POINTER: u32 = 92;
}

type SetWindowLocation = unsafe extern "C" fn(*const c_void, f64, f64);
type PostEventRecord = unsafe extern "C" fn(*const u8, *const u8) -> i32;
type ProcessForPid = unsafe extern "C" fn(i32, *mut u8) -> i32;

struct SkyLight {
    set_window_location: Option<SetWindowLocation>,
    post_event_record: Option<PostEventRecord>,
    process_for_pid: Option<ProcessForPid>,
    lock: Mutex<()>,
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
            lock: Mutex::new(()),
        }
    }

    fn focus_available(&self) -> bool {
        self.post_event_record.is_some() && self.process_for_pid.is_some()
    }

    fn window_event_available(&self) -> bool {
        self.set_window_location.is_some()
    }

    fn focus(&self, pid: i32, window_id: u32) -> Result<Option<FocusGuard<'_>>> {
        let (Some(process_for_pid), true) = (self.process_for_pid, self.focus_available()) else {
            return Ok(None);
        };
        let lock = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut psn = [0u8; 8];
        // SAFETY: `psn` is an 8-byte ProcessSerialNumber out-buffer.
        let status = unsafe { process_for_pid(pid, psn.as_mut_ptr()) };
        if status != 0 {
            return Err(computer_use::Error::Platform(format!(
                "could not resolve pid {pid} to a process (OSStatus {status})"
            )));
        }
        let guard = FocusGuard {
            sky: self,
            psn,
            window_id,
            _lock: lock,
        };
        guard.post(&activation_record(window_id, true))?;
        thread::sleep(FOCUS_SETTLE);
        for record in key_window_records(window_id) {
            guard.post(&record)?;
        }
        thread::sleep(FOCUS_SETTLE);
        Ok(Some(guard))
    }

    #[allow(clippy::too_many_arguments)]
    fn stamp(
        &self,
        event: &CGEvent,
        pid: i32,
        window_id: u32,
        local: Point,
        button_number: i64,
        click_state: i64,
        phase: i64,
    ) {
        let Some(locate) = self.set_window_location else {
            return;
        };
        let window = i64::from(window_id);
        for (key, value) in [
            (field::GESTURE_PHASE, phase),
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
        unsafe { locate(event.as_ptr().cast(), local.x, local.y) };
    }

    fn post_to_pid(&self, pid: i32, event: &CGEvent) {
        // `CGEventPostToPid` is the same underlying symbol as `SLEventPostToPid`.
        // Post once so Chromium/AppKit never receives duplicate down/up pairs.
        event.post_to_pid(pid);
    }
}

struct FocusGuard<'a> {
    sky: &'a SkyLight,
    psn: [u8; 8],
    window_id: u32,
    _lock: std::sync::MutexGuard<'a, ()>,
}

impl FocusGuard<'_> {
    fn post(&self, record: &[u8; RECORD_LEN]) -> Result<()> {
        let Some(post) = self.sky.post_event_record else {
            return Ok(());
        };
        // SAFETY: `psn` is an 8-byte PSN and `record` is a full 0xF8-byte event record.
        let status = unsafe { post(self.psn.as_ptr(), record.as_ptr()) };
        if status == 0 {
            Ok(())
        } else {
            Err(computer_use::Error::Platform(format!(
                "synthetic focus record failed (OSStatus {status})"
            )))
        }
    }
}

impl Drop for FocusGuard<'_> {
    fn drop(&mut self) {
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

#[derive(Clone, Copy, Debug)]
struct MouseStep {
    kind: CGEventType,
    screen: Point,
    local: Point,
    button: CGMouseButton,
    button_number: i64,
    clicks: i64,
    phase: i64,
    wait_after: Duration,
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

fn click_steps(button: MouseButton, count: u32) -> Vec<MouseStep> {
    let (down, up, cg_button, button_number) = button_spec(button);
    let origin = Point::new(0.0, 0.0);
    let mut steps = Vec::with_capacity(1 + count.max(1) as usize * 2);
    steps.push(MouseStep {
        kind: CGEventType::MouseMoved,
        screen: origin,
        local: origin,
        button: cg_button,
        button_number,
        clicks: 0,
        phase: 2,
        wait_after: POINTER_SETTLE,
    });
    for n in 1..=i64::from(count.max(1)) {
        steps.push(MouseStep {
            kind: down,
            screen: origin,
            local: origin,
            button: cg_button,
            button_number,
            clicks: n,
            phase: 3,
            wait_after: EVENT_GAP,
        });
        steps.push(MouseStep {
            kind: up,
            screen: origin,
            local: origin,
            button: cg_button,
            button_number,
            clicks: n,
            phase: 3,
            wait_after: EVENT_GAP,
        });
    }
    steps
}

fn background_click_steps(
    screen: Point,
    local: Point,
    button: MouseButton,
    count: u32,
) -> Vec<MouseStep> {
    let (down, up, cg_button, button_number) = button_spec(button);
    let count = count.max(1);
    let primer = Point::new(-1.0, -1.0);
    let mut steps = Vec::with_capacity(3 + count as usize * 2);
    steps.push(MouseStep {
        kind: CGEventType::MouseMoved,
        screen,
        local,
        button: cg_button,
        button_number,
        clicks: 0,
        phase: 2,
        wait_after: POINTER_SETTLE,
    });
    // An unfocused Chromium/AppKit window often ignores the first real press
    // unless a primer down/up wakes its responder chain.
    if button == MouseButton::Left && count <= 2 {
        steps.push(MouseStep {
            kind: CGEventType::LeftMouseDown,
            screen: primer,
            local: primer,
            button: CGMouseButton::Left,
            button_number: 0,
            clicks: 1,
            phase: 1,
            wait_after: Duration::from_millis(PRIMER_DOWN_MS),
        });
        steps.push(MouseStep {
            kind: CGEventType::LeftMouseUp,
            screen: primer,
            local: primer,
            button: CGMouseButton::Left,
            button_number: 0,
            clicks: 1,
            phase: 2,
            wait_after: Duration::from_millis(PRIMER_SETTLE_MS),
        });
    }
    for n in 1..=i64::from(count) {
        steps.push(MouseStep {
            kind: down,
            screen,
            local,
            button: cg_button,
            button_number,
            clicks: n,
            phase: 3,
            wait_after: Duration::from_millis(CLICK_DOWN_MS),
        });
        steps.push(MouseStep {
            kind: up,
            screen,
            local,
            button: cg_button,
            button_number,
            clicks: n,
            phase: 3,
            wait_after: if n < i64::from(count) {
                Duration::from_millis(DOUBLE_CLICK_GAP_MS)
            } else {
                Duration::ZERO
            },
        });
    }
    steps
}

fn background_window(target: InputTarget<'_>) -> Option<(i32, &WindowInfo, u32)> {
    if target.delivery != Delivery::FocusedBackground {
        return None;
    }
    let pid = target.app.pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0)?;
    let window = target.window?;
    let window_id = window.id.and_then(|id| u32::try_from(id).ok()).filter(|&id| id > 0)?;
    let front = frontmost_pid();
    let unfocused = front.map_or(!target.app.is_active, |active_pid| active_pid != pid);
    unfocused.then_some((pid, window, window_id))
}

struct Sink {
    pid: Option<i32>,
    window: Option<i64>,
    source: CGEventSource,
}

impl Sink {
    fn new(target: InputTarget<'_>) -> Result<Self> {
        let pid = match target.delivery {
            Delivery::Background | Delivery::FocusedBackground => Some(
                target
                    .app
                    .pid
                    .and_then(|p| i32::try_from(p).ok())
                    .filter(|&p| p > 0)
                    .ok_or_else(|| {
                        computer_use::Error::Platform(format!("{} is not running", target.app.name))
                    })?,
            ),
            _ => None,
        };
        let state = if pid.is_some() {
            CGEventSourceStateID::CombinedSessionState
        } else {
            CGEventSourceStateID::HIDSystemState
        };
        let source = CGEventSource::new(state)
            .map_err(|_| computer_use::Error::Platform("could not create a CGEventSource".into()))?;
        let window = target
            .window
            .and_then(|w| w.id)
            .and_then(|id| i64::try_from(id).ok());
        Ok(Self {
            pid,
            window,
            source,
        })
    }

    fn event(
        &self,
        kind: CGEventType,
        point: Point,
        button: CGMouseButton,
        clicks: i64,
    ) -> Result<CGEvent> {
        let event = CGEvent::new_mouse_event(
            self.source.clone(),
            kind,
            CGPoint::new(point.x, point.y),
            button,
        )
        .map_err(|_| computer_use::Error::Platform("could not create a mouse event".into()))?;
        stamp_timestamp(&event);
        event.set_integer_value_field(EventField::MOUSE_EVENT_CLICK_STATE, clicks);
        if let Some(window) = self.window {
            event.set_integer_value_field(EventField::MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER, window);
            event.set_integer_value_field(
                EventField::MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_THAT_CAN_HANDLE_THIS_EVENT,
                window,
            );
        }
        Ok(event)
    }

    fn mouse(
        &self,
        kind: CGEventType,
        point: Point,
        button: CGMouseButton,
        clicks: i64,
    ) -> Result<()> {
        let event = self.event(kind, point, button, clicks)?;
        match self.pid {
            Some(pid) => event.post_to_pid(pid),
            None => event.post(CGEventTapLocation::HID),
        }
        Ok(())
    }
}

pub(super) fn click(
    target: InputTarget<'_>,
    point: Point,
    button: MouseButton,
    count: u32,
) -> Result<()> {
    let sky = skylight();
    if sky.focus_available() && sky.window_event_available() {
        if let Some((pid, window, window_id)) = background_window(target) {
            let local = Point::new(point.x - window.frame.min_x(), point.y - window.frame.min_y());
            let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState).map_err(|_| {
                computer_use::Error::Platform("could not create a CGEventSource".into())
            })?;
            let _focus = sky.focus(pid, window_id)?;
            for step in background_click_steps(point, local, button, count) {
                let event = CGEvent::new_mouse_event(
                    source.clone(),
                    step.kind,
                    CGPoint::new(step.screen.x, step.screen.y),
                    step.button,
                )
                .map_err(|_| {
                    computer_use::Error::Platform("could not create a mouse event".into())
                })?;
                stamp_timestamp(&event);
                sky.stamp(
                    &event,
                    pid,
                    window_id,
                    step.local,
                    step.button_number,
                    step.clicks,
                    step.phase,
                );
                sky.post_to_pid(pid, &event);
                if !step.wait_after.is_zero() {
                    thread::sleep(step.wait_after);
                }
            }
            // Let asynchronous renderers consume the final mouse-up before focus is released.
            thread::sleep(FOCUS_RELEASE_DELAY);
            return Ok(());
        }
    }
    let sink = Sink::new(target)?;
    for step in click_steps(button, count) {
        sink.mouse(step.kind, point, step.button, step.clicks)?;
        if !step.wait_after.is_zero() {
            thread::sleep(step.wait_after);
        }
    }
    Ok(())
}

pub(crate) fn drag(
    target: InputTarget<'_>,
    from: Point,
    to: Point,
    duration_ms: Option<u64>,
) -> Result<()> {
    let (steps, step_wait) = drag_plan(duration_ms);
    let sky = skylight();
    if sky.focus_available() && sky.window_event_available() {
        if let Some((pid, window, window_id)) = background_window(target) {
            let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState).map_err(|_| {
                computer_use::Error::Platform("could not create a CGEventSource".into())
            })?;
            let local = |p: Point| Point::new(p.x - window.frame.min_x(), p.y - window.frame.min_y());
            let emit = |kind, p: Point, clicks, phase| -> Result<()> {
                let event = CGEvent::new_mouse_event(
                    source.clone(),
                    kind,
                    CGPoint::new(p.x, p.y),
                    CGMouseButton::Left,
                )
                .map_err(|_| {
                    computer_use::Error::Platform("could not create a mouse event".into())
                })?;
                stamp_timestamp(&event);
                sky.stamp(&event, pid, window_id, local(p), 0, clicks, phase);
                sky.post_to_pid(pid, &event);
                Ok(())
            };
            let _focus = sky.focus(pid, window_id)?;
            emit(CGEventType::MouseMoved, from, 0, 2)?;
            thread::sleep(POINTER_SETTLE);
            emit(CGEventType::LeftMouseDown, from, 1, 3)?;
            thread::sleep(EVENT_GAP * 4);
            for step in 1..=steps {
                let point = from.lerp(to, f64::from(step) / f64::from(steps));
                emit(CGEventType::LeftMouseDragged, point, 1, 3)?;
                thread::sleep(step_wait);
            }
            thread::sleep(EVENT_GAP * 4);
            emit(CGEventType::LeftMouseUp, to, 1, 3)?;
            thread::sleep(FOCUS_RELEASE_DELAY);
            return Ok(());
        }
    }
    let sink = Sink::new(target)?;
    sink.mouse(CGEventType::MouseMoved, from, CGMouseButton::Left, 0)?;
    thread::sleep(POINTER_SETTLE);
    sink.mouse(CGEventType::LeftMouseDown, from, CGMouseButton::Left, 1)?;
    thread::sleep(EVENT_GAP * 4);
    for step in 1..=steps {
        let point = from.lerp(to, f64::from(step) / f64::from(steps));
        sink.mouse(CGEventType::LeftMouseDragged, point, CGMouseButton::Left, 1)?;
        thread::sleep(step_wait);
    }
    thread::sleep(EVENT_GAP * 4);
    sink.mouse(CGEventType::LeftMouseUp, to, CGMouseButton::Left, 1)
}

/// Emit a background pointer move targeted at a specific window without
/// moving the user's real cursor or stealing focus.
pub(crate) fn hover(app: &computer_use::AppInfo, window: &WindowInfo, point: Point) -> Result<()> {
    let sky = skylight();
    let pid = app.pid.and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0);
    let window_id = window.id.and_then(|id| u32::try_from(id).ok()).filter(|&id| id > 0);
    if let (Some(pid), Some(window_id), true) = (pid, window_id, sky.window_event_available()) {
        let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState).map_err(|_| {
            computer_use::Error::Platform("could not create a CGEventSource".into())
        })?;
        let event = CGEvent::new_mouse_event(
            source,
            CGEventType::MouseMoved,
            CGPoint::new(point.x, point.y),
            CGMouseButton::Left,
        )
        .map_err(|_| computer_use::Error::Platform("could not create a mouse event".into()))?;
        stamp_timestamp(&event);
        let local = Point::new(point.x - window.frame.min_x(), point.y - window.frame.min_y());
        sky.stamp(&event, pid, window_id, local, 0, 0, 2);
        sky.post_to_pid(pid, &event);
        return Ok(());
    }
    let target = InputTarget {
        app,
        window: Some(window),
        delivery: Delivery::FocusedBackground,
    };
    let sink = Sink::new(target)?;
    sink.mouse(CGEventType::MouseMoved, point, CGMouseButton::Left, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_use::{AppInfo, Rect};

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
    fn click_settles_once_after_move_before_pressing() {
        let single = click_steps(MouseButton::Left, 1);
        assert_eq!(single.len(), 3);
        assert_eq!(single[0].wait_after, POINTER_SETTLE);
        assert_eq!(single[0].clicks, 0);
        assert!(matches!(single[0].kind, CGEventType::MouseMoved));
        assert!(matches!(single[1].kind, CGEventType::LeftMouseDown));
        assert_eq!(single[1].clicks, 1);
        assert_eq!(single[1].wait_after, EVENT_GAP);
        assert!(matches!(single[2].kind, CGEventType::LeftMouseUp));
        assert_eq!(single[2].clicks, 1);

        let double = click_steps(MouseButton::Left, 2);
        assert_eq!(double.len(), 5);
        assert_eq!(double[0].wait_after, POINTER_SETTLE);
        // Keep double-click cadence tight so macOS groups both presses.
        assert_eq!(double[1].wait_after, EVENT_GAP);
        assert_eq!(double[2].wait_after, EVENT_GAP);
        assert_eq!(double[3].clicks, 2);
        assert_eq!(double[4].clicks, 2);
    }

    #[test]
    fn background_click_keeps_primer_and_settle_delays() {
        let screen = Point::new(200.0, 150.0);
        let local = Point::new(100.0, 50.0);
        let single = background_click_steps(screen, local, MouseButton::Left, 1);
        assert_eq!(single.len(), 5);
        assert!(matches!(single[0].kind, CGEventType::MouseMoved));
        assert_eq!(single[0].wait_after, POINTER_SETTLE);
        assert!(matches!(single[1].kind, CGEventType::LeftMouseDown));
        assert_eq!(single[1].screen, Point::new(-1.0, -1.0));
        assert_eq!(single[1].phase, 1);
        assert!(matches!(single[2].kind, CGEventType::LeftMouseUp));
        assert_eq!(single[2].wait_after, Duration::from_millis(PRIMER_SETTLE_MS));
        assert!(matches!(single[3].kind, CGEventType::LeftMouseDown));
        assert_eq!(single[3].screen, screen);
        assert_eq!(single[3].local, local);
        assert_eq!(single[3].phase, 3);
        assert_eq!(single[3].wait_after, Duration::from_millis(CLICK_DOWN_MS));
        assert!(matches!(single[4].kind, CGEventType::LeftMouseUp));

        let double = background_click_steps(screen, local, MouseButton::Left, 2);
        assert_eq!(double.len(), 7);
        assert_eq!(double[4].wait_after, Duration::from_millis(DOUBLE_CLICK_GAP_MS));
        assert_eq!(double[5].clicks, 2);

        let right = background_click_steps(screen, local, MouseButton::Right, 1);
        assert_eq!(right.len(), 3);
        assert!(matches!(right[1].kind, CGEventType::RightMouseDown));
        assert_eq!(right[1].button_number, 1);
    }

    #[test]
    fn skylight_symbols_and_records_match_reference() {
        let sky = skylight();
        assert!(sky.focus_available());
        assert!(sky.window_event_available());
        let a = activation_record(0x0102_0304, true);
        assert_eq!((a[0x04], a[0x08], a[0x8A]), (0xF8, 0x0D, 0x01));
        assert_eq!(&a[0x3C..0x40], &[0x04, 0x03, 0x02, 0x01]);
        assert_eq!(activation_record(1, false)[0x8A], 0x02);
        let [k1, k2] = key_window_records(7);
        assert_eq!((k1[0x08], k2[0x08], k1[0x3A], k1[0x3C]), (0x01, 0x02, 0x10, 7));
        assert!(k1[0x20..0x30].iter().all(|&b| b == 0xFF));
    }

    #[test]
    fn background_mouse_event_targets_the_window_fields() {
        let app = AppInfo::new("Editor").with_pid(42);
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
                CGMouseButton::Left,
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
        skylight().stamp(&event, 42, 99, Point::new(110., 60.), 0, 1, 3);
        assert_eq!(event.get_integer_value_field(field::TARGET_PID), 42);
        assert_eq!(event.get_integer_value_field(field::WINDOW_NUMBER), 99);
        assert_eq!(event.get_integer_value_field(field::GESTURE_PHASE), 3);
        assert_eq!(event.get_integer_value_field(field::SUBTYPE), 3);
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
