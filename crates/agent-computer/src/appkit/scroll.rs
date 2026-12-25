use computer_use::{Error, Point, Result, WindowInfo};
use core_graphics::{
    event::{CGEvent, ScrollEventUnit},
    event_source::{CGEventSource, CGEventSourceStateID},
    geometry::CGPoint,
};
use foreign_types::ForeignType;
use std::{ffi::c_void, sync::OnceLock, time::Duration};

// Like the native click backend, resolve the private window-local setter
// at runtime. A PID and global cursor location alone leave NSEvent.window nil.
type SetLocation = unsafe extern "C" fn(*mut c_void, CGPoint);
fn window_setter() -> Result<SetLocation> {
    static SET: OnceLock<Option<SetLocation>> = OnceLock::new();
    SET.get_or_init(|| {
        // SAFETY: CoreGraphics stays loaded for the process lifetime. Only
        // convert a non-null symbol matching CGEventSetWindowLocation's ABI.
        unsafe {
            let ptr = libc::dlsym(libc::RTLD_DEFAULT, c"CGEventSetWindowLocation".as_ptr());
            (!ptr.is_null()).then(|| std::mem::transmute::<*mut c_void, SetLocation>(ptr))
        }
    })
    .ok_or_else(|| {
        Error::Platform("window-local scrolling unavailable on this macOS version".into())
    })
}

pub(super) fn send(
    target: computer_use::InputTarget<'_>,
    point: Point,
    dx: f64,
    dy: f64,
) -> Result<()> {
    let pid = target
        .app
        .pid
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::Platform("missing scroll target process".into()))?;
    let window = target
        .window
        .ok_or_else(|| Error::Platform("missing scroll target window".into()))?;
    let source = CGEventSource::new(CGEventSourceStateID::CombinedSessionState)
        .map_err(|_| Error::Platform("could not create scroll source".into()))?;
    // Match computer-use's pixel wheel cadence while bounding event count so
    // large step/page scrolls stay responsive instead of stalling for seconds.
    const MAX_WHEEL_EVENTS: f64 = 40.0;
    let steps = wheel_event_count(dx, dy, MAX_WHEEL_EVENTS);
    let delta = |d: f64, i: u32| (d * f64::from(i) / f64::from(steps)).round() as i32;
    for i in 1..=steps {
        let step = |d| delta(d, i) - delta(d, i - 1);
        wheel(&source, window, point, step(dx), step(dy))?.post_to_pid(pid);
        std::thread::sleep(Duration::from_millis(12));
    }
    Ok(())
}

fn wheel_event_count(dx: f64, dy: f64, max_events: f64) -> u32 {
    (dx.abs().max(dy.abs()) / 120.)
        .ceil()
        .clamp(1.0, max_events) as u32
}

const WINDOW_NUMBER: u32 = 51;

fn wheel(
    source: &CGEventSource,
    window: &WindowInfo,
    point: Point,
    dx: i32,
    dy: i32,
) -> Result<CGEvent> {
    let event = CGEvent::new_scroll_event(source.clone(), ScrollEventUnit::PIXEL, 2, -dy, -dx, 0)
        .map_err(|_| Error::Platform("could not create a scroll event".into()))?;
    super::pointer::stamp_timestamp(&event);
    event.set_location(CGPoint::new(point.x, point.y));
    let id = window
        .id
        .and_then(|id| u32::try_from(id).ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::Platform("missing scroll target window number".into()))?;
    event.set_integer_value_field(WINDOW_NUMBER, i64::from(id));
    let local = CGPoint::new(
        point.x - window.frame.min_x(),
        point.y - window.frame.min_y(),
    );
    // SAFETY: event owns a live CGEvent for the duration of the call.
    unsafe { window_setter()?(event.as_ptr().cast(), local) };
    Ok(event)
}

#[test]
fn background_wheel_targets_the_snapshot_window() {
    let source = CGEventSource::new(CGEventSourceStateID::CombinedSessionState).unwrap();
    let window = WindowInfo::new(
        Some(42),
        None,
        computer_use::Rect::new(-800., 100., 700., 500.),
    );
    let event = wheel(&source, &window, Point::new(-450., 300.), 0, 100).unwrap();
    assert_eq!(event.get_integer_value_field(WINDOW_NUMBER), 42);
    extern "C" {
        fn CGEventGetWindowLocation(event: *const c_void) -> CGPoint;
        fn CGEventGetTimestamp(event: *const c_void) -> u64;
    }
    // SAFETY: the test owns the event until after the getters return.
    let local = unsafe { CGEventGetWindowLocation(event.as_ptr().cast()) };
    assert_eq!((local.x, local.y), (350., 200.));
    let ts = unsafe { CGEventGetTimestamp(event.as_ptr().cast()) };
    let now = super::pointer::uptime_ns();
    assert!(ts > 0 && ts <= now && now - ts < 5_000_000_000);
    assert_eq!((event.location().x, event.location().y), (-450., 300.));
    assert_eq!(
        event.get_integer_value_field(
            core_graphics::event::EventField::SCROLL_WHEEL_EVENT_POINT_DELTA_AXIS_1
        ),
        -100
    );
    assert_eq!(wheel_event_count(0., 300., 40.), 3);
    assert_eq!(wheel_event_count(0., 30_000., 40.), 40);
}
