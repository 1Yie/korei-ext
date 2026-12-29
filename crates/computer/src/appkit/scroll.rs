use computer_use::{Delivery, Error, Point, Result, WindowInfo};
use core_graphics::{
    event::{CGEvent, CGEventTapLocation, CGEventType, CGMouseButton, ScrollEventUnit},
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
    stopped: impl Fn() -> bool,
) -> Result<()> {
    let check = || {
        super::pointer::check_target(target, stopped())?;
        crate::macos::input_access().map_err(|e| Error::Platform(e.to_string()))
    };
    check()?;
    let pid = target
        .app
        .pid
        .and_then(|id| i32::try_from(id).ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| Error::Platform("missing scroll target process".into()))?;
    let global = target.delivery == Delivery::Global;
    let source = CGEventSource::new(if global {
        CGEventSourceStateID::HIDSystemState
    } else {
        CGEventSourceStateID::CombinedSessionState
    })
    .map_err(|_| Error::Platform("could not create scroll source".into()))?;
    let window = if global {
        let event = CGEvent::new_mouse_event(
            source.clone(),
            CGEventType::MouseMoved,
            CGPoint::new(point.x, point.y),
            CGMouseButton::Left,
        )
        .map_err(|_| Error::Platform("could not position the pointer".into()))?;
        super::pointer::stamp_timestamp(&event);
        event.post(CGEventTapLocation::HID);
        std::thread::sleep(super::pointer::POINTER_SETTLE);
        None
    } else {
        Some(
            target
                .window
                .ok_or_else(|| Error::Platform("missing scroll target window".into()))?,
        )
    };
    let check_wheel = || {
        check()?;
        if let Some(window) = window {
            check_viewport(&super::sheet::stack(pid as u32), window, point)?;
        }
        Ok(())
    };
    send_steps(dx, dy, check_wheel, |x, y| {
        let event = wheel(&source, window, point, x, y)?;
        if global {
            event.post(CGEventTapLocation::HID);
        } else {
            event.post_to_pid(pid);
        }
        std::thread::sleep(Duration::from_millis(12));
        Ok(())
    })
}

fn check_viewport(windows: &[WindowInfo], window: &WindowInfo, point: Point) -> Result<()> {
    if !super::hit::visible_at(windows, window, point) {
        return Err(Error::Platform(
            "stale_target: scroll window moved or the point is covered. Inspect a fresh app screenshot.".into(),
        ));
    }
    Ok(())
}

fn send_steps(
    dx: f64,
    dy: f64,
    check: impl Fn() -> Result<()>,
    emit: impl Fn(i32, i32) -> Result<()>,
) -> Result<()> {
    // Match computer-use's pixel wheel cadence while bounding event count so
    // large step/page scrolls stay responsive instead of stalling for seconds.
    const MAX_WHEEL_EVENTS: f64 = 40.0;
    let steps = wheel_event_count(dx, dy, MAX_WHEEL_EVENTS);
    let delta = |d: f64, i: u32| (d * f64::from(i) / f64::from(steps)).round() as i32;
    for i in 1..=steps {
        let step = |d| delta(d, i) - delta(d, i - 1);
        if let Err(err) = check().and_then(|()| emit(step(dx), step(dy))) {
            if i == 1 {
                return Err(err);
            }
            // A partial wheel must never be replayed as an untouched request.
            return Err(Error::ActionFailed(format!(
                "Scroll interrupted after {} of {steps} wheel events. Check the visible result before continuing. {err}",
                i - 1
            )));
        }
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
    window: Option<&WindowInfo>,
    point: Point,
    dx: i32,
    dy: i32,
) -> Result<CGEvent> {
    let event = CGEvent::new_scroll_event(source.clone(), ScrollEventUnit::PIXEL, 2, -dy, -dx, 0)
        .map_err(|_| Error::Platform("could not create a scroll event".into()))?;
    super::pointer::stamp_timestamp(&event);
    event.set_location(CGPoint::new(point.x, point.y));
    let Some(window) = window else {
        return Ok(event);
    };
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
fn scroll_stops_between_events_and_preserves_integer_distance() {
    use std::cell::Cell;
    let total = Cell::new((0, 0));
    let emit = |x, y| {
        let (a, b) = total.get();
        total.set((a + x, b + y));
        Ok(())
    };
    send_steps(-19., 311., || Ok(()), emit).unwrap();
    assert_eq!(total.get(), (-19, 311));
    total.set((0, 0));
    assert!(send_steps(
        0.,
        300.,
        || {
            if total.get().1 >= 100 {
                return Err(Error::Platform("stopped".into()));
            }
            Ok(())
        },
        emit
    )
    .is_err());
    assert_eq!(total.get(), (0, 100));
}

#[test]
fn background_wheel_targets_the_snapshot_window() {
    let source = CGEventSource::new(CGEventSourceStateID::CombinedSessionState).unwrap();
    let window = WindowInfo::new(
        Some(42),
        None,
        computer_use::Rect::new(-800., 100., 700., 500.),
    );
    let event = wheel(&source, Some(&window), Point::new(-450., 300.), 0, 100).unwrap();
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

#[test]
fn session_89_stop_after_a_partial_wheel_is_not_a_safe_retry() {
    use std::cell::Cell;
    for after in [0, 1] {
        let sent = Cell::new(0);
        let result = send_steps(
            0.,
            567.,
            || {
                if sent.get() == after {
                    Err(Error::Platform("window covered".into()))
                } else {
                    Ok(())
                }
            },
            |_, _| {
                sent.set(sent.get() + 1);
                Ok(())
            },
        );
        assert_eq!(sent.get(), after);
        assert_eq!(
            matches!(result.unwrap_err(), Error::ActionFailed(_)),
            after > 0
        );
    }
}

#[test]
fn session_89_wheel_checks_the_viewport_even_during_delivery() {
    use computer_use::Rect;
    use std::cell::Cell;
    let frame = Rect::new(0., 25., 1710., 1012.);
    let point = Point::new(500. * 1710. / 1072., 25. + 400. * 1012. / 634.);
    let window = WindowInfo::new(Some(89), None, frame);
    let sibling = WindowInfo::new(Some(90), None, frame);
    let moved = WindowInfo::new(Some(89), None, frame.offset(1., 0.));
    let uncovered = [window.clone(), sibling.clone()];
    let covered = [sibling, window.clone()];
    assert!(check_viewport(&uncovered, &window, point).is_ok());
    for stack in [&covered[..], &[moved][..], &[]] {
        assert!(check_viewport(stack, &window, point).is_err());
    }
    let sent = Cell::new(0);
    let err = send_steps(
        0.,
        567.,
        || {
            check_viewport(
                if sent.get() == 0 {
                    &uncovered
                } else {
                    &covered
                },
                &window,
                point,
            )
        },
        |_, _| {
            sent.set(sent.get() + 1);
            Ok(())
        },
    )
    .unwrap_err();
    assert!(matches!(err, Error::ActionFailed(_)));
    assert_eq!(sent.get(), 1);
}
