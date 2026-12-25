//! macOS pointer input with a settle gap between positioning and pressing.
//! `computer-use-rs` emits `MouseMoved` immediately before `MouseDown`,
//! which causes apps with hover tracking or async hit-testing to drop clicks.
use computer_use::{Delivery, InputTarget, MouseButton, Point, Result, WindowInfo};
use core_graphics::{
    event::{CGEvent, CGEventType, CGMouseButton, EventField},
    event_source::{CGEventSource, CGEventSourceStateID},
    geometry::CGPoint,
};
use std::time::Duration;

/// Allow AppKit tracking areas and Chromium/Electron hit-testing to settle
/// after moving before a press or drag starts (~3-4 frames at 60 Hz).
pub(super) const POINTER_SETTLE: Duration = Duration::from_millis(60);
const EVENT_GAP: Duration = Duration::from_millis(12);
const DRAG_STEPS: u32 = 24;

#[derive(Clone, Copy, Debug)]
struct MouseStep {
    kind: CGEventType,
    button: CGMouseButton,
    clicks: i64,
    wait_after: Duration,
}

fn button_spec(button: MouseButton) -> (CGEventType, CGEventType, CGMouseButton) {
    match button {
        MouseButton::Right => (
            CGEventType::RightMouseDown,
            CGEventType::RightMouseUp,
            CGMouseButton::Right,
        ),
        MouseButton::Middle => (
            CGEventType::OtherMouseDown,
            CGEventType::OtherMouseUp,
            CGMouseButton::Center,
        ),
        MouseButton::Left | _ => (
            CGEventType::LeftMouseDown,
            CGEventType::LeftMouseUp,
            CGMouseButton::Left,
        ),
    }
}

fn click_steps(button: MouseButton, count: u32) -> Vec<MouseStep> {
    let (down, up, cg_button) = button_spec(button);
    let mut steps = Vec::with_capacity(1 + count.max(1) as usize * 2);
    steps.push(MouseStep {
        kind: CGEventType::MouseMoved,
        button: cg_button,
        clicks: 0,
        wait_after: POINTER_SETTLE,
    });
    for n in 1..=i64::from(count.max(1)) {
        steps.push(MouseStep {
            kind: down,
            button: cg_button,
            clicks: n,
            wait_after: EVENT_GAP,
        });
        steps.push(MouseStep {
            kind: up,
            button: cg_button,
            clicks: n,
            wait_after: EVENT_GAP,
        });
    }
    steps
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
            Delivery::Global | _ => None,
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
            None => event.post(core_graphics::event::CGEventTapLocation::HID),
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
    let sink = Sink::new(target)?;
    for step in click_steps(button, count) {
        sink.mouse(step.kind, point, step.button, step.clicks)?;
        if !step.wait_after.is_zero() {
            std::thread::sleep(step.wait_after);
        }
    }
    Ok(())
}

pub(super) fn drag(target: InputTarget<'_>, from: Point, to: Point) -> Result<()> {
    let sink = Sink::new(target)?;
    sink.mouse(CGEventType::MouseMoved, from, CGMouseButton::Left, 0)?;
    std::thread::sleep(POINTER_SETTLE);
    sink.mouse(CGEventType::LeftMouseDown, from, CGMouseButton::Left, 1)?;
    std::thread::sleep(EVENT_GAP * 4);
    for step in 1..=DRAG_STEPS {
        let point = from.lerp(to, f64::from(step) / f64::from(DRAG_STEPS));
        sink.mouse(CGEventType::LeftMouseDragged, point, CGMouseButton::Left, 1)?;
        std::thread::sleep(EVENT_GAP);
    }
    std::thread::sleep(EVENT_GAP * 4);
    sink.mouse(CGEventType::LeftMouseUp, to, CGMouseButton::Left, 1)
}

/// Emit a background pointer move targeted at a specific window without
/// moving the user's real cursor or stealing focus.
pub(crate) fn hover(app: &computer_use::AppInfo, window: &WindowInfo, point: Point) -> Result<()> {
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
    }
}
