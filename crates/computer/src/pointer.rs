//! Desktop coordinates in native units. No input survives a dropped caller.
use anyhow::{ensure, Result};
use std::time::{Duration, Instant};

pub(crate) type Position = [i32; 2];

pub(crate) trait Pointer: Send {
    fn motion(&self, at: Position) -> Result<()>;
    fn button(&self, down: bool) -> Result<()>;
}

pub(crate) fn travel(
    pointer: &dyn Pointer,
    from: Position,
    to: Position,
    duration: Option<u64>,
    mut stopped: impl FnMut() -> bool,
) -> Result<()> {
    let duration = Duration::from_millis(duration.unwrap_or(288).clamp(1, 10000));
    let frames = duration.as_millis().div_ceil(16) as u32;
    ensure!(!stopped(), "drag cancelled");
    pointer.motion(from)?;
    ensure!(!stopped(), "drag cancelled");
    let release = crate::keys::Release::new(|| pointer.button(false));
    pointer.button(true)?;
    let start = Instant::now();
    for frame in 1..=frames {
        std::thread::sleep((duration * frame / frames).saturating_sub(start.elapsed()));
        ensure!(!stopped(), "drag cancelled");
        let pos = std::array::from_fn(|axis| {
            let start = f64::from(from[axis]);
            (start + (f64::from(to[axis]) - start) * f64::from(frame) / f64::from(frames)).round()
                as i32
        });
        pointer.motion(pos)?;
    }
    release.finish()
}

pub(crate) async fn drag(
    pointer: impl Pointer + 'static,
    from: Position,
    to: Position,
    duration: Option<u64>,
) -> Result<()> {
    let (signal, _guard) = tokio::sync::oneshot::channel::<()>();
    tokio::task::spawn_blocking(move || travel(&pointer, from, to, duration, || signal.is_closed()))
        .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    #[derive(Default)]
    struct Mock(RefCell<Vec<Position>>);
    impl Pointer for Mock {
        fn motion(&self, at: Position) -> Result<()> {
            ensure!(at[0] != 13, "motion failure");
            self.0.borrow_mut().push(at);
            Ok(())
        }
        fn button(&self, down: bool) -> Result<()> {
            self.0
                .borrow_mut()
                .push(if down { [-1, 0] } else { [-2, 0] });
            Ok(())
        }
    }
    #[test]
    fn release_on_cancellation_or_motion_failure() {
        for end in [13, 25] {
            let m = Mock::default();
            assert!(travel(&m, [0, 0], [end, 0], Some(1), || end == 25
                && m.0.borrow().len() > 1)
            .is_err());
            assert_eq!(&*m.0.borrow(), &[[0, 0], [-1, 0], [-2, 0]]);
        }
    }
    #[test]
    fn reaches_destination_after_requested_time() {
        let m = Mock::default();
        let start = Instant::now();
        travel(&m, [0, 0], [40, -10], Some(20), || false).unwrap();
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert_eq!(
            &*m.0.borrow(),
            &[[0, 0], [-1, 0], [20, -5], [40, -10], [-2, 0]]
        );
    }
}
