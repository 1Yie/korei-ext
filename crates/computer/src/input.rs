//! Global desktop input is the pixel fallback for targets without an accessible
//! control. Only native Wayland needs its own injection path (libei).
use crate::{MouseButton, ScrollDir};
use anyhow::Result;

#[cfg(target_os = "macos")]
struct CancelOnDrop(std::sync::Arc<std::sync::atomic::AtomicBool>);

#[cfg(target_os = "macos")]
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::Release);
    }
}

/// Never authorize typing just because a click was posted. Read only the
/// current focus and geometry, without taking a screenshot or emitting text.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) async fn verify_focus_at((pid, window): (u32, u64), [x, y]: [i32; 2]) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        use computer_use::{CaptureOptions, ElementStates, Point};
        let mut c = crate::ui::native::computer()?;
        let options = CaptureOptions::default()
            .launch_if_needed(false)
            .include_screenshot(false)
            .include_tree(true)
            .max_nodes(crate::ui::MAX_NODES)
            .max_depth(crate::ui::MAX_DEPTH)
            .text_limit(Some(0));
        let state = c.get_app_state(&format!("pid:{pid}"), &options)?;
        anyhow::ensure!(
            state.app.is_active && state.app.pid == Some(pid) && state.window.id == Some(window),
            "foreground window changed after click"
        );
        #[cfg(target_os = "macos")]
        anyhow::ensure!(
            crate::appkit::focused_window_id(pid) == Some(window),
            "target window lost keyboard focus"
        );
        let point = Point::new(x.into(), y.into());
        let matches = state.focused_element().is_some_and(|focus| {
            if focus.states.intersects(ElementStates::OFFSCREEN | ElementStates::DISABLED)
                || !focus.frame.is_some_and(|rect| rect.contains(point))
            {
                return false;
            }
            let mut hit = state.element_at(point);
            while let Some(element) = hit {
                if element.index == focus.index {
                    return focus.parent.is_some() || focus.states.contains(ElementStates::EDITABLE);
                }
                if !focus.states.contains(ElementStates::EDITABLE) || element.primary_action().is_some() {
                    break;
                }
                hit = element.parent.filter(|&i| i < element.index).and_then(|i| state.element(i));
            }
            false
        });
        anyhow::ensure!(matches, "cannot verify keyboard focus at the clicked point; inspect the target with ui_snapshot");
        Ok(())
    }).await?
}

pub(crate) enum Input {
    Click([i32; 2], MouseButton, u32),
    #[cfg(any(target_os = "macos", feature = "check-macos"))]
    Drag([i32; 2], [i32; 2], Option<u64>),
    Type(String),
    Key(String),
    Scroll([i32; 2], ScrollDir, i32),
}

pub(crate) fn scroll_delta(dir: ScrollDir, amount: i32) -> (f64, f64) {
    let notch = if cfg!(target_os = "linux") {
        64.0
    } else {
        60.0
    };
    let n = f64::from(amount.clamp(1, 500)) * notch;
    match dir {
        ScrollDir::Up => (0., -n),
        ScrollDir::Down => (0., n),
        ScrollDir::Left => (-n, 0.),
        ScrollDir::Right => (n, 0.),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl Input {
    #[cfg(any(not(target_os = "macos"), test))]
    pub async fn send(self) -> Result<()> {
        #[cfg(target_os = "macos")]
        return self.send_bound(None, Default::default()).await;
        #[cfg(not(target_os = "macos"))]
        self.send_bound().await
    }

    pub(crate) async fn send_bound(
        self,
        #[cfg(target_os = "macos")] expected: Option<(u32, u64)>,
        #[cfg(target_os = "macos")] dispatch: crate::ui::DispatchGuard,
    ) -> Result<()> {
        use computer_use::{Backend, Delivery, InputTarget, Point};
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        #[cfg(target_os = "macos")]
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        #[cfg(target_os = "macos")]
        let _stop = CancelOnDrop(cancel.clone());
        tokio::task::spawn_blocking(move || {
            #[cfg(target_os = "macos")]
            let computer = {
                let mut backend = crate::appkit::GuiBackend::default().with_cancel(cancel);
                backend.foreground = expected;
                backend.dispatch = dispatch;
                computer_use::Computer::with_backend(backend)
            };
            #[cfg(not(target_os = "macos"))]
            let computer = crate::ui::native::computer()?;
            // An X11 desktop target has no PID. Passing the foreground PID
            // makes the Linux backend activate a window before every click.
            #[cfg(target_os = "linux")]
            let active = computer_use::AppInfo::new("X11 desktop");
            #[cfg(target_os = "macos")]
            let active = crate::appkit::global_target(computer.backend().list_apps()?)?;
            #[cfg(target_os = "macos")]
            if let Some(expected) = expected {
                crate::macos::verify_global(
                    expected,
                    active.pid.unwrap_or_default(),
                    crate::appkit::foreground_window(expected.0),
                )?;
                computer.backend().check_running()?;
            }
            #[cfg(target_os = "windows")]
            let active = computer
                .backend()
                .list_apps()?
                .into_iter()
                .find(|a| a.is_running && a.is_active && a.pid.is_some())
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "no active application; use ui_snapshot and name the target app"
                    )
                })?;
            let backend = computer.backend();
            let target = InputTarget {
                app: &active,
                window: None,
                delivery: Delivery::Global,
            };
            let point = |[x, y]: [i32; 2]| Point::new(x.into(), y.into());
            if lifetime.is_closed() {
                anyhow::bail!("desktop control stopped")
            }
            match self {
                Self::Click(at, button, count) => {
                    backend.click(target, point(at), button.into(), count)?
                }
                #[cfg(target_os = "macos")]
                Self::Drag(from, to, duration_ms) => {
                    crate::appkit::drag(
                        &Default::default(),
                        target,
                        point(from),
                        point(to),
                        duration_ms,
                        || lifetime.is_closed() || backend.check_running().is_err(),
                    )?;
                }
                #[cfg(all(feature = "check-macos", not(target_os = "macos")))]
                Self::Drag(_, _, _) => anyhow::bail!("macOS drag is unavailable on this platform"),
                Self::Type(text) => backend.type_text(target, &text)?,
                Self::Key(key) => backend.press_key(target, &key.parse()?)?,
                Self::Scroll(at, dir, amount) => {
                    let (x, y) = scroll_delta(dir, amount);
                    backend.scroll(target, point(at), x, y)?;
                }
            }
            Ok(())
        })
        .await?
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl From<MouseButton> for computer_use::MouseButton {
    fn from(button: MouseButton) -> Self {
        match button {
            MouseButton::Left => Self::Left,
            MouseButton::Right => Self::Right,
            MouseButton::Middle => Self::Middle,
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
impl Input {
    pub async fn send(self) -> Result<()> {
        anyhow::bail!("computer-use-rs does not support this OS")
    }
}
