//! Global desktop input is the pixel fallback for targets without an accessible
//! control. Only native Wayland needs its own injection path (libei).
use crate::{MouseButton, ScrollDir};
use anyhow::Result;

pub(crate) enum Input {
    Click([i32; 2], MouseButton, u32),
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
    pub async fn send(self) -> Result<()> {
        use computer_use::{Backend, Delivery, InputTarget, Point};
        let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let computer = crate::ui::native::computer()?;
            // An X11 desktop target has no PID. Passing the foreground PID
            // makes the Linux backend activate a window before every click.
            #[cfg(target_os = "linux")]
            let active = computer_use::AppInfo::new("X11 desktop");
            #[cfg(target_os = "macos")]
            let active = crate::appkit::global_target(computer.backend().list_apps()?)?;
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
                Self::Drag(from, to, duration_ms) => {
                    #[cfg(target_os = "macos")]
                    {
                        crate::appkit::drag(target, point(from), point(to), duration_ms)?;
                    }
                    #[cfg(not(target_os = "macos"))]
                    {
                        let _ = duration_ms;
                        backend.drag(target, point(from), point(to))?;
                    }
                }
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
