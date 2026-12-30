//! macOS desktop backend — `CGEvent` for synthetic input and the built-in
//! `screencapture` binary for captures.
//!
//! `screencapture` is a system tool (`/usr/sbin/screencapture`) like `scrot`
//! on Linux — no crate needed, and it already returns a PNG. Input goes
//! through `core-graphics`' `CGEventPost`, the same API `xdotool` maps to on
//! X11.
//!
//! **Permissions are the gate.** macOS requires *Screen Recording* for the
//! capture to see the desktop and *Accessibility* for `CGEventPost` to reach
//! other apps. Both are granted in System Settings → Privacy & Security.
//! Screen recording access is checked at capture time.
//! Input permission is checked before the in-app approval and before posting.
//!
//! Coordinate space is screenshot-space like every backend — see
//! [`traits::Capture`].

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use image::GenericImageView;

use crate::input::Input;
use crate::traits::{
    fit_dimensions, Capture, DesktopBackend, MouseButton, ScreenshotMeta, ScrollDir, MAX_EDGE,
};

// Held chords and pointer movement bypass Input::send.
#[cfg(target_os = "macos")]
async fn require_external_target() -> Result<u32> {
    tokio::task::spawn_blocking(|| {
        crate::appkit::global_target(crate::ui::native::computer()?.list_apps()?)?
            .pid
            .ok_or_else(|| anyhow!("missing external foreground process"))
    })
    .await?
}

#[cfg(target_os = "macos")]
pub(crate) fn verify_global(expected: (u32, u64), active: u32, window: Option<u64>) -> Result<()> {
    anyhow::ensure!(
        active != std::process::id() && expected.0 == active && window == Some(expected.1),
        "foreground window changed before dispatch"
    );
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn global_sender_requires_the_original_process_and_window() {
    let a = std::process::id() + 1;
    assert!(verify_global((a, 101), a, Some(101)).is_ok());
    assert!(verify_global((a, 101), a + 1, Some(101)).is_err());
    assert!(verify_global((a, 101), a, Some(202)).is_err());
    assert!(verify_global((a, 101), a, None).is_err());
    assert!(verify_global((a, 101), std::process::id(), Some(101)).is_err());
}

const CMD_TIMEOUT: Duration = Duration::from_secs(15);
const CAPTURE_TIMEOUT: Duration = Duration::from_secs(20);

/// One macOS session's worth of state — the last capture's scale for the
/// image→display coordinate map.
pub struct MacBackend {
    last: Mutex<Option<Capture>>,
    #[cfg(target_os = "macos")]
    expected: Option<(u32, u64)>,
    dispatch: crate::ui::DispatchGuard,
}

impl MacBackend {
    pub fn probe() -> Result<Self> {
        // Merely opening a chat must not request screen recording.
        Ok(Self {
            last: Mutex::new(None),
            #[cfg(target_os = "macos")]
            expected: None,
            dispatch: Default::default(),
        })
    }

    async fn send(&self, input: Input) -> Result<()> {
        #[cfg(target_os = "macos")]
        return input.send_bound(self.expected, self.dispatch.clone()).await;
        #[cfg(not(target_os = "macos"))]
        input.send().await
    }

    fn check_external(&self, _pid: u32) -> Result<()> {
        self.dispatch.check()?;
        #[cfg(target_os = "macos")]
        if let Some(expected) = self.expected {
            verify_global(expected, _pid, crate::appkit::foreground_window(expected.0))?;
        }
        Ok(())
    }

    fn last_capture(&self) -> Option<Capture> {
        *self.last.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn map(&self, at: [i32; 2]) -> Result<[i32; 2]> {
        let cap = self
            .last_capture()
            .ok_or_else(|| anyhow!("take a desktop screenshot before using coordinates"))?;
        cap.validate(at)?;
        anyhow::ensure!(
            cap.display == main_display_points()?,
            "display changed; take another screenshot"
        );
        Ok(cap.map_to_display(at))
    }
}

#[async_trait::async_trait]
impl DesktopBackend for MacBackend {
    #[cfg(target_os = "macos")]
    fn bind_global(
        &self,
        window: Option<(u32, u64)>,
        dispatch: crate::ui::DispatchGuard,
    ) -> Option<std::sync::Arc<dyn DesktopBackend>> {
        Some(std::sync::Arc::new(Self {
            last: Mutex::new(self.last_capture()),
            expected: window,
            dispatch,
        }))
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    async fn foreground_window(&self) -> Result<(u32, u64)> {
        crate::ui::native::foreground_window().await
    }

    fn id(&self) -> &'static str {
        "macos"
    }

    fn validate_point(&self, point: [i32; 2]) -> Result<()> {
        self.map(point).map(|_| ())
    }

    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    async fn verify_focus_at(&self, window: (u32, u64), point: [i32; 2]) -> Result<()> {
        crate::input::verify_focus_at(window, self.map(point)?).await
    }

    fn normalize(&self, point: [i32; 2]) -> Option<[f64; 2]> {
        self.last_capture()?.normalize(point)
    }

    async fn prepare(&self) -> Result<()> {
        input_access()
    }

    async fn screenshot(&self, dest: &Path) -> Result<ScreenshotMeta> {
        screen_capture_access()?;
        let display = main_display_points()?;
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("create {}", parent.display()))?;
        }
        let raw = tmp_sibling(dest);
        // Capture only the display whose logical bounds are used by Quartz.
        run(
            "/usr/sbin/screencapture",
            &["-x", "-m", "-t", "png", &raw.to_string_lossy()],
            CAPTURE_TIMEOUT,
        )
        .await
        .context("screencapture")?;

        // Decode + downscale is CPU-bound and takes ~100–300 ms on a 4K grab.
        // The closure owns its copy of `raw`; the local one stays for cleanup.
        let dest_buf = dest.to_path_buf();
        let raw_for_task = raw.clone();
        let meta =
            tokio::task::spawn_blocking(move || downscale_png(&raw_for_task, &dest_buf, display))
                .await
                .context("screenshot task panicked")??;
        let _ = std::fs::remove_file(&raw);
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(meta.capture());
        Ok(meta)
    }

    async fn click(&self, button: MouseButton, at: [i32; 2]) -> Result<()> {
        self.send(Input::Click(self.map(at)?, button, 1)).await
    }

    async fn double_click(&self, at: [i32; 2]) -> Result<()> {
        self.send(Input::Click(self.map(at)?, MouseButton::Left, 2))
            .await
    }

    async fn move_to(&self, at: [i32; 2]) -> Result<()> {
        #[cfg(target_os = "macos")]
        let pid = require_external_target().await?;
        #[cfg(not(target_os = "macos"))]
        let pid = 0;
        let [x, y] = self.map(at)?;
        cg_move(x, y, || self.check_external(pid))
    }

    async fn drag(&self, from: [i32; 2], to: [i32; 2]) -> Result<()> {
        self.drag_with_duration(from, to, None).await
    }

    async fn drag_with_duration(
        &self,
        from: [i32; 2],
        to: [i32; 2],
        duration_ms: Option<u64>,
    ) -> Result<()> {
        self.send(Input::Drag(self.map(from)?, self.map(to)?, duration_ms))
            .await
    }

    async fn type_text(&self, text: &str) -> Result<()> {
        self.send(Input::Type(text.to_owned())).await
    }

    async fn key(&self, combo: &str, hold_ms: Option<u64>) -> Result<()> {
        let Some(ms) = hold_ms else {
            return self.send(Input::Key(combo.to_owned())).await;
        };
        let parts: Vec<&str> = combo
            .split('+')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            bail!("empty key combo");
        }
        #[cfg(target_os = "macos")]
        let pid = require_external_target().await?;
        #[cfg(not(target_os = "macos"))]
        let pid = 0;
        crate::keys::hold_checked(
            &parts,
            Duration::from_millis(ms),
            || self.check_external(pid),
            |k| cg_key(k, true),
            |k| {
                let _ = cg_key(k, false);
            },
        )
        .await
    }

    async fn scroll(&self, dir: ScrollDir, amount: i32, at: Option<[i32; 2]>) -> Result<()> {
        let point = match at {
            Some(point) => self.map(point)?,
            None => cg_cursor()?,
        };
        self.send(Input::Scroll(point, dir, amount)).await
    }

    async fn cursor_position(&self) -> Result<[i32; 2]> {
        let pos = cg_cursor()?;
        Ok(match self.last_capture() {
            Some(cap) => cap.map_to_image(pos),
            None => pos,
        })
    }

    async fn launch_app(&self, command: &str) -> Result<()> {
        let spec = crate::traits::parse_launch(command)?;
        // A command-line tool on PATH (`code`, `kwrite`) is exec'd directly,
        // like on Linux. Anything else is an application name or bundle
        // (`Safari`, `/Applications/Foo.app`) — LaunchServices resolves those.
        let executable =
            !spec.program.ends_with(".app") && crate::launch::program_exists(&spec.program);
        self.dispatch.check()?;
        if executable {
            return crate::launch::spawn_detached(&spec).await;
        }
        let mut args: Vec<&str> = vec!["-a", &spec.program];
        args.extend(spec.args.iter().map(String::as_str));
        run("open", &args, CMD_TIMEOUT).await?;
        Ok(())
    }
}

/* ============================ capture ============================ */

pub(crate) fn input_access() -> Result<()> {
    if !unsafe { CGPreflightPostEventAccess() } {
        bail!("Enable Accessibility for this app in System Settings → Privacy & Security");
    }
    Ok(())
}

pub fn screen_capture_access() -> Result<()> {
    if !unsafe { CGPreflightScreenCaptureAccess() } {
        bail!("Enable Screen Recording for this app in System Settings → Privacy & Security, then restart the app");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn main_display_points() -> Result<[u32; 2]> {
    let size = core_graphics::display::CGDisplay::main().bounds().size;
    if size.width < 1.0 || size.height < 1.0 {
        bail!("main display unavailable");
    }
    Ok([size.width.round() as u32, size.height.round() as u32])
}

#[cfg(not(target_os = "macos"))]
fn main_display_points() -> Result<[u32; 2]> {
    bail!("macOS display unavailable")
}

/// Capture lands next to `dest` under a temp name, then is downscaled +
/// re-encoded into `dest` — identical to the X11 flow.
fn tmp_sibling(dest: &Path) -> PathBuf {
    let stem = dest
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "shot".into());
    dest.with_file_name(format!(".{stem}.tmp.png"))
}

fn downscale_png(raw: &Path, dest: &Path, display: [u32; 2]) -> Result<ScreenshotMeta> {
    let img = image::open(raw).with_context(|| format!("decode capture {}", raw.display()))?;
    let (dw, dh) = img.dimensions();
    let (tw, th) = fit_dimensions(dw, dh, MAX_EDGE);
    let out = if (tw, th) == (dw, dh) {
        img
    } else {
        img.resize_exact(tw, th, image::imageops::FilterType::Triangle)
    };
    out.save_with_format(dest, image::ImageFormat::Png)
        .with_context(|| format!("write screenshot {}", dest.display()))?;
    Ok(ScreenshotMeta {
        path: dest.to_path_buf(),
        display,
        image: [tw, th],
    })
}

/// Run a system binary with a timeout, no sandboxing (macOS tools need the
/// real session). Mirrors the X11 `run` helper.
async fn run(cmd: &str, args: &[&str], timeout: Duration) -> Result<String> {
    let mut c = tokio::process::Command::new(cmd);
    c.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    c.process_group(0);
    let child = c.spawn().with_context(|| format!("spawn `{cmd}`"))?;
    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(r) => r.with_context(|| format!("wait for `{cmd}`"))?,
        Err(_) => bail!("`{cmd}` timed out after {}s", timeout.as_secs()),
    };
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        bail!("`{cmd}` failed ({}): {}", output.status, err.trim());
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/* ============================ input ============================ */

// `check-macos` builds this module off-target against a stub — the alias
// makes every `core_graphics::` path below resolve to it there and to the
// real crate on macOS.
#[cfg(not(target_os = "macos"))]
use crate::core_graphics_stub as core_graphics;

use core_graphics::event::{CGEvent, CGEventTapLocation, CGEventType, CGMouseButton};
use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};
use core_graphics::geometry::CGPoint;

fn event_source() -> Result<CGEventSource> {
    CGEventSource::new(CGEventSourceStateID::HIDSystemState)
        .map_err(|_| anyhow!("CGEventSource unavailable"))
}

fn post(ev: CGEvent) -> Result<()> {
    input_access()?;
    ev.post(CGEventTapLocation::HID);
    Ok(())
}

fn point(x: i32, y: i32) -> CGPoint {
    CGPoint::new(x as f64, y as f64)
}

fn cg_move(x: i32, y: i32, check: impl FnOnce() -> Result<()>) -> Result<()> {
    let ev = CGEvent::new_mouse_event(
        event_source()?,
        CGEventType::MouseMoved,
        point(x, y),
        CGMouseButton::Left,
    )
    .map_err(|_| anyhow!("CGEvent mousemove"))?;
    check()?;
    post(ev)
}

fn cg_key(name: &str, down: bool) -> Result<()> {
    let code = keycode_from_name(name).ok_or_else(|| anyhow!("unknown key `{name}`"))?;
    let ev = CGEvent::new_keyboard_event(event_source()?, code, down)
        .map_err(|_| anyhow!("CGEvent key `{name}`"))?;
    post(ev)
}

fn cg_cursor() -> Result<[i32; 2]> {
    // CGEventGetLocation returns the pointer's global coords.
    let p = CGEvent::new(event_source()?)
        .map_err(|_| anyhow!("cannot read cursor"))?
        .location();
    Ok([p.x as i32, p.y as i32])
}

/// Name → macOS virtual keycode (kVK_*). Covers the common set; unknown
/// single chars resolve through the ASCII keypad keys where sensible.
fn keycode_from_name(n: &str) -> Option<u16> {
    let code = match n.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => 0x3B,                   // kVK_Control
        "shift" => 0x38,                              // kVK_Shift
        "alt" | "option" => 0x3A,                     // kVK_Option
        "meta" | "cmd" | "command" | "super" => 0x37, // kVK_Command
        "enter" | "return" => 0x24,                   // kVK_Return
        "esc" | "escape" => 0x35,                     // kVK_Escape
        "tab" => 0x30,                                // kVK_Tab
        "space" => 0x31,                              // kVK_Space
        "backspace" | "delete" => 0x33,               // kVK_Delete (backspace)
        "fwdel" => 0x75,                              // kVK_ForwardDelete
        "home" => 0x73,
        "end" => 0x77,
        "pageup" | "pgup" => 0x74,
        "pagedown" | "pgdn" => 0x79,
        "up" => 0x7E,
        "down" => 0x7D,
        "left" => 0x7B,
        "right" => 0x7C,
        "f1" => 0x7A,
        "f2" => 0x78,
        "f3" => 0x63,
        "f4" => 0x76,
        "f5" => 0x60,
        "f6" => 0x61,
        "f7" => 0x62,
        "f8" => 0x64,
        "f9" => 0x65,
        "f10" => 0x6D,
        "f11" => 0x67,
        "f12" => 0x6F,
        _ => {
            // Letters/digits — macOS keycodes follow the ANSI layout.
            return ansi_keycode(&n.to_ascii_lowercase());
        }
    };
    Some(code)
}

/// ANSI-layout keycodes for letters/digits (the US physical layout — what
/// CGEvent expects regardless of the user's input source).
fn ansi_keycode(n: &str) -> Option<u16> {
    let c = match n {
        "a" => 0x00,
        "s" => 0x01,
        "d" => 0x02,
        "f" => 0x03,
        "h" => 0x04,
        "g" => 0x05,
        "z" => 0x06,
        "x" => 0x07,
        "c" => 0x08,
        "v" => 0x09,
        "b" => 0x0B,
        "q" => 0x0C,
        "w" => 0x0D,
        "e" => 0x0E,
        "r" => 0x0F,
        "y" => 0x10,
        "t" => 0x11,
        "1" => 0x12,
        "2" => 0x13,
        "3" => 0x14,
        "4" => 0x15,
        "6" => 0x17,
        "5" => 0x16,
        "=" => 0x18,
        "9" => 0x19,
        "7" => 0x1A,
        "-" => 0x1B,
        "8" => 0x1C,
        "0" => 0x1D,
        "]" => 0x1E,
        "o" => 0x1F,
        "u" => 0x20,
        "[" => 0x21,
        "i" => 0x22,
        "p" => 0x23,
        "l" => 0x25,
        "j" => 0x26,
        "'" => 0x27,
        "k" => 0x28,
        ";" => 0x29,
        "\\" => 0x2A,
        "," => 0x2B,
        "/" => 0x2C,
        "n" => 0x2D,
        "m" => 0x2E,
        "." => 0x2F,
        "`" => 0x32,
        _ => return None,
    };
    Some(c)
}

extern "C" {
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGPreflightPostEventAccess() -> bool;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retina_png_maps_back_to_quartz_points() {
        let dir = tempfile::tempdir().unwrap();
        let raw = dir.path().join("raw.png");
        image::RgbImage::new(800, 600).save(&raw).unwrap();
        let shot = downscale_png(&raw, &dir.path().join("out.png"), [400, 300]).unwrap();
        let backend = MacBackend::probe().unwrap();
        assert_eq!(backend.normalize([400, 300]), None);
        *backend.last.lock().unwrap() = Some(shot.capture());
        assert_eq!(backend.normalize([400, 300]), Some([0.5, 0.5]));
        assert_eq!(shot.capture().map_to_display([400, 300]), [200, 150]);
        assert_eq!(shot.capture().map_to_image([200, 150]), [400, 300]);
    }
}
