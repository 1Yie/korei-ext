//! Wayland uses a portal-backed libei session. Regions are in logical pixels.
//! When the layout or authorization changes, negotiate a fresh session.
//! Non-ASCII insertion uses the verified accessible field, never the clipboard.
use crate::regions::{target, Region};
use ashpd::desktop::{remote_desktop::RemoteDesktop, Session};
use std::os::unix::net::UnixStream;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::StreamExt;
use reis::ei;
use reis::event::{DeviceCapability, EiEvent};

use crate::traits::{Capture, MouseButton, ScrollDir};

/// evdev button codes (`linux/input-event-codes.h`).
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;

/// Wheel detents: EI's `scroll_discrete` counts 120 units per notch.
const WHEEL_NOTCH: i32 = 120;

/// Bounded wait for the portal and the first device list — a dead portal must
/// not hang a tool call forever.
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

/// One live EIS connection. Holds the protocol objects we send through; the
/// high-level `reis::event` wrappers only describe devices, they cannot emit.
struct Connection {
    context: ei::Context,
    /// Pointer device: the `ei_device` plus its absolute-motion, button and
    /// wheel interfaces, all bound to the same emulation sequence.
    pointer: Emitter,
    /// Keyboard device, when the compositor grants one.
    keyboard: Option<Emitter>,
    regions: Vec<Region>,
    live: AtomicBool,
    /// One frame at a time: `start_emulating` … `stop_emulating` must not
    /// interleave between concurrent tool calls.
    gate: std::sync::Mutex<u32>,
}

/// A device's protocol objects plus the `serial` the compositor last resumed
/// it with (required by every emulation request).
struct Emitter {
    device: ei::Device,
    absolute: Option<ei::PointerAbsolute>,
    button: Option<ei::Button>,
    scroll: Option<ei::Scroll>,
    keyboard: Option<ei::Keyboard>,
    serial: u32,
}

// Serialize permission requests. Debounce refusal without permanently caching it.
static CONNECTION: tokio::sync::Mutex<Option<Arc<Connection>>> =
    tokio::sync::Mutex::const_new(None);
static RETRY: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
async fn connection() -> Result<Arc<Connection>> {
    let mut slot = CONNECTION.lock().await;
    if let Some(conn) = slot.as_ref().filter(|c| c.live.load(Ordering::Acquire)) {
        return Ok(conn.clone());
    }
    anyhow::ensure!(
        RETRY
            .lock()
            .unwrap()
            .is_none_or(|t| std::time::Instant::now() >= t),
        "portal input unavailable; wait before requesting permission again"
    );
    let result = tokio::time::timeout(SETUP_TIMEOUT, establish())
        .await
        .map_err(|_| anyhow!("desktop portal request timed out"))
        .and_then(|r| r);
    if let Ok(c) = &result {
        *slot = Some(c.clone());
    } else {
        *RETRY.lock().unwrap() = Some(std::time::Instant::now() + Duration::from_secs(10));
    }
    result
}
/// Portal handshake → EIS socket → libei handshake → pointer and keyboard.
///
/// The libei event stream is `!Send` (reis keeps `Box<dyn FnOnce>` callbacks
/// in it), so it cannot be held across an `.await` inside a `#[async_trait]`
/// future. The whole negotiation therefore runs on its own thread with its own
/// single-threaded runtime, and only `Send` results cross back.
async fn establish() -> Result<Arc<Connection>> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("agent-libei".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = tx.send(Err(anyhow::Error::from(e)));
                    return;
                }
            };
            // `negotiate` owns the `!Send` event stream and keeps draining it
            // on this thread after handing back the `Send` connection.
            rt.block_on(negotiate(tx));
        })
        .context("start the input thread")?;
    rx.await
        .map_err(|_| anyhow!("the input thread exited before it finished"))?
}

/// Everything that touches the `!Send` event stream. Returns owned, `Send`
/// protocol objects.
async fn negotiate(mut done: tokio::sync::oneshot::Sender<Result<Arc<Connection>>>) {
    let result = tokio::select! {_=done.closed()=>return,result=negotiate_inner()=>result,};
    match result {
        Ok((conn, mut events, session)) => {
            if done.send(Ok(conn.clone())).is_ok() {
                while let Some(Ok(event)) = events.next().await {
                    if matches!(
                        event,
                        EiEvent::DeviceRemoved(_)
                            | EiEvent::DevicePaused(_)
                            | EiEvent::DeviceAdded(_)
                    ) {
                        break;
                    }
                }
                conn.live.store(false, Ordering::Release);
            }
            let _ = session.close().await;
        }
        Err(err) => {
            let _ = done.send(Err(err));
        }
    }
}
async fn negotiate_inner() -> Result<(
    Arc<Connection>,
    reis::tokio::EiConvertEventStream,
    Session<RemoteDesktop>,
)> {
    use ashpd::desktop::remote_desktop::{
        ConnectToEISOptions, DeviceType, RemoteDesktop, SelectDevicesOptions,
    };
    use ashpd::desktop::{CreateSessionOptions, PersistMode};

    let rd = RemoteDesktop::new()
        .await
        .context("connect to the RemoteDesktop portal")?;
    let session = rd
        .create_session(CreateSessionOptions::default())
        .await
        .context("create a RemoteDesktop session")?;
    rd.select_devices(
        &session,
        SelectDevicesOptions::default()
            .set_devices(DeviceType::POINTER | DeviceType::KEYBOARD)
            .set_persist_mode(PersistMode::ExplicitlyRevoked),
    )
    .await
    .context("request pointer and keyboard")?;
    rd.start(&session, None, Default::default())
        .await
        .context("start the RemoteDesktop session")?
        .response()
        .context("input access was refused")?;
    let fd = rd
        .connect_to_eis(&session, ConnectToEISOptions::default())
        .await
        .context("open the input socket")?;

    let context = ei::Context::new(UnixStream::from(fd)).context("wrap the input socket")?;
    let (_connection, mut events) = context
        .handshake_tokio("agent", ei::handshake::ContextType::Sender)
        .await
        .context("libei handshake")?;

    // Pointer and keyboard are announced as separate devices. A device is only
    // usable once the compositor has resumed it (`DeviceResumed`), which also
    // carries the serial every emulation request needs.
    let mut pointer: Option<reis::event::Device> = None;
    let mut keyboard_dev: Option<reis::event::Device> = None;
    let mut pointer_resumed: Option<u32> = None;
    let mut keyboard_resumed: Option<u32> = None;
    while let Some(event) = events.next().await {
        match event.context("libei event")? {
            EiEvent::SeatAdded(evt) => {
                evt.seat.bind_capabilities(
                    DeviceCapability::Pointer
                        | DeviceCapability::PointerAbsolute
                        | DeviceCapability::Keyboard
                        | DeviceCapability::Button
                        | DeviceCapability::Scroll,
                );
                let _ = context.flush();
            }
            EiEvent::DeviceAdded(evt) => {
                // Classify by the interfaces a device implements, not by
                // regions: KDE announces a keyboard with no region, but also
                // announces button/scroll-only devices with none. Absolute
                // pointer + a region is the one we aim with.
                let d = &evt.device;
                if d.interface::<ei::PointerAbsolute>().is_some() && !d.regions().is_empty() {
                    anyhow::ensure!(
                        pointer.is_none(),
                        "multiple input devices; monitor mapping ambiguous"
                    );
                    pointer = Some(d.clone());
                }
                if keyboard_dev.is_none() && d.interface::<ei::Keyboard>().is_some() {
                    keyboard_dev = Some(d.clone());
                }
            }
            EiEvent::DeviceResumed(evt) => {
                if pointer.as_ref() == Some(&evt.device) {
                    pointer_resumed = Some(evt.serial);
                }
                if keyboard_dev.as_ref() == Some(&evt.device) {
                    keyboard_resumed = Some(evt.serial);
                }
            }
            _ => {}
        }
        // Stop once the pointer and a keyboard are both resumed. Do NOT stop on
        // "pointer resumed, no keyboard seen yet": KDE announces the keyboard
        // after the pointer, and leaving early drops it.
        if pointer_resumed.is_some() && keyboard_resumed.is_some() {
            break;
        }
    }

    let pdev = pointer.ok_or_else(|| anyhow!("no input region"))?;
    let regions = pdev
        .regions()
        .iter()
        .map(|r| Region {
            origin: [r.x, r.y],
            size: [r.width, r.height],
            scale: r.scale,
        })
        .collect();
    let pointer = Emitter::from_device(
        &pdev,
        pointer_resumed.ok_or_else(|| anyhow!("pointer inactive"))?,
    );
    let keyboard = keyboard_dev.map(|d| Emitter::from_device(&d, keyboard_resumed.unwrap_or(0)));

    Ok((
        Arc::new(Connection {
            context,
            pointer,
            keyboard,
            regions,
            live: AtomicBool::new(true),
            gate: std::sync::Mutex::new(0),
        }),
        events,
        session,
    ))
}

impl Emitter {
    /// Pull the protocol objects off a high-level device. The interfaces are
    /// optional — a device may not implement, say, scroll.
    fn from_device(d: &reis::event::Device, serial: u32) -> Self {
        Self {
            device: d.device().clone(),
            absolute: d.interface::<ei::PointerAbsolute>(),
            button: d.interface::<ei::Button>(),
            scroll: d.interface::<ei::Scroll>(),
            keyboard: d.interface::<ei::Keyboard>(),
            serial,
        }
    }
}

/// evdev code for a mouse button.
pub fn button_code(b: MouseButton) -> u32 {
    match b {
        MouseButton::Left => BTN_LEFT,
        MouseButton::Right => BTN_RIGHT,
        MouseButton::Middle => BTN_MIDDLE,
    }
}

/// Wheel delta in EI discrete units for one step in `dir`.
pub fn scroll_delta(dir: ScrollDir, steps: i32) -> (i32, i32) {
    let n = steps * WHEEL_NOTCH;
    match dir {
        ScrollDir::Up => (0, -n),
        ScrollDir::Down => (0, n),
        ScrollDir::Left => (-n, 0),
        ScrollDir::Right => (n, 0),
    }
}

/// Send one frame of input: `start_emulating` → the events → `frame` →
/// `stop_emulating`, all tagged with the device's resume serial. Without the
/// bracketing the compositor drops the events without an error.
fn emit<F>(conn: &Connection, dev: &Emitter, f: F) -> Result<()>
where
    F: FnOnce(&Emitter),
{
    // No suspension inside a frame. Drop guards can send key-up synchronously.
    anyhow::ensure!(conn.live.load(Ordering::Acquire), "portal disconnected");
    let mut seq = conn.gate.lock().unwrap_or_else(|e| e.into_inner());
    *seq = seq.wrapping_add(1);
    let sequence = *seq;
    dev.device.start_emulating(dev.serial, sequence);
    f(dev);
    dev.device.frame(dev.serial, now_micros());
    dev.device.stop_emulating(dev.serial);
    conn.context
        .flush()
        .inspect_err(|_| conn.live.store(false, Ordering::Release))
        .context("send input to the compositor")?;
    Ok(())
}

/// Event timestamp in microseconds, as EI expects. The compositor only uses it
/// for ordering, so a monotonic clock is enough.
fn now_micros() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buttons_use_evdev_codes() {
        assert_eq!(button_code(MouseButton::Left), 0x110);
        assert_eq!(button_code(MouseButton::Right), 0x111);
        assert_eq!(button_code(MouseButton::Middle), 0x112);
    }

    #[test]
    fn scroll_steps_are_wheel_notches() {
        assert_eq!(scroll_delta(ScrollDir::Down, 3), (0, 360));
        assert_eq!(scroll_delta(ScrollDir::Left, 1), (-120, 0));
    }
}

use std::path::Path;

use crate::traits::{DesktopBackend, ScreenshotMeta};
use crate::x11::{self, CaptureTool};

/// Wayland desktop capture uses the screenshot portal or KDE Spectacle.
/// Pointer and keyboard events use the portal-granted libei connection.
///
/// Holds its own capture scale (`last`) because input coordinates are mapped
/// through the most recent screenshot, exactly as on X11.
pub struct LibeiBackend {
    capture_tool: CaptureTool,
    last: std::sync::Mutex<Option<Capture>>,
}

impl LibeiBackend {
    /// Capture and input request their respective permissions lazily.
    pub fn new(capture_tool: CaptureTool) -> Self {
        Self {
            capture_tool,
            last: std::sync::Mutex::new(None),
        }
    }

    fn capture(&self) -> Result<Capture> {
        self.last
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| anyhow!("take a desktop screenshot before using coordinates"))
    }

    /// Screenshot-space point → logical pixels of the pointer region. Uses the
    /// last capture's scale.
    async fn logical(&self, at: [i32; 2]) -> Result<(Arc<Connection>, [f32; 2])> {
        let conn = connection().await?;
        let cap = Some(self.capture()?);
        let t = target(&conn.regions, cap, at)?.map(|v| v as f32);
        Ok((conn, t))
    }
}

#[async_trait::async_trait]
impl DesktopBackend for LibeiBackend {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    async fn foreground_window(&self) -> Result<(u32, u64)> {
        crate::ui::native::foreground_window().await
    }

    fn id(&self) -> &'static str {
        "wayland"
    }

    fn validate_point(&self, point: [i32; 2]) -> Result<()> {
        let cap = self.capture()?;
        cap.validate(point)?;
        if let Ok(cache) = CONNECTION.try_lock() {
            if let Some(conn) = cache.as_ref() {
                target(&conn.regions, Some(cap), point)?;
            }
        }
        Ok(())
    }

    async fn verify_focus_at(&self, window: (u32, u64), point: [i32; 2]) -> Result<()> {
        let conn = connection().await?;
        let point = target(&conn.regions, Some(self.capture()?), point)?;
        crate::input::verify_focus_at(window, point).await
    }

    fn normalize(&self, point: [i32; 2]) -> Option<[f64; 2]> {
        let cap = (*self.last.lock().ok()?)?;
        // A layer surface only covers the origin monitor.
        let cache = CONNECTION.try_lock().ok()?;
        let conn = cache.as_ref()?;
        if conn.regions.len() != 1 || conn.regions[0].origin != [0, 0] {
            return None;
        }
        target(&conn.regions, Some(cap), point).ok()?;
        cap.normalize(point)
    }
    async fn screenshot(&self, dest: &Path) -> Result<ScreenshotMeta> {
        if x11::on_path("spectacle")
            && std::env::var("XDG_CURRENT_DESKTOP")
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains("kde")
        {
            return x11::capture(self.capture_tool, &self.last, dest).await;
        }
        use ashpd::desktop::screenshot::Screenshot;
        let reply = tokio::time::timeout(
            SETUP_TIMEOUT,
            Screenshot::request().interactive(false).send(),
        )
        .await??
        .response()?;
        let raw = url::Url::parse(reply.uri().as_str())?
            .to_file_path()
            .map_err(|_| anyhow!("expected local portal screenshot"))?;
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let dest = dest.to_owned();
        // A portal may return a user-owned path. Do not remove the original.
        let meta = tokio::task::spawn_blocking(move || x11::downscale_png(&raw, &dest)).await??;
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some(meta.capture());
        Ok(meta)
    }

    async fn click(&self, button: MouseButton, at: [i32; 2]) -> Result<()> {
        let (conn, target) = self.logical(at).await?;
        let button = button_code(button);
        let device = conn
            .pointer
            .button
            .as_ref()
            .ok_or_else(|| anyhow!("pointer has no buttons"))?;
        motion(&conn, target)?;
        let release = crate::keys::Release::new(|| {
            emit(&conn, &conn.pointer, |_| {
                device.button(button, ei::button::ButtonState::Released);
            })
        });
        emit(&conn, &conn.pointer, |_| {
            device.button(button, ei::button::ButtonState::Press)
        })?;
        release.finish()
    }

    async fn double_click(&self, at: [i32; 2]) -> Result<()> {
        self.click(MouseButton::Left, at).await?;
        self.click(MouseButton::Left, at).await
    }

    async fn move_to(&self, at: [i32; 2]) -> Result<()> {
        let (conn, target) = self.logical(at).await?;
        motion(&conn, target)
    }

    async fn drag(&self, from: [i32; 2], to: [i32; 2]) -> Result<()> {
        self.drag_with_duration(from, to, None).await
    }
    async fn drag_with_duration(
        &self,
        from: [i32; 2],
        to: [i32; 2],
        duration: Option<u64>,
    ) -> Result<()> {
        let conn = connection().await?;
        let cap = Some(self.capture()?);
        let start = target(&conn.regions, cap, from)?;
        let end = target(&conn.regions, cap, to)?;
        crate::pointer::drag(conn, start, end, duration).await
    }
    async fn type_text(&self, text: &str) -> Result<()> {
        if !text.is_ascii() {
            let text = text.to_owned();
            let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
            return tokio::task::spawn_blocking(move || {
                crate::ui::native::insert_focused(&text, || lifetime.is_closed())
            })
            .await?;
        }
        // Validate the entire string before sending its first character.
        let keys: Vec<_> = text
            .chars()
            .map(|ch| {
                us_keycode(ch)
                    .ok_or_else(|| anyhow!("only US-layout ASCII is supported over libei"))
            })
            .collect::<Result<_>>()?;
        let conn = connection().await?;
        for (code, shift) in keys {
            let parts = [KEY_LEFTSHIFT, code];
            chord(&conn, if shift { &parts } else { &parts[1..] }, None).await?;
            tokio::task::yield_now().await;
        }
        Ok(())
    }

    async fn key(&self, combo: &str, hold_ms: Option<u64>) -> Result<()> {
        let parts: Vec<u32> = combo
            .split('+')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| key_name_code(name).ok_or_else(|| anyhow!("unknown key {name:?}")))
            .collect::<Result<_>>()?;
        if parts.is_empty() {
            bail!("empty key combo");
        }
        let conn = connection().await?;
        chord(&conn, &parts, hold_ms).await
    }

    async fn scroll(&self, dir: ScrollDir, amount: i32, at: Option<[i32; 2]>) -> Result<()> {
        let conn = connection().await?;
        let wheel = conn
            .pointer
            .scroll
            .as_ref()
            .ok_or_else(|| anyhow!("pointer has no scroll interface"))?;
        if let Some(at) = at {
            self.move_to(at).await?;
        }
        let (dx, dy) = scroll_delta(dir, amount.clamp(1, 500));
        emit(&conn, &conn.pointer, |_| wheel.scroll_discrete(dx, dy))
    }

    async fn cursor_position(&self) -> Result<[i32; 2]> {
        // EI is a send-only protocol: the compositor never reports where the
        // pointer is. Refuse rather than return a guess the model would act on.
        bail!("reading the pointer position is not available under Wayland (libei is send-only)")
    }

    async fn launch_app(&self, command: &str) -> Result<()> {
        crate::launch::spawn_detached(&crate::traits::parse_launch(command)?).await
    }

    async fn prepare(&self) -> Result<()> {
        connection().await.map(|_| ())
    }
}
impl crate::pointer::Pointer for Arc<Connection> {
    fn motion(&self, pos: [i32; 2]) -> Result<()> {
        let p = target(&self.regions, None, pos)?;
        motion(self, p.map(|v| v as f32))
    }
    fn button(&self, down: bool) -> Result<()> {
        let button = self
            .pointer
            .button
            .as_ref()
            .ok_or_else(|| anyhow!("pointer has no buttons"))?;
        emit(self, &self.pointer, |_| {
            button.button(
                BTN_LEFT,
                if down {
                    ei::button::ButtonState::Press
                } else {
                    ei::button::ButtonState::Released
                },
            )
        })
    }
}
pub(crate) fn application_pointer() -> Result<Box<dyn crate::pointer::Pointer>> {
    Ok(Box::new(
        tokio::runtime::Handle::current().block_on(connection())?,
    ))
}
pub(crate) fn application_scroll(
    at: [i32; 2],
    dir: ScrollDir,
    steps: i32,
    check: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let conn = tokio::runtime::Handle::current().block_on(connection())?;
    let wheel = conn
        .pointer
        .scroll
        .as_ref()
        .ok_or_else(|| anyhow!("pointer has no scroll interface"))?;
    let point = target(&conn.regions, None, at)?;
    // The permission dialog may have changed the foreground window.
    check()?;
    motion(&conn, point.map(|v| v as f32))?;
    let (dx, dy) = scroll_delta(dir, steps.clamp(1, 500));
    emit(&conn, &conn.pointer, |_| wheel.scroll_discrete(dx, dy))
}

pub(crate) fn application_key(combo: &str, check: impl FnOnce() -> Result<()>) -> Result<()> {
    let parts: Vec<_> = combo
        .split('+')
        .map(|k| key_name_code(k.trim()).ok_or_else(|| anyhow!("unknown key {k:?}")))
        .collect::<Result<_>>()?;
    tokio::runtime::Handle::current().block_on(async {
        let conn = connection().await?;
        check()?;
        chord(&conn, &parts, None).await
    })
}

fn motion(conn: &Connection, point: [f32; 2]) -> Result<()> {
    let device = conn
        .pointer
        .absolute
        .as_ref()
        .ok_or_else(|| anyhow!("no absolute pointer"))?;
    emit(conn, &conn.pointer, |_| {
        device.motion_absolute(point[0], point[1])
    })
}

async fn chord(conn: &Connection, parts: &[u32], hold_ms: Option<u64>) -> Result<()> {
    let kb = conn
        .keyboard
        .as_ref()
        .ok_or_else(|| anyhow!("the compositor granted no keyboard"))?;
    let device = kb
        .keyboard
        .as_ref()
        .ok_or_else(|| anyhow!("no keyboard interface"))?;
    let mut releases = Vec::with_capacity(parts.len());
    for &code in parts {
        releases.push(crate::keys::Release::new(move || {
            emit(conn, kb, |_| {
                device.key(code, ei::keyboard::KeyState::Released);
            })
        }));
        emit(conn, kb, |_| {
            device.key(code, ei::keyboard::KeyState::Press)
        })?;
    }
    if let Some(ms) = hold_ms {
        tokio::time::sleep(Duration::from_millis(ms).min(crate::keys::MAX_HOLD)).await;
    }
    while let Some(release) = releases.pop() {
        release.finish()?;
    }
    Ok(())
}

/// evdev code for left Shift.
const KEY_LEFTSHIFT: u32 = 42;

/// Map a single key name (`ctrl`, `Return`, `a`, `F5`, …) to its evdev code.
/// Covers the names the `computer` tool documents; anything else is refused.
fn key_name_code(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    let code = match lower.as_str() {
        "ctrl" | "control" | "lctrl" => 29,
        "shift" | "lshift" => 42,
        "alt" | "lalt" => 56,
        "super" | "meta" | "win" | "lmeta" => 125,
        "tab" => 15,
        "return" | "enter" => 28,
        "escape" | "esc" => 1,
        "space" => 57,
        "backspace" => 14,
        "delete" | "del" => 111,
        "up" => 103,
        "down" => 108,
        "left" => 105,
        "right" => 106,
        "home" => 102,
        "end" => 107,
        "pageup" => 104,
        "pagedown" => 109,
        f if f.len() >= 2 && f.starts_with('f') => match f[1..].parse::<u32>() {
            Ok(n @ 1..=10) => 58 + n, // F1..F10 = 59..68
            Ok(11) => 87,             // F11
            Ok(12) => 88,             // F12
            _ => return None,
        },
        single if single.chars().count() == 1 => {
            return us_keycode(single.chars().next()?).map(|(c, _)| c);
        }
        _ => return None,
    };
    Some(code)
}

/// US-layout evdev code and whether Shift is needed, for one ASCII character.
fn us_keycode(ch: char) -> Option<(u32, bool)> {
    let lower = ch.to_ascii_lowercase();
    let shift = ch.is_ascii_uppercase()
        || matches!(
            ch,
            '!' | '@'
                | '#'
                | '$'
                | '%'
                | '^'
                | '&'
                | '*'
                | '('
                | ')'
                | '_'
                | '+'
                | '{'
                | '}'
                | '|'
                | ':'
                | '"'
                | '<'
                | '>'
                | '?'
                | '~'
        );
    let code = match lower {
        'a' => 30,
        'b' => 48,
        'c' => 46,
        'd' => 32,
        'e' => 18,
        'f' => 33,
        'g' => 34,
        'h' => 35,
        'i' => 23,
        'j' => 36,
        'k' => 37,
        'l' => 38,
        'm' => 50,
        'n' => 49,
        'o' => 24,
        'p' => 25,
        'q' => 16,
        'r' => 19,
        's' => 31,
        't' => 20,
        'u' => 22,
        'v' => 47,
        'w' => 17,
        'x' => 45,
        'y' => 21,
        'z' => 44,
        '1' | '!' => 2,
        '2' | '@' => 3,
        '3' | '#' => 4,
        '4' | '$' => 5,
        '5' | '%' => 6,
        '6' | '^' => 7,
        '7' | '&' => 8,
        '8' | '*' => 9,
        '9' | '(' => 10,
        '0' | ')' => 11,
        '-' | '_' => 12,
        '=' | '+' => 13,
        '[' | '{' => 26,
        ']' | '}' => 27,
        ';' | ':' => 39,
        '\'' | '"' => 40,
        '`' | '~' => 41,
        '\\' | '|' => 43,
        ',' | '<' => 51,
        '.' | '>' => 52,
        '/' | '?' => 53,
        ' ' => 57,
        '\n' | '\r' => 28,
        '\t' => 15,
        _ => return None,
    };
    Some((code, shift))
}

#[cfg(test)]
mod send_bounds {
    fn assert_send_sync<T: Send + Sync>() {}

    /// Every `DesktopBackend` method is an `async_trait` future, which must be
    /// `Send`. That only holds if the connection it awaits on is `Send + Sync`
    /// — the `!Send` event stream lives on its own thread for this reason.
    #[test]
    fn connection_is_send_sync() {
        assert_send_sync::<super::Connection>();
        assert_send_sync::<super::Emitter>();
    }
}
