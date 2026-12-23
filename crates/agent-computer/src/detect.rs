//! Backend selection at session spawn — mirrors `agent_sandbox::detect_backend`.

use std::sync::Arc;

use crate::none::NoneBackend;
use crate::traits::DesktopBackend;

/// Pick the best implemented desktop backend for this host.
///
/// computer-use-rs handles application targets independently of the
/// availability of whole-desktop capture and input helpers.
pub fn detect_backend() -> Arc<dyn DesktopBackend> {
    #[cfg(target_os = "linux")]
    fn pick() -> Result<Arc<dyn DesktopBackend>, String> {
        // Wayland: input goes through libei (the portal grants it once and the
        // compositor remembers). xdotool is NOT used here — XWayland clients
        // only, so its clicks never reach native windows. Screenshots still
        // need an external grabber that understands Wayland (spectacle).
        if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            return Ok(Arc::new(crate::libei::LibeiBackend::new(
                crate::x11::CaptureTool::Spectacle,
            )));
        }
        crate::x11::X11Backend::probe()
            .map(|b| Arc::new(b) as Arc<dyn DesktopBackend>)
            .map_err(|e| e.to_string())
    }

    #[cfg(target_os = "windows")]
    fn pick() -> Result<Arc<dyn DesktopBackend>, String> {
        // SendInput needs no `$DISPLAY`/external tool — a desktop session can
        // always synthesize input. The probe still refuses on a headless/RDP
        // session where no screens exist.
        crate::windows::WindowsBackend::probe()
            .map(|b| Arc::new(b) as Arc<dyn DesktopBackend>)
            .map_err(|e| e.to_string())
    }

    #[cfg(target_os = "macos")]
    fn pick() -> Result<Arc<dyn DesktopBackend>, String> {
        // macOS gates on Screen Recording (capture) + Accessibility (CGEvent).
        // Permission checks are lazy so a chat alone never requests access.
        crate::macos::MacBackend::probe()
            .map(|b| Arc::new(b) as Arc<dyn DesktopBackend>)
            .map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    fn pick() -> Result<Arc<dyn DesktopBackend>, String> {
        Err(format!(
            "no desktop backend for {} yet",
            std::env::consts::OS
        ))
    }

    match pick() {
        Ok(b) => b,
        Err(reason) => Arc::new(NoneBackend::new(reason)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Detection always yields a usable handle — a `none` backend is a valid
    /// answer (it refuses per call), never a panic or an `Option` for every
    /// caller to unwrap.
    #[test]
    fn detect_always_returns_a_backend() {
        let b = detect_backend();
        assert!(matches!(
            b.id(),
            "x11" | "wayland" | "windows" | "macos" | "none"
        ));
    }
}
