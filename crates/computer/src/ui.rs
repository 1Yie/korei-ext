//! Application observations and explicitly approved actions. No native handles cross threads.
use std::sync::Arc;

use anyhow::{bail, Result};
use async_trait::async_trait;

#[cfg(target_os = "macos")]
pub use crate::appkit::BackgroundFocus;

/// Apps using Chromium's on-demand accessibility tree and background focus.
#[cfg(target_os = "macos")]
pub fn is_chromium_browser(name: &str) -> bool {
    crate::appkit::is_chromium_browser(name)
}

pub const MAX_NODES: usize = 500;
pub const MAX_DEPTH: usize = 20;
pub const MAX_TEXT: usize = 256;

/// Per-call host feedback. A before hook may wait for a cursor preview or
/// reject an action if permission changed. No user input text is emitted.
#[async_trait]
pub trait Feedback: Send + Sync {
    /// A live host grant for automatic window sampling, including the
    /// interval between actions. A one-shot screenshot never implies this.
    fn automatic_observation(&self) -> bool {
        false
    }
    /// The receiving history can no longer reconstruct earlier crops.
    fn force_keyframe(&self) -> bool {
        false
    }
    /// GUI hosts can share synthetic focus across calls in a single turn.
    #[cfg(target_os = "macos")]
    fn background_focus(&self) -> Option<Arc<BackgroundFocus>> {
        None
    }
    /// Recheck the host lease synchronously on the native dispatch thread.
    fn check_input(&self) -> Result<()> {
        Ok(())
    }
    async fn before(&self, index: usize) -> Result<()>;
    async fn before_resolved(&self, index: usize, _point: ScreenPoint) -> Result<()> {
        self.before(index).await
    }
    fn after(&self, index: usize, success: bool);
    async fn before_observe(&self, screenshot: bool) -> Result<Box<dyn Send>>;
    /// Recheck a host's grant after a potentially slow window transition.
    fn check_observe(&self) -> Result<()> {
        Ok(())
    }
}

/// A cancellation signal is independent of dropping the caller future.
/// Keep both checks at the point of dispatch, after any blocking lookup.
#[derive(Clone, Default)]
pub struct DispatchGuard {
    pub cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    pub feedback: Option<Arc<dyn Feedback>>,
}

impl DispatchGuard {
    pub fn check(&self) -> Result<()> {
        let active = || {
            anyhow::ensure!(
                !self
                    .cancel
                    .as_ref()
                    .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Acquire)),
                "desktop control stopped"
            );
            Ok::<_, anyhow::Error>(())
        };
        active()?;
        if let Some(host) = &self.feedback {
            host.check_input()?;
            active()?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct BatchFeedback {
    pub sink: Arc<dyn Feedback>,
    /// Exclusive end of each logical step in the native request array.
    pub ends: Vec<usize>,
}

#[async_trait]
pub trait UiBackend: Send + Sync {
    async fn apps(&self) -> Result<Vec<UiApp>>;
    async fn snapshot(&self, app: &str) -> Result<UiSnapshot>;
    async fn snapshot_window(&self, app: &str, window: Option<u64>) -> Result<UiSnapshot> {
        if window.is_some() {
            bail!("window selection unavailable")
        }
        self.snapshot(app).await
    }
    /// Read one control under a live screenshot binding, without consuming it.
    /// None means the caller already has this exact answer.
    async fn inspect_at(
        &self,
        _app: &str,
        _snapshot: u64,
        _at: [i32; 2],
        _force: bool,
    ) -> Result<Option<UiNode>> {
        bail!("Point accessibility queries are unavailable on this backend.")
    }
    async fn snapshot_query(
        &self,
        app: &str,
        window: Option<u64>,
        _query: Option<&str>,
        _role: Option<&str>,
        _force: bool,
    ) -> Result<(UiSnapshot, bool)> {
        Ok((self.snapshot_window(app, window).await?, false))
    }
    async fn launch(&self, _app: &str) -> Result<()> {
        bail!("application launch unavailable")
    }
    async fn launch_guarded(&self, app: &str, guard: DispatchGuard) -> Result<()> {
        guard.check()?;
        self.launch(app).await
    }
    async fn windows(&self, _app: &str) -> Result<Vec<UiWindow>> {
        bail!("window enumeration unavailable")
    }
    /// Resolve a post-action observation only. Never redirect an input request.
    async fn observation_window(
        &self,
        _app: &str,
        original: u64,
        _before: Option<WindowBaseline>,
    ) -> Result<u64> {
        Ok(original)
    }
    async fn screenshot(&self, _app: &str, _window: Option<u64>) -> Result<WindowImage> {
        bail!("window capture unavailable")
    }
    /// Start observing at the first authorized full image. A one-shot
    /// screen permission must continue to use screenshot instead.
    async fn observe_window(
        &self,
        app: &str,
        window: Option<u64>,
        _feedback: Arc<dyn Feedback>,
        _cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<WindowImage> {
        self.screenshot(app, window).await
    }
    /// Project an outstanding change from a continuously authorized window.
    /// Repair may re-emit an unchanged frame only to replace a missing base.
    /// A backend without an active stream must not start a capture here.
    async fn refresh_window(
        &self,
        _app: &str,
        _repair: bool,
        _replace: bool,
    ) -> Result<Option<(WindowImage, String)>> {
        Ok(None)
    }
    /// Authorized automatic observation or an explicitly requested screenshot.
    /// Existing backends keep the ordinary batch path and its feedback gates.
    async fn perform_for_screenshot(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: Option<BatchFeedback>,
    ) -> Result<BatchResult> {
        match progress {
            Some(p) => self.perform_with_feedback(requests, cancel, p).await,
            None => self.perform_batch(requests, cancel).await,
        }
    }
    /// Finish one scoped observation, keeping the action baseline alive until
    /// the final image can be validated. Never return a historical frame.
    async fn screenshot_after_input(
        &self,
        app: &str,
        original: u64,
        before: WindowBaseline,
        check: &(dyn Fn() -> Result<()> + Sync),
    ) -> Result<(WindowImage, Option<String>)> {
        let id = self.observation_window(app, original, Some(before)).await?;
        check()?;
        Ok((self.screenshot(app, Some(id)).await?, None))
    }
    async fn perform(
        &self,
        _request: Request,
        _cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<()> {
        bail!("application control unavailable")
    }
    async fn perform_batch(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    ) -> Result<BatchResult> {
        let mut completed = 0;
        for req in requests {
            if let Err(err) = self.perform(req, cancel.clone()).await {
                return Ok(BatchResult {
                    window_before: None,
                    completed,
                    evidence: Vec::new(),
                    window_id: None,
                    error: Some(BatchFailure::Rejected(err.to_string())),
                });
            }
            completed += 1;
        }
        Ok(BatchResult {
            window_before: None,
            completed,
            evidence: Vec::new(),
            window_id: None,
            error: None,
        })
    }
    async fn perform_with_feedback(
        &self,
        requests: Vec<Request>,
        cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
        progress: BatchFeedback,
    ) -> Result<BatchResult> {
        // Hosts implementing only perform_batch cannot guarantee inter-step checks.
        if progress.ends.len() != 1 {
            bail!("backend does not support guarded application sequences")
        }
        progress.sink.before(0).await?;
        let result = self.perform_batch(requests, cancel).await;
        progress
            .sink
            .after(0, result.as_ref().is_ok_and(|r| r.error.is_none()));
        result
    }
    fn screen_point(&self, _app: &str, _id: u64, _at: Location) -> Option<ScreenPoint> {
        None
    }
    /// Acknowledge only after the receiving host accepts the image.
    fn acknowledge_image(&self, _snapshot: u64) {}
    /// A late read-only replacement can be rolled back independently.
    fn discard_image(&self, _snapshot: u64) {
        self.clear();
    }
    fn stop_observing(&self) {}
    fn clear(&self) {}
}

/// A preview belongs to the same native window as the captured location.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ScreenPoint {
    pub position: [f64; 2],
    pub window: Option<u64>,
    pub bounds: [f64; 4],
    pub active: bool,
}

pub struct UiWindow {
    pub id: Option<u64>,
    pub title: Option<String>,
}

/// The verified input window is still drawing its response. This is a
/// status-only result, never a capture failure or a new coordinate binding.
#[derive(Debug)]
pub struct ContentPending;

impl std::fmt::Display for ContentPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("The response is still loading. The input's effect is unconfirmed. Do not replay it or poll with waits and screenshots.")
    }
}

impl std::error::Error for ContentPending {}

pub struct WindowImage {
    pub window_id: Option<u64>,
    pub snapshot_id: u64,
    pub png: Vec<u8>,
    pub size: [u32; 2],
}

#[derive(Clone, Copy, Debug)]
pub enum Location {
    Element(usize),
    Pixel([i32; 2]),
}

/// Whether the target's postcondition could be observed after dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Verified,
    Unverified,
    Unchanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionEvidence {
    pub delivery: &'static str,
    pub effect: Effect,
}

/// Same-process windows visible before the first potentially window-opening step.
#[derive(Default)]
pub struct WindowBaseline {
    #[cfg(target_os = "macos")]
    pub(crate) previous: Option<native::PreviousImage>,
    #[cfg(target_os = "macos")]
    pub(crate) watch: Option<crate::appkit::observe::Watch>,
    #[cfg(target_os = "macos")]
    pub(crate) background: Option<crate::appkit::background::Target>,
    #[cfg(target_os = "macos")]
    pub(crate) pid: u32,
    #[cfg(target_os = "macos")]
    pub(crate) ids: Vec<u64>,
    /// Verified before dispatch. Never choose a fallback by z-order alone.
    #[cfg(target_os = "macos")]
    pub(crate) parent: Option<computer_use::WindowInfo>,
}

impl WindowBaseline {
    /// Decide whether to encode a PNG after waiting for the target to settle.
    /// Keep the chosen surface for final verification without polling twice.
    pub async fn visual_change(&mut self, _original: u64) -> Result<bool> {
        #[cfg(target_os = "macos")]
        if let Some(mut watch) = self.watch.take() {
            let before = std::mem::take(self);
            let (lifetime, _guard) = tokio::sync::oneshot::channel::<()>();
            let (before, changed) = tokio::task::spawn_blocking(move || -> Result<_> {
                let mut before = before;
                let changed = watch.select_changed(_original, &before, || lifetime.is_closed())?;
                before.check_background()?;
                before.watch = Some(watch);
                Ok((before, changed))
            })
            .await??;
            *self = before;
            return Ok(changed);
        }
        Ok(false)
    }

    pub async fn feedback(&mut self) -> Result<Option<String>> {
        #[cfg(target_os = "macos")]
        if let Some(mut watch) = self.watch.take() {
            let previous = self.previous.take();
            let (watch, info) = tokio::task::spawn_blocking(move || {
                let mut info = watch.status()?;
                // A short press animation may have fully reverted. Report
                // the transient event while reusing the exact delivered view.
                if info["content_pending"] != true
                    && info["screen_changed"].is_boolean()
                    && info["target_changed"] != true
                {
                    if let Some(id) =
                        previous.and_then(|p| p.renew(&watch, info["screen_changed"] == true))
                    {
                        info["snapshot_id"] = serde_json::json!(id);
                    }
                }
                Ok::<_, anyhow::Error>((watch, info.to_string()))
            })
            .await??;
            self.watch = Some(watch);
            return Ok(Some(info));
        }
        Ok(None)
    }

    pub fn finish_observation(&mut self) {
        #[cfg(target_os = "macos")]
        if let Some(watch) = self.watch.take() {
            watch.finish();
        }
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn check_background(&self) -> Result<()> {
        if let Some(target) = self.background {
            target.check_after()?;
        }
        Ok(())
    }

    /// The screenshot permission and any overlay guard acquired before
    /// dispatch remain in force until the native observer is dropped.
    pub fn observing_screenshot(&self) -> bool {
        #[cfg(target_os = "macos")]
        return self.watch.is_some();
        #[cfg(not(target_os = "macos"))]
        false
    }
}

/// Only an attempted native action or a transition from an earlier step can
/// warrant a fresh observation. An error string alone cannot establish either.
#[derive(Debug)]
pub enum BatchFailure {
    Rejected(String),
    ActionFailed(String),
    PanelOpened(String),
    LookupTimeout,
}

impl std::fmt::Display for BatchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(msg) | Self::ActionFailed(msg) | Self::PanelOpened(msg) => {
                f.write_str(msg)
            }
            Self::LookupTimeout => f.write_str("target timeout; inspect a fresh observation"),
        }
    }
}

impl std::error::Error for BatchFailure {}

pub struct BatchResult {
    pub window_before: Option<WindowBaseline>,
    /// One entry per completed native request. Absent evidence means unverified.
    pub evidence: Vec<ActionEvidence>,
    pub completed: usize,
    pub window_id: Option<u64>,
    pub error: Option<BatchFailure>,
}

pub struct Request {
    pub app: String,
    pub snapshot_id: u64,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ScrollAmount {
    Pages(f64),
    Steps(i32),
}

pub enum ControlTarget {
    Named(String),
    FocusedEditor,
}

pub enum Action {
    WaitFor(ControlTarget, u64),
    ClickNamed(String, u64),
    Click(Location, crate::MouseButton, u32),
    Hover(Location),
    Scroll(Location, crate::ScrollDir, ScrollAmount),
    Drag(Location, Location, Option<u64>),
    SetValue(usize, String),
    SelectText(usize, String),
    Invoke(usize, String),
    Type(String),
    Key(String),
    Wait(u64),
}

pub struct UiApp {
    pub name: String,
    pub needs_restart: bool,
}

pub struct UiSnapshot {
    pub snapshot_id: u64,
    pub nodes: Vec<UiNode>,
    pub truncated: bool,
    pub notes: Vec<String>,
}

#[derive(Default, Hash)]
pub struct UiNode {
    pub index: usize,
    pub parent: Option<usize>,
    pub depth: usize,
    pub role: String,
    pub name: Option<String>,
    pub value: Option<String>,
    pub states: Vec<&'static str>,
    pub actions: Vec<String>,
}

impl UiNode {
    pub fn redact(&mut self, platform_role: &str) {
        // AXSecureTextField is a subrole that the native library doesn't retain.
        if [self.role.as_str(), platform_role].iter().any(|role| {
            let role = role.to_ascii_lowercase();
            role.contains("password") || role.contains("secure") || role == "axtextfield"
        }) {
            self.name = None;
            self.value = None;
        }
    }
}

pub struct NoneUiBackend(pub String);

#[async_trait]
impl UiBackend for NoneUiBackend {
    async fn apps(&self) -> Result<Vec<UiApp>> {
        bail!("UI inspection unavailable: {}", self.0)
    }
    async fn snapshot(&self, _: &str) -> Result<UiSnapshot> {
        bail!("UI inspection unavailable: {}", self.0)
    }
}

pub fn detect_backend() -> Arc<dyn UiBackend> {
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    return Arc::new(native::Native::default());
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    Arc::new(NoneUiBackend(format!(
        "unsupported OS {}",
        std::env::consts::OS
    )))
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
pub(crate) mod native;
