//! Application observations and explicitly approved actions. No native handles cross threads.
use std::sync::Arc;

use anyhow::{bail, Result};
use async_trait::async_trait;

#[cfg(target_os = "macos")]
pub use crate::appkit::BackgroundFocus;

pub const MAX_NODES: usize = 500;
pub const MAX_DEPTH: usize = 20;
pub const MAX_TEXT: usize = 256;

/// Per-call host feedback. A before hook may wait for a cursor preview or
/// reject an action if permission changed. No user input text is emitted.
#[async_trait]
pub trait Feedback: Send + Sync {
    /// GUI hosts can share synthetic focus across calls in a single turn.
    #[cfg(target_os = "macos")]
    fn background_focus(&self) -> Option<Arc<BackgroundFocus>> {
        None
    }
    async fn before(&self, index: usize) -> Result<()>;
    fn after(&self, index: usize, success: bool);
    async fn before_observe(&self, screenshot: bool) -> Result<Box<dyn Send>>;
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
    async fn launch(&self, _app: &str) -> Result<()> {
        bail!("application launch unavailable")
    }
    async fn windows(&self, _app: &str) -> Result<Vec<UiWindow>> {
        bail!("window enumeration unavailable")
    }
    async fn screenshot(&self, _app: &str, _window: Option<u64>) -> Result<WindowImage> {
        bail!("window capture unavailable")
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
                    completed,
                    evidence: Vec::new(),
                    window_id: None,
                    error: Some(err.to_string()),
                });
            }
            completed += 1;
        }
        Ok(BatchResult {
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

pub struct WindowImage {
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

pub struct BatchResult {
    /// One entry per completed native request. Absent evidence means unverified.
    pub evidence: Vec<ActionEvidence>,
    pub completed: usize,
    pub window_id: Option<u64>,
    pub error: Option<String>,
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

pub enum Action {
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

#[derive(Default)]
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
