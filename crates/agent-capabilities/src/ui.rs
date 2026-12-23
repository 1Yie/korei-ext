use std::sync::Arc;

use agent_computer::ui::UiBackend;
use agent_tool::{ToolContext, ToolError};

pub struct UiSlot(pub Arc<dyn UiBackend>);

pub trait UiCtx: ToolContext + Sized {
    fn ui_backend(&self) -> Result<Arc<dyn UiBackend>, ToolError> {
        self.service::<UiSlot>()
            .map(|s| s.0.clone())
            .ok_or_else(|| ToolError::Failed("UI inspection unavailable in this context".into()))
    }

    fn with_ui_backend(mut self, backend: Arc<dyn UiBackend>) -> Self {
        // Only the parent can inspect application contents.
        self.extensions_mut().insert(Arc::new(UiSlot(backend)));
        self
    }
}

impl<C: ToolContext> UiCtx for C {}
