//! Bind a global input sequence to one foreground window across cursor previews.
use super::{exec_global_step, fail, normalized_action, ActionStep};
use agent_capabilities::{DesktopCtx, WorkspaceCtx};
use agent_computer::{
    ui::{ActionEvidence, Effect},
    DesktopBackend,
};
use agent_tool::ToolError;
use std::sync::{atomic::Ordering, Arc};
use std::time::Duration;

pub(super) struct GlobalGuard {
    desktop: Arc<dyn DesktopBackend>,
    window: Option<(u32, u64)>,
    // Some desktop backends cannot carry a claim into native dispatch.
    // Recheck it here for each mutating step on those backends.
    fallback: Option<agent_computer::ui::DispatchGuard>,
    clicked: Option<[i32; 2]>,
}

fn validate_points(desktop: &dyn DesktopBackend, step: &ActionStep) -> Result<(), ToolError> {
    for point in step.start_coordinate.into_iter().chain(step.coordinate) {
        desktop.validate_point(point).map_err(fail)?;
    }
    Ok(())
}

impl GlobalGuard {
    pub(super) async fn prepare(
        desktop: Arc<dyn DesktopBackend>,
        steps: &[ActionStep],
        guard: agent_computer::ui::DispatchGuard,
    ) -> Result<Self, ToolError> {
        desktop.check_available().map_err(fail)?;
        for step in steps {
            validate_points(desktop.as_ref(), step)?;
        }
        let needs_input = steps.iter().any(|step| {
            !matches!(
                normalized_action(&step.action).as_str(),
                "wait" | "cursor_position" | "launch"
            )
        });
        let window = if needs_input {
            Some(desktop.foreground_window().await.map_err(fail)?)
        } else {
            None
        };
        let (desktop, fallback) = match desktop.bind_global(window, guard.clone()) {
            Some(bound) => (bound, None),
            None => (desktop, Some(guard)),
        };
        Ok(Self {
            desktop,
            window,
            fallback,
            clicked: None,
        })
    }

    async fn check_window(&self) -> Result<(), ToolError> {
        if let Some(expected) = self.window {
            if self.desktop.foreground_window().await.map_err(fail)? != expected {
                return Err(ToolError::Failed(
                    "foreground window changed; verify before continuing".into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn run<C: WorkspaceCtx + DesktopCtx>(
        &mut self,
        step: &ActionStep,
        ctx: &Arc<C>,
        observe_failure: &mut bool,
    ) -> Result<(String, bool, Option<u64>, ActionEvidence), ToolError> {
        let action = normalized_action(&step.action);
        let action = action.as_str();
        let cancel = ctx.cancel_flag();
        let stopped = || {
            cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
        };
        let cancelled = || ToolError::Failed(format!("{action} cancelled by user"));
        if stopped() {
            return Err(cancelled());
        }
        if !matches!(action, "wait" | "cursor_position") {
            if let Some(guard) = &self.fallback {
                guard.check().map_err(fail)?;
            }
        }
        self.check_window().await?;
        validate_points(self.desktop.as_ref(), step)?;
        if let (Some(expected), Some(point), "type" | "key" | "hold_key") =
            (self.window, self.clicked, action)
        {
            self.desktop
                .verify_focus_at(expected, point)
                .await
                .map_err(fail)?;
            self.check_window().await?;
        }
        if stopped() {
            return Err(cancelled());
        }
        // Dropping the input future releases held keys and signals blocking
        // pointer workers. Do not interpret a click opening a new window as a
        // failed click, or the next caller might replay it.
        let watch_focus = matches!(
            action,
            "left_click_drag" | "scroll" | "hold_key" | "type" | "hover"
        );
        let (text, mutated, delay) = tokio::select! {
            result = exec_global_step(step, ctx, self.desktop.as_ref()) => {
                // Preserve the batch receipt after an attempted action. A
                // failed foreground or focus check never authorizes capture.
                *observe_failure = result.is_err();
                result?
            },
            _ = async {
                while !stopped() { tokio::time::sleep(Duration::from_millis(25)).await; }
            }, if cancel.is_some() => return Err(cancelled()),
            result = async {
                loop {
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    if let Err(err) = self.check_window().await { break err; }
                }
            }, if watch_focus => return Err(result),
        };

        if matches!(
            action,
            "left_click" | "double_click" | "middle_click" | "right_click" | "left_click_drag"
        ) {
            self.clicked = step.coordinate;
        }
        let effect = match action {
            "wait" | "cursor_position" => Effect::Verified,
            "mouse_move" | "hover" => {
                let target = step.coordinate.expect("validated pointer action");
                match self.desktop.cursor_position().await {
                    Ok(actual) if (0..2).all(|i| actual[i].abs_diff(target[i]) <= 1) => {
                        Effect::Verified
                    }
                    _ => Effect::Unverified,
                }
            }
            _ => Effect::Unverified,
        };
        let delivery = match action {
            "wait" => "wait",
            "cursor_position" => "query",
            "launch" => "launch",
            "type" | "key" | "hold_key" => "keyboard",
            "scroll" => "wheel",
            _ => "pointer",
        };
        Ok((text, mutated, delay, ActionEvidence { delivery, effect }))
    }
}
