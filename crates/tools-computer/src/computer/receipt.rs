use agent_computer::ui::{ActionEvidence, Effect, UiBackend};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

pub(super) fn name(effect: Effect) -> &'static str {
    match effect {
        Effect::Verified => "verified",
        Effect::Unverified => "unverified",
        Effect::Unchanged => "unchanged",
    }
}

pub(super) fn overall(steps: &[ActionEvidence]) -> Effect {
    if steps.iter().any(|s| s.effect == Effect::Unchanged) {
        Effect::Unchanged
    } else if steps.is_empty() || steps.iter().any(|s| s.effect == Effect::Unverified) {
        Effect::Unverified
    } else {
        Effect::Verified
    }
}

pub(super) fn single(request: &str, evidence: ActionEvidence) -> String {
    let detail = match evidence.effect {
        Effect::Verified => "The target state was verified.",
        Effect::Unverified => "The effect is unverified. Use the returned evidence. Do not repeat the action blindly.",
        Effect::Unchanged => "No expected change was observed. Use the current view. Reconsider the target before any retry.",
    };
    let status = match evidence.effect {
        Effect::Verified => "verified",
        Effect::Unchanged => "unchanged",
        Effect::Unverified => "executed",
    };
    format!(
        "Computer action: effect={}\n{request} (delivery={}, status={status}) {detail}",
        name(evidence.effect),
        evidence.delivery
    )
}

/// Even a rejected first step consumes its input binding. A live watch
/// may have supplied a replacement before the receipt was assembled.
pub(super) fn rejected_recovery(snapshot_id: u64, has_observation: bool) -> String {
    let next = if has_observation {
        "Inspect the returned observation. Use its new snapshot_id if the target is clear. Recheck only missing evidence."
    } else {
        "If authorized to continue, obtain a fresh observation first."
    };
    format!("snapshot_id={snapshot_id} consumed. Do not reuse it. {next}")
}

/// An interrupted action can still have a usable observation. Status-only
/// feedback may lack a new binding, so never infer one from a window ID.
pub(super) fn app_recovery(failed_attempt: bool, has_observation: bool) -> String {
    let uncertainty = if failed_attempt {
        " The failed action may have changed the UI. Check its effect before continuing."
    } else {
        ""
    };
    let observation = if has_observation {
        " Inspect the returned observation first. Use its new snapshot_id if present."
    } else {
        ""
    };
    format!(
        "The previous snapshot_id is no longer valid. Do not replay completed inputs.{uncertainty}\
         {observation} Do not target a window ID from an error. Without a new snapshot_id, \
         first use screenshot(app) or ui_snapshot(app, list_windows=true) if authorized. \
         Verify the current target before any further input."
    )
}

/// Successful LaunchServices dispatch alone does not establish window readiness.
pub(super) async fn launch_effect(
    backend: &dyn UiBackend,
    app: &str,
    cancel: Option<Arc<AtomicBool>>,
) -> Effect {
    let watch = async {
        loop {
            if cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Acquire))
            {
                return Effect::Unverified;
            }
            if backend
                .windows(app)
                .await
                .is_ok_and(|windows| windows.iter().any(|w| w.id.is_some()))
            {
                return Effect::Verified;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(Duration::from_millis(1500), watch)
        .await
        .unwrap_or(Effect::Unverified)
}
