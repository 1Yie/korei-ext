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
        Effect::Unverified => "The effect is unverified. Inspect the resulting state before proceeding. Do not repeat the action blindly.",
        Effect::Unchanged => "No expected change was observed. Inspect a fresh snapshot before proceeding. Do not repeat the action blindly.",
    };
    format!(
        "Computer action: effect={}\n{request} (delivery={}) {detail}",
        name(evidence.effect),
        evidence.delivery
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
