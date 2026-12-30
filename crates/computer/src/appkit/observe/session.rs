//! One window stream per native backend. Only a continuing visual grant can
//! park a stream. Each input still gets a fresh grant, baseline and cursor guard.
use super::*;
use std::sync::Weak;

type LateView = (WindowInfo, Vec<u8>, [u32; 2], bool, String);

const CHECK_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Default)]
pub(crate) struct Session(Mutex<Slot>);

#[derive(Default)]
struct Slot {
    active: Weak<Grant>,
    idle: Option<Idle>,
}

struct Idle {
    pid: u32,
    window: WindowInfo,
    grant: Arc<Grant>,
    source: Source,
    pending: Option<(u64, Plan)>,
    content_pending: bool,
}

impl Idle {
    fn matches(&self, pid: u32, window: &WindowInfo) -> bool {
        self.pid == pid && self.window.id == window.id && self.window.frame == window.frame
    }

    fn usable(&self) -> bool {
        self.source.stream.valid() && !self.source.stream.suspended()
    }
}

impl Slot {
    fn stop(&mut self) -> Option<Idle> {
        if let Some(grant) = self.active.upgrade() {
            grant.revoked.store(true, Ordering::Release);
        }
        self.active = Weak::new();
        self.idle.take()
    }
}

impl Session {
    /// An unacknowledged image must not become a new comparison baseline.
    pub(crate) fn acknowledge(&self, snapshot: u64) {
        let mut slot = self.0.lock().unwrap();
        if let Some(idle) = &mut slot.idle {
            if let Some((_, plan)) = idle.pending.take_if(|(id, _)| *id == snapshot) {
                if idle.source.commit(&plan, snapshot) {
                    idle.content_pending = false;
                }
            }
        }
    }

    // A timed out read never advances the receiver mosaic. Leave the
    // stream dirty for the next decision, with the original binding valid.
    pub(crate) fn discard(&self, snapshot: u64) {
        if let Some(idle) = &mut self.0.lock().unwrap().idle {
            idle.pending.take_if(|(id, _)| *id == snapshot);
        }
    }

    pub(crate) fn stamp(&self, pid: u32, window: &WindowInfo) -> Option<(u64, u64, bool)> {
        self.with_stamp(pid, window, |rev, events| {
            Some((rev, events.revision(), events.active()))
        })
    }

    pub(crate) fn tree_stamp(&self, pid: u32, window: &WindowInfo) -> Option<(u64, u64, u64)> {
        self.with_stamp(pid, window, |rev, events| {
            events
                .tree_active()
                .then(|| (rev, events.revision(), events.identity()))
        })
    }

    fn with_stamp<T>(
        &self,
        pid: u32,
        window: &WindowInfo,
        read: impl FnOnce(u64, &Events) -> Option<T>,
    ) -> Option<T> {
        let grant = self.0.lock().ok()?.idle.as_ref()?.grant.clone();
        grant.check().ok()?;
        let slot = self.0.lock().ok()?;
        let idle = slot
            .idle
            .as_ref()
            .filter(|s| Arc::ptr_eq(&s.grant, &grant))?;
        if !idle.matches(pid, window)
            || !idle.usable()
            || idle.pending.is_some()
            || idle.grant.revoked.load(Ordering::Acquire)
            || !idle.source.stream.fresh()
        {
            return None;
        }
        let state = idle.source.ready_samples()?;
        if !idle.source.worker.current(&state) {
            return None;
        }
        read(state.matrix.revision(), &idle.source.events)
    }

    pub(crate) fn stop(&self) {
        // Join native workers outside the slot lock. Permission callbacks
        // can run concurrently with a host pause or shutdown.
        let idle = self.0.lock().unwrap().stop();
        drop(idle);
    }

    pub(crate) fn retain_target(&self, pid: u32, window: &WindowInfo) {
        let mut slot = self.0.lock().unwrap();
        if slot.idle.as_ref().is_some_and(|s| !s.matches(pid, window)) {
            let idle = slot.stop();
            drop(slot);
            drop(idle);
        }
    }

    pub(crate) fn start(
        self: &Arc<Self>,
        pid: u32,
        window: &WindowInfo,
        feedback: Option<Arc<dyn Feedback>>,
        cancel: Option<Arc<AtomicBool>>,
        restore: Option<Box<dyn Send>>,
    ) -> Result<Watch> {
        let continuous = feedback.as_ref().is_some_and(|f| f.automatic_observation());
        let grant = Arc::new(Grant {
            feedback,
            cancel,
            revoked: AtomicBool::new(false),
        });
        grant.check()?;
        let idle = {
            let mut slot = self.0.lock().unwrap();
            let idle = slot.idle.take();
            if idle.is_none() {
                let _ = slot.stop();
            }
            slot.active = Arc::downgrade(&grant);
            idle
        };
        // Check host state outside the slot and sample locks. A revoked stream
        // cannot be revived by a new approval, even for the same window ID.
        let source = idle
            .filter(|s| {
                continuous
                    && s.pending.is_none()
                    && !s.content_pending
                    && s.matches(pid, window)
                    && s.usable()
                    && s.grant.check().is_ok()
            })
            .map(|s| {
                *s.source.grant.lock().unwrap() = Arc::downgrade(&grant);
                s.source
            });
        let resumed = source.is_some();
        grant.check()?;
        let source = source.or_else(|| Source::new(pid, window, &grant, false));
        Ok(self.watch(pid, window, grant, source, continuous, resumed, restore))
    }

    #[allow(clippy::too_many_arguments)]
    fn watch(
        self: &Arc<Self>,
        pid: u32,
        window: &WindowInfo,
        grant: Arc<Grant>,
        source: Option<Source>,
        continuous: bool,
        resumed: bool,
        restore: Option<Box<dyn Send>>,
    ) -> Watch {
        Watch {
            grant,
            source,
            transition: sheet::Transition::new(window.frame),
            window: window.clone(),
            pid,
            session: continuous.then(|| Arc::downgrade(self)),
            started: Instant::now(),
            expect: Expect::Ordinary,
            previous_recovery: false,
            resumed,
            idle_change: false,
            batch_change: false,
            content_pending: false,
            selected: None,
            _restore: restore,
            feedback: Default::default(),
            pending: None,
            incremental: false,
            refreshed_layout: false,
        }
    }

    /// Borrow only the already authorized source. Never acquire a new
    /// stream, switch surfaces or revive a revoked grant during projection.
    pub(crate) fn update(self: &Arc<Self>, repair: bool) -> Result<Option<Watch>> {
        let old = {
            let slot = self.0.lock().unwrap();
            let Some(idle) = &slot.idle else {
                return Ok(None);
            };
            if idle.pending.is_some() || !idle.usable() {
                return Ok(None);
            }
            if !repair && !idle.content_pending {
                let Some(mut state) = idle.source.ready_samples() else {
                    return Ok(None);
                };
                if idle.source.worker.current(&state)
                    && state.delivered
                    && state.matrix.deadline().is_none()
                    && !state.matrix.ready(Instant::now())
                {
                    return Ok(None);
                }
            }
            idle.grant.clone()
        };
        old.check()?;
        crate::macos::screen_capture_access()?;
        let grant = Arc::new(Grant {
            feedback: old.feedback.clone(),
            cancel: old.cancel.clone(),
            revoked: AtomicBool::new(false),
        });
        let idle = {
            let mut slot = self.0.lock().unwrap();
            let Some(idle) = slot
                .idle
                .take_if(|i| Arc::ptr_eq(&i.grant, &old) && !old.revoked.load(Ordering::Acquire))
            else {
                return Ok(None);
            };
            slot.active = Arc::downgrade(&grant);
            idle
        };
        *idle.source.grant.lock().unwrap() = Arc::downgrade(&grant);
        grant.check()?;
        let mut watch = self.watch(
            idle.pid,
            &idle.window,
            grant,
            Some(idle.source),
            true,
            true,
            None,
        );
        watch.content_pending = idle.content_pending;
        Ok(Some(watch))
    }

    // A static window may never deliver another frame. Monitor the actual
    // permission and window lifetime even while the model is thinking.
    // Weak handles let dropping the session stop capture immediately.
    fn monitor(self: &Arc<Self>, grant: &Arc<Grant>) {
        let session = Arc::downgrade(self);
        let owner = Arc::downgrade(grant);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(CHECK_INTERVAL).await;
                let (Some(session), Some(grant)) = (session.upgrade(), owner.upgrade()) else {
                    break;
                };
                let target = {
                    let slot = session.0.lock().unwrap();
                    let Some(idle) = slot.idle.as_ref().filter(|s| Arc::ptr_eq(&s.grant, &grant))
                    else {
                        break;
                    };
                    idle.usable().then_some((idle.pid, idle.window.id))
                };
                if target.is_some_and(|(pid, id)| {
                    id.is_some_and(|id| crate::appkit::background::Target::begin(pid, id).is_ok())
                }) && grant.check().is_ok()
                    && crate::macos::screen_capture_access().is_ok()
                {
                    continue;
                }
                let mut slot = session.0.lock().unwrap();
                if slot.active.ptr_eq(&owner) {
                    let idle = slot.stop();
                    drop(slot);
                    drop(idle);
                }
                break;
            }
        });
    }
}

impl Watch {
    /// Only successful observations may leave a live stream behind. No
    /// native cursor/overlay guard survives the call.
    pub(crate) fn finish(self) {
        self.park(None);
    }

    pub(crate) fn park(mut self, snapshot: Option<u64>) {
        // A separately captured still has no matching stream plan. Do not
        // resume the older surface after the caller receives that still.
        if snapshot.is_some() && self.pending.is_none() {
            return;
        }
        let Some(session) = self.session.as_ref().and_then(Weak::upgrade) else {
            return;
        };
        let Some(source) = self.source.take() else {
            return;
        };
        if self.grant.check().is_err() || tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        {
            let Ok(mut state) = source.samples.0.lock() else {
                return;
            };
            // A verified new panel may be waiting for its very first
            // frame. Only its read-only continuation can keep that stream.
            if !source.stream.valid()
                || source.stream.suspended()
                || (state.first.is_none() && !(state.opening_panel && self.content_pending))
            {
                return;
            }
            // A read or an unacknowledged proposal cannot become a new
            // baseline. Only an action with no more feedback can finish
            // its comparison here. Images advance the grid on ACK.
            if snapshot.is_none() && state.armed && !self.content_pending {
                state.epoch = state.last.unwrap();
                state.grid.reset();
            }
            state.armed = false;
            state.checked.clear();
            state.opening_panel &= self.content_pending;
            state.matrix.target(None, Activity::Ordinary);
        }
        let mut slot = session.0.lock().unwrap();
        if !slot.active.ptr_eq(&Arc::downgrade(&self.grant)) {
            return;
        }
        slot.idle = Some(Idle {
            pid: self.pid,
            window: self.window,
            grant: self.grant.clone(),
            source,
            pending: snapshot.zip(self.pending),
            content_pending: self.content_pending,
        });
        drop(slot);
        session.monitor(&self.grant);
    }
}

impl Watch {
    pub(crate) fn source_pid(&self) -> u32 {
        self.pid
    }

    /// Resolve a late response once, while the host is building the request.
    /// Quiet windows take the fast path in Session::update without any PNG.
    pub(crate) fn late_view(
        &mut self,
        repair: bool,
        replace: bool,
        stopped: impl Fn() -> bool,
    ) -> Result<Option<LateView>> {
        let Some(id) = self.window.id else {
            return Ok(None);
        };
        let Some(source) = &self.source else {
            return Ok(None);
        };
        let until = self.started
            + if self.content_pending {
                Duration::from_millis(850)
            } else {
                Duration::from_millis(240)
            };
        let (revision, panel) = loop {
            self.grant.check()?;
            ensure!(!stopped(), "observation cancelled");
            if self.content_pending {
                // No baseline exists until the panel has actually drawn.
                // Wait on the existing source only, with the same deadline.
                let state = source.samples.0.lock().unwrap();
                if state.opening_panel && state.first.is_none() {
                    let remaining = until.saturating_duration_since(Instant::now());
                    if remaining.is_zero() || !source.stream.valid() || source.stream.suspended() {
                        return Ok(None);
                    }
                    drop(
                        source
                            .samples
                            .1
                            .wait_timeout(state, remaining.min(POLL))
                            .unwrap(),
                    );
                    continue;
                }
            }
            if !source.stream.fresh() {
                source.stream.probe(false);
            }
            let Some(mut state) = source.current_samples() else {
                return Ok(None);
            };
            let now = Instant::now();
            let elapsed = stream::elapsed_ms(state.epoch, stream::now());
            let status = state.grid.status(elapsed);
            let due = state.matrix.response_ready(now);
            let panel = self.content_pending && state.opening_panel;
            let settled = if panel {
                // A first panel image has no prior tiles to change against.
                !status.placeholder()
                    && !status.moving
                    && state
                        .first
                        .is_some_and(|first| first.elapsed() >= Duration::from_millis(QUIET_MS))
            } else if self.content_pending {
                status.response_ready(elapsed, false)
            } else {
                !status.placeholder()
                    && (!status.presentation.content || status.response_ready(elapsed, false))
            };
            // An idle caret must not replace an otherwise usable picture.
            let relevant = self.content_pending
                || !state.delivered
                || view_changed(status)
                || state.matrix.significant_dirty();
            if settled && (repair || (due && relevant)) && source.stream.fresh() {
                break (state.matrix.revision(), panel);
            }
            if now >= until
                || (!self.content_pending
                    && !repair
                    && (!relevant || state.matrix.deadline().is_none()))
            {
                return Ok(None);
            }
            let wake = state
                .first
                .map(|t| t + Duration::from_millis(QUIET_MS))
                .filter(|t| panel && *t > now)
                .unwrap_or(until);
            let delay = wake.min(until).saturating_duration_since(now).min(POLL);
            drop(source.samples.1.wait_timeout(state, delay).unwrap());
        };
        let windows = sheet::stack(self.pid);
        if panel && windows.first().and_then(|w| w.id) != Some(id) {
            return Ok(None);
        }
        let Some(window) = windows
            .into_iter()
            .find(|w| w.id == Some(id) && w.frame == self.window.frame)
        else {
            return Ok(None);
        };
        if sheet::covering(self.pid, id).is_some() {
            return Ok(None);
        }
        self.window = window.clone();
        // A pending text receipt did not consume or replace the last
        // delivered image. Use that base when it is still in the request.
        // encode() independently rejects changed geometry and stale bases.
        self.incremental = !(repair || replace);
        let mut selected = Candidate {
            id,
            window: window.clone(),
            revision: Some(revision),
            tiles: None,
            dynamic: false,
            recent_motion: false,
            timed_out: false,
            note: None,
        };
        let Some((png, size, info)) = self.encode(&selected)? else {
            return Ok(None);
        };
        self.grant.check()?;
        ensure!(!stopped(), "observation cancelled");
        let windows = sheet::stack(self.pid);
        if panel && windows.first().and_then(|w| w.id) != Some(id) {
            self.pending = None;
            return Ok(None);
        }
        let live = windows.iter().find(|w| w.id == Some(id));
        let Some(state) = self.source.as_ref().and_then(Source::current_samples) else {
            return Ok(None);
        };
        // A tab can return to a loading state while encoding. Preserve
        // the old response clock and wait for usable content next time.
        let elapsed = stream::elapsed_ms(state.epoch, stream::now());
        if state.grid.status(elapsed).placeholder() {
            self.content_pending = true;
            self.pending = None;
            return Ok(None);
        }
        // A replacement during encoding must not become a new baseline.
        if state.grid.layout_changed_during_capture()
            || self.pending.as_ref().is_none_or(|p| p.revision != revision)
        {
            return Ok(None);
        }
        self.confirm_pixels(&mut selected, &window, live, Some(&state))?;
        drop(state);
        // The pending response is resolved by the receiver's ACK only.
        // A discarded proposal must remain eligible for the next read.
        Ok(Some((window, png, size, selected.requires_detail(), info)))
    }
}
