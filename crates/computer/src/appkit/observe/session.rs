//! One window stream per native backend. Only a continuing visual grant can
//! park a stream. Each input still gets a fresh grant, baseline and cursor guard.
use super::*;
use std::sync::Weak;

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
                idle.source.commit(&plan);
            }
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
        let source = source.or_else(|| Source::new(pid, window, &grant));
        Ok(Watch {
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
            selected: None,
            _restore: restore,
            feedback: Default::default(),
            pending: None,
            incremental: false,
            refreshed_layout: false,
        })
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
            let Some(mut state) = source.ready_samples() else {
                return;
            };
            // Start measuring the gap at the last *delivered* frame. A
            // queued frame from the end of this action must not be lost.
            state.epoch = state.last.unwrap();
            state.grid.reset();
            state.armed = false;
            state.checked.clear();
            state.opening_panel = false;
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
        });
        drop(slot);
        session.monitor(&self.grant);
    }
}
