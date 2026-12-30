//! One replaceable sample per source. A deadline wake marks tiles ready even
//! after the last sample. Output remains pull-based under the tool grant.
use super::*;
use std::sync::Weak;

#[derive(Default)]
struct Inbox {
    pending: Option<stream::Sample>,
    // Include the in-flight frame while the worker no longer owns the queue.
    submitted: Option<u64>,
    closed: bool,
    refresh: bool,
}

type Queue = (Mutex<Inbox>, Condvar);
type Shared = (Mutex<Samples>, Condvar);

pub(super) struct Worker {
    queue: Arc<Queue>,
    task: Option<std::thread::JoinHandle<()>>,
}

// One shared, bounded preview for transition detection and local checks.
pub(super) fn summarize(
    bgra: &[u8],
    stride: usize,
    [width, height]: [usize; 2],
    [w, h]: [usize; 2],
    preview: &mut [u8],
) {
    for y in 0..h {
        let line = (2 * y + 1) * height / (2 * h) * stride;
        for x in 0..w {
            let i = line + (2 * x + 1) * width / (2 * w) * 4;
            let j = (y * w + x) * 4;
            preview[j..j + 4].copy_from_slice(&bgra[i..i + 4]);
        }
    }
}

impl Worker {
    pub(super) fn start(
        shared: &Arc<Shared>,
        owner: &Arc<Mutex<Weak<Grant>>>,
        summary: (usize, usize),
    ) -> Option<Self> {
        let queue = Arc::new(Queue::default());
        let inbox = queue.clone();
        let samples = Arc::downgrade(shared);
        let grant = owner.clone();
        let task = std::thread::Builder::new()
            .name("window-difference".into())
            .spawn(move || {
                let mut deadline = None;
                let mut next_diff = Instant::now();
                let (w, h) = summary;
                let mut preview = vec![0; w * h * 4];
                loop {
                    let mut slot = inbox.0.lock().unwrap();
                    let sample = loop {
                        if slot.closed {
                            return;
                        }
                        let now = Instant::now();
                        if slot.pending.is_some() && now >= next_diff {
                            break slot.pending.take();
                        }
                        if std::mem::take(&mut slot.refresh) || deadline.is_some_and(|d| now >= d) {
                            break None;
                        }
                        let wake = match (slot.pending.is_some(), deadline) {
                            (true, Some(at)) => Some(next_diff.min(at)),
                            (true, None) => Some(next_diff),
                            (false, d) => d,
                        };
                        slot = match wake {
                            Some(at) => {
                                inbox
                                    .1
                                    .wait_timeout(slot, at.saturating_duration_since(now))
                                    .unwrap()
                                    .0
                            }
                            None => inbox.1.wait(slot).unwrap(),
                        };
                    };
                    drop(slot);
                    let current = grant.lock().unwrap().upgrade();
                    let (Some(shared), Some(current)) = (samples.upgrade(), current) else {
                        return;
                    };
                    if current.check().is_err() {
                        return;
                    }
                    let keyframe = current
                        .feedback
                        .as_ref()
                        .is_some_and(|f| f.force_keyframe());
                    let mut state = shared.0.lock().unwrap();
                    if let Some(frame) = sample {
                        let [width, height] = frame.size;
                        let now = Instant::now();
                        next_diff = now + Duration::from_micros(1_000_000 / DIFF_HZ);
                        if !frame.read(|bgra, stride| {
                            #[cfg(feature = "metrics")]
                            crate::metrics::frame();
                            let hints = (!frame.dirty.is_empty()).then_some(frame.dirty.as_slice());
                            if state.size != frame.size {
                                state.matrix =
                                    Matrix::new(width, height, spatial::Config::from_env());
                                if state.size != [0, 0] {
                                    state.matrix.invalidate();
                                    state.action_revision = 0;
                                    state.target = None;
                                }
                                state.size = frame.size;
                                state.delivered = false;
                            }
                            if frame.reset {
                                state.matrix.invalidate();
                                state.delivered = false;
                            }
                            if state.opening_panel {
                                state.matrix.target(None, Activity::Panel);
                            }
                            let revision = state.matrix.revision();
                            if !state.matrix.sample(bgra, stride, hints, now) {
                                state.first = None;
                                state.delivered = false;
                                return;
                            }
                            if revision == state.matrix.revision() {
                                state.last = Some(frame.tick);
                                return;
                            }
                            summarize(bgra, stride, [width, height], [w, h], &mut preview);
                            state.sample(&preview, w * 4, frame.tick);
                        }) {
                            state.matrix.invalidate();
                            state.first = None;
                            state.delivered = false;
                        }
                    }
                    let now = Instant::now();
                    if keyframe {
                        // A missing or pruned base requires a whole window.
                        // Still update tile deadlines for the waiting step.
                        state.matrix.ready(now);
                    } else {
                        state.matrix.prepare_regions(now);
                    }
                    deadline = state.matrix.next_wakeup(now);
                    drop(state);
                    shared.1.notify_all();
                }
            })
            .ok()?;
        Some(Self {
            queue,
            task: Some(task),
        })
    }

    // The consumer always drops the queue lock before locking Samples.
    // A heartbeat proves the stream is alive, not that these pixels are current.
    pub(super) fn current(&self, state: &Samples) -> bool {
        let slot = self.queue.0.lock().unwrap();
        !slot.closed && slot.submitted.is_some() && slot.submitted == state.last
    }

    pub(super) fn drain<'a>(&self, samples: &'a Shared) -> Option<MutexGuard<'a, Samples>> {
        let (state, _) = samples
            .1
            .wait_timeout_while(samples.0.lock().ok()?, POLL * 3, |s| !self.current(s))
            .ok()?;
        self.current(&state).then_some(state)
    }

    // Acknowledging partial coverage can expose a racing update even
    // without another frame. Recompute its deadline on the worker.
    pub(super) fn reschedule(&self) {
        self.queue.0.lock().unwrap().refresh = true;
        self.queue.1.notify_one();
    }

    pub(super) fn sender(&self) -> impl Fn(stream::Sample) -> bool + Send + Sync + 'static {
        let inbox = Arc::downgrade(&self.queue);
        move |mut frame| {
            let Some(queue) = inbox.upgrade() else {
                return false;
            };
            let mut slot = queue.0.lock().unwrap();
            if slot.closed {
                return false;
            }
            // Dirty hints are relative to the previous native sample.
            // Coalescing drops hints, not the acknowledged window. Rescan
            // all physical tiles against the live matrix. Only an actual
            // source reset invalidates the generation and delivery baseline.
            if let Some(previous) = &slot.pending {
                frame.dirty.clear();
                frame.reset |= previous.reset;
            }
            slot.submitted = Some(frame.tick);
            slot.pending = Some(frame);
            queue.1.notify_one();
            true
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        {
            let mut slot = self.queue.0.lock().unwrap_or_else(|e| e.into_inner());
            slot.closed = true;
            slot.pending = None;
            self.queue.1.notify_all();
        }
        if let Some(task) = self.task.take() {
            let _ = task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_blocked_consumer_retains_one_native_sample_and_drop_releases_it() {
        // No consumer thread can drain this queue during the burst.
        let worker = Worker {
            queue: Arc::default(),
            task: None,
        };
        let send = worker.sender();
        let marker = Arc::new(());
        for tick in 1..=1024 {
            let mut frame = stream::tracked_sample(tick, marker.clone());
            frame.dirty.push(spatial::Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            });
            assert!(send(frame));
            assert_eq!(Arc::strong_count(&marker), 2);
        }
        {
            let queue = worker.queue.0.lock().unwrap();
            let last = queue.pending.as_ref().unwrap();
            assert_eq!(last.tick, 1024);
            assert!(
                last.dirty.is_empty(),
                "skipped hints require a full comparison"
            );
            assert!(
                !last.reset,
                "coalescing must preserve the delivered reference"
            );
        }
        let mut reset = stream::tracked_sample(1025, marker.clone());
        reset.reset = true;
        assert!(send(reset));
        assert!(send(stream::tracked_sample(1026, marker.clone())));
        assert!(
            worker
                .queue
                .0
                .lock()
                .unwrap()
                .pending
                .as_ref()
                .unwrap()
                .reset
        );
        drop(worker);
        assert!(!send(stream::tracked_sample(1027, marker.clone())));
        assert_eq!(Arc::strong_count(&marker), 1);
    }

    #[test]
    fn taking_a_queued_frame_is_not_the_same_as_processing_it() {
        let worker = Worker {
            queue: Arc::default(),
            task: None,
        };
        let mut state = Samples::new(8, 8);
        state.last = Some(9);
        assert!(worker.sender()(stream::tracked_sample(10, Arc::new(()))));
        assert!(!worker.current(&state));
        let _owned = worker.queue.0.lock().unwrap().pending.take().unwrap();
        assert!(!worker.current(&state));
        state.last = Some(10);
        assert!(worker.current(&state));
    }

    #[test]
    fn late_pre_action_frame_is_processed_without_claiming_an_effect() {
        let grant = Arc::new(Grant {
            feedback: None,
            cancel: None,
            revoked: AtomicBool::new(false),
        });
        let owner = Arc::new(Mutex::new(Arc::downgrade(&grant)));
        let mut initial = Samples::new(8, 8);
        initial.arm(20);
        let samples = Arc::new((Mutex::new(initial), Condvar::new()));
        let worker = Worker::start(&samples, &owner, (8, 8)).unwrap();
        assert!(worker.sender()(stream::tracked_sample(10, Arc::new(()))));
        let s = worker.drain(&samples).unwrap();
        assert_eq!(s.last, Some(10));
        assert!(s.matrix.pixels().is_some());
        assert_eq!(s.action_revision, s.matrix.revision());
        assert!(!s.grid.status(10).changed);
    }

    #[test]
    fn ready_wake_without_frames_and_shutdown_release_the_queue() {
        let grant = Arc::new(Grant {
            feedback: None,
            cancel: None,
            revoked: AtomicBool::new(false),
        });
        let owner = Arc::new(Mutex::new(Arc::downgrade(&grant)));
        let samples = Arc::new((Mutex::new(Samples::new(8, 8)), Condvar::new()));
        let worker = Worker::start(&samples, &owner, (8, 8)).unwrap();
        let queue = Arc::downgrade(&worker.queue);
        let _callback = worker.sender();
        let mut s = samples.0.lock().unwrap();
        let now = Instant::now();
        s.matrix = Matrix::new(8, 8, spatial::Config::default());
        s.matrix.sample(&[0; 256], 32, None, now);
        s.matrix.sample(&[255; 256], 32, None, now);
        assert!(s.matrix.next_wakeup(now).is_some());
        worker.reschedule();
        let (mut s, timeout) = samples
            .1
            .wait_timeout_while(s, Duration::from_secs(2), |s| {
                s.matrix.next_wakeup(Instant::now()).is_some()
            })
            .unwrap();
        assert!(!timeout.timed_out());
        assert!(s.matrix.plan(Instant::now(), false, None).is_some());
        drop(s);
        drop(worker);
        assert!(queue.upgrade().is_none());
        assert_eq!(Arc::strong_count(&samples), 1);
        assert_eq!(Arc::strong_count(&owner), 1);
    }
}
