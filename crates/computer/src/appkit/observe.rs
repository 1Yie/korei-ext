//! A single authorized window supplies physical pixels to a bounded diff
//! worker. Only the final approved view is cropped and encoded.
#[cfg(all(test, feature = "metrics"))]
mod benchmark;
mod output;
mod press;
mod spatial;
mod worker;
use super::hit::{Events, Focus};
pub(crate) use spatial::Reference;
use spatial::{Activity, Matrix, Plan};
use worker::Worker;

const CAPTURE_FPS: u32 = 60;
const DIFF_HZ: u64 = 60;

mod grid;
mod session;
mod stream;
pub(crate) use session::Session;

use super::sheet;
use crate::ui::{Feedback, WindowBaseline};
use anyhow::{ensure, Result};
use computer_use::{Point, WindowInfo};
pub(crate) use grid::TileMap;
use grid::{Grid, Status, QUIET_MS};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, MutexGuard,
    },
    time::{Duration, Instant},
};
use stream::Stream;

const POLL: Duration = Duration::from_millis(33);
// Reusing a stream and creating a new content filter have different
// startup costs. Always wake early on the first usable frame.
const RESUME: Duration = Duration::from_millis(330);
const COLD_STARTUP: Duration = Duration::from_millis(850);
const PRE_INPUT_LIMIT: Duration = Duration::from_millis(1500);
const FIRST_VIEW_STARTUP: Duration = Duration::from_secs(3);
// The first Complete sample of a newly opened window can lack controls.
// Only a requested cold view gets extra time for a distinct revision.
const FIRST_DRAW: Duration = Duration::from_millis(600);
const DEADLINE: Duration = Duration::from_millis(1800);
// Only a visibly incomplete response gets extra time. This absolute limit
// belongs to the original input, even when more steps follow in its batch.
const CONTENT_DEADLINE: Duration = Duration::from_millis(4500);
const MIN_PANEL_TILES: usize = 12;
// A single changing tile can be a caret or a window-server startup artifact.
// Retain it for hit checks without paying for a PNG on every such change.
const MIN_VIEW_TILES: usize = 4;

// A newly started filter can deliver its first sample near or after the
// normal preparation deadline. Let that one sample settle, without adding
// a delay to a ready source or extending a resumed stream's freshness check.
fn prepare_until(
    started: Instant,
    resumed: bool,
    first_view: bool,
    first: Option<Instant>,
) -> Instant {
    if resumed {
        return started + RESUME;
    }
    if first_view {
        return started + FIRST_VIEW_STARTUP;
    }
    let limit = started + PRE_INPUT_LIMIT;
    first.map_or(limit, |at| {
        (at + POLL * 3).clamp(started + COLD_STARTUP, limit)
    })
}

fn startup_ready_at(first: Instant, lone_view: bool, until: Instant) -> Instant {
    let earliest = first + POLL * 2;
    if lone_view {
        earliest.max((first + FIRST_DRAW).min(until))
    } else {
        earliest
    }
}

#[derive(Clone, Copy)]
struct SurfaceFrame {
    first: Instant,
    drawn_panel: bool,
}

// A panel or its restored parent owns a new capture source. Allow its
// first frame to arrive within the original action budget. A missing or
// failed stream can fall back to the stable window, never to late pixels.
fn surface_ready_at(
    since: Instant,
    frame: Option<SurfaceFrame>,
    starting: bool,
    until: Instant,
) -> Instant {
    let quiet = Duration::from_millis(QUIET_MS);
    let geometry = since + quiet;
    let Some(frame) = frame else {
        return if starting {
            geometry.max((since + COLD_STARTUP).min(until))
        } else {
            geometry
        };
    };
    // Geometry and drawing can settle in parallel. A panel with a current,
    // detailed body still needs the cold compositor barrier used by prepare.
    // Keep the full quiet interval for ambiguous images and restored parents.
    let drawn = if frame.drawn_panel { POLL * 2 } else { quiet };
    geometry.max(frame.first + drawn)
}

fn view_changed(status: Status) -> bool {
    status.largest >= MIN_VIEW_TILES || status.recovered_largest >= MIN_VIEW_TILES
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Expect {
    // For known openers a button highlight is not the requested dialog.
    Panel,
    Response,
    Ordinary,
}

impl Status {
    fn has_panel(self) -> bool {
        let [cols, rows] = self.largest_span;
        !self.backdrop_only && self.largest >= MIN_PANEL_TILES && cols >= 4 && rows >= 3
    }

    fn placeholder(self) -> bool {
        self.backdrop_only || self.presentation.blank
    }

    fn response_ready(self, elapsed: u64, editor: bool) -> bool {
        let view = self.presentation;
        if self.placeholder() {
            return false;
        }
        if editor && !view.content {
            return elapsed >= 80;
        }
        // A focus notification or a highlight by itself says nothing about
        // a document being ready. Keep watching for a distributed redraw.
        // With no such evidence, bound the wait for a small local action.
        if !view.content {
            return elapsed >= 1350 && !self.moving;
        }
        view.changed_at
            .is_some_and(|at| elapsed.saturating_sub(at) >= QUIET_MS)
    }
}

impl Expect {
    // Follow-up keys and pointer motions may arrive before the first render.
    // Keep its clock *and* comparison base until the response has settled.
    fn carry_into(self, next: Self, elapsed: u64, status: Status, editor: bool) -> bool {
        next == Self::Ordinary
            && match self {
                Self::Panel => !self.ready(elapsed, Some(status)),
                Self::Response => !status.response_ready(elapsed, editor),
                Self::Ordinary => false,
            }
    }

    // Idle heartbeats can mask an in-window sheet in a covered window.
    // Give the stream two quiet windows before probing for it. A new
    // surface, visible panel or captured transient already has evidence.
    fn needs_probe(
        self,
        gap: Duration,
        fresh: bool,
        settling: bool,
        status: Option<Status>,
    ) -> bool {
        if !fresh {
            return gap >= POLL * 3;
        }
        self == Self::Panel
            && !settling
            && gap >= Duration::from_millis(2 * QUIET_MS)
            && status.is_some_and(|s| !s.has_panel() && s.recovered_largest < MIN_PANEL_TILES)
    }

    fn ready(self, elapsed: u64, status: Option<Status>) -> bool {
        if elapsed < QUIET_MS
            || status.is_some_and(|s| s.moving && !(self == Self::Panel && s.largest_stable))
        {
            return false;
        }
        match self {
            Self::Panel => status.is_some_and(Status::has_panel),
            Self::Response => status.map_or(elapsed >= 1350, |s| s.response_ready(elapsed, false)),
            Self::Ordinary => elapsed >= 300 || status.is_some_and(|s| s.changed),
        }
    }
}

struct Grant {
    feedback: Option<Arc<dyn Feedback>>,
    cancel: Option<Arc<AtomicBool>>,
    revoked: AtomicBool,
}

impl Grant {
    // Latch revocation. A later grant belongs to a different input lease.
    fn check(&self) -> Result<()> {
        if self.revoked.load(Ordering::Acquire)
            || self
                .cancel
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Acquire))
            || self
                .feedback
                .as_ref()
                .is_some_and(|f| f.check_observe().is_err())
        {
            self.revoked.store(true, Ordering::Release);
            anyhow::bail!("window observation cancelled or permission revoked");
        }
        Ok(())
    }
}

struct Samples {
    matrix: Matrix,
    size: [usize; 2],
    // Hold only the tiny press neighbourhoods until the final pre-input check.
    checked: Vec<spatial::CheckedPoint>,
    opening_panel: bool,
    delivered: bool,
    delivered_snapshot: Option<u64>,
    action_revision: u64,
    target: Option<spatial::Rect>,
    grid: Grid,
    // A later click must be checked against a sample after the last input,
    // even when an earlier layout transition still owns the grid epoch.
    last_input: u64,
    epoch: u64,
    armed: bool,
    last: Option<u64>,
    first: Option<Instant>,
}

impl Samples {
    fn new(w: usize, h: usize) -> Self {
        Self {
            matrix: Matrix::new(0, 0, spatial::Config::from_env()),
            size: [0, 0],
            checked: Vec::new(),
            opening_panel: false,
            delivered: false,
            delivered_snapshot: None,
            action_revision: 0,
            target: None,
            grid: Grid::new(w, h),
            last_input: 0,
            epoch: stream::now(),
            armed: false,
            first: None,
            last: None,
        }
    }

    fn sample(&mut self, pixels: &[u8], stride: usize, tick: u64) {
        if self.last.is_some_and(|last| tick <= last) {
            return;
        }
        self.grid
            .sample(pixels, stride, stream::elapsed_ms(self.epoch, tick));
        if self.armed && tick < self.epoch {
            // A callback captured before the action can arrive after arm().
            // Keep the pixels (a static window might never send more), but
            // do not attribute this transition to the new action.
            self.grid.reset();
            self.action_revision = self.matrix.revision();
            self.matrix.begin_input();
            self.matrix.rebase_scroll();
        }
        self.last = Some(tick);
        self.first.get_or_insert_with(Instant::now);
    }

    fn scroll_ready(&mut self, now: Instant, elapsed: u64, current: bool) -> bool {
        let ms = stream::elapsed_ms(self.epoch, stream::now());
        let redraw = self.grid.scroll_redraw_age(ms);
        // Only a quiet, unchanged viewport gets the short no-op timeout.
        // A small post-wheel update can precede the actual document, and
        // an idle heartbeat does not cover a queued or in-flight sample.
        // Respect the existing local response limit for unrelated animation.
        if elapsed < 1050
            && self.matrix.scroll_deadline().is_none()
            && redraw.is_none()
            && (!current || self.grid.status(ms).changed)
        {
            return false;
        }
        self.matrix.scroll_ready(now, elapsed, redraw)
    }

    // Only carry a recovered region across actual actions in this batch.
    // Changes while the stream was warming up preceded the first input.
    fn arm(&mut self, tick: u64) -> bool {
        let recovered = self.armed
            && self
                .grid
                .status(stream::elapsed_ms(self.epoch, tick))
                .recovered_largest
                >= MIN_PANEL_TILES;
        self.action_revision = self.matrix.revision();
        self.matrix.begin_input();
        self.armed = true;
        self.last_input = tick;
        self.epoch = tick;
        self.grid.reset();
        recovered
    }
}

// Dropping a source invalidates its callbacks
// even if the OS is still completing an asynchronous stream switch.
struct Source {
    grant: Arc<Mutex<std::sync::Weak<Grant>>>,
    stream: Stream,
    worker: Worker,
    events: Events,
    samples: Arc<(Mutex<Samples>, Condvar)>,
}

fn dimensions(win: &WindowInfo) -> (usize, usize) {
    let size = win.frame.size;
    let edge = size.width.max(size.height);
    let scale = |n: f64| ((32. * n / edge).round() as usize).clamp(1, 32) * 8;
    (scale(size.width), scale(size.height))
}

impl Source {
    fn new(pid: u32, win: &WindowInfo, grant: &Arc<Grant>, on_screen: bool) -> Option<Self> {
        let (w, h) = dimensions(win);
        let samples = Arc::new((Mutex::new(Samples::new(w, h)), Condvar::new()));
        let owner = Arc::new(Mutex::new(Arc::downgrade(grant)));
        let worker = Worker::start(&samples, &owner, (w, h))?;
        let send = worker.sender();
        let current = owner.clone();
        let stream = Stream::start(
            pid,
            win.id?,
            win.frame.size.width.round() as usize,
            win.frame.size.height.round() as usize,
            on_screen,
            move |frame| {
                let grant = current.lock().unwrap().upgrade();
                grant.is_some_and(|g| g.check().is_ok()) && send(frame)
            },
        )?;
        let wake = Arc::downgrade(&samples);
        Some(Self {
            stream,
            worker,
            events: Events::start(pid, win, move || {
                if let Some(samples) = wake.upgrade() {
                    samples.1.notify_all();
                }
            }),
            samples,
            grant: owner,
        })
    }

    fn ready_samples(&self) -> Option<MutexGuard<'_, Samples>> {
        let state = self.samples.0.lock().ok()?;
        if !self.stream.valid() || self.stream.suspended() {
            return None;
        }
        state.first?;
        Some(state)
    }

    /// Join the asynchronous comparison for decisions that rely on current
    /// pixels. Never wait on future motion indefinitely or trust a heartbeat.
    fn current_samples(&self) -> Option<MutexGuard<'_, Samples>> {
        let state = self.worker.drain(&self.samples)?;
        if !self.stream.valid() || self.stream.suspended() {
            return None;
        }
        state.first?;
        Some(state)
    }

    fn stats(&self) -> Option<(Status, u64, SurfaceFrame)> {
        let state = self.ready_samples()?;
        let status = state
            .grid
            .status(stream::elapsed_ms(state.epoch, stream::now()));
        let frame = SurfaceFrame {
            first: state.first?,
            drawn_panel: state.opening_panel
                && !status.moving
                && !status.placeholder()
                && self.worker.current(&state)
                && state.grid.has_panel_detail(),
        };
        Some((status, state.matrix.revision(), frame))
    }
}

pub(crate) struct Watch {
    session: Option<std::sync::Weak<Session>>,
    pid: u32,
    resumed: bool,
    idle_change: bool,
    batch_change: bool,
    pub(super) content_pending: bool,
    selected: Option<Candidate>,
    grant: Arc<Grant>,
    source: Option<Source>,
    transition: sheet::Transition,
    window: WindowInfo,
    started: Instant,
    expect: Expect,
    previous_recovery: bool,
    _restore: Option<Box<dyn Send>>,
    feedback: ActionState,
    pending: Option<Plan>,
    incremental: bool,
    refreshed_layout: bool,
}

#[derive(Default)]
struct ActionState {
    focus: Option<Focus>,
    observed_focus: Option<Focus>,
    cursor: u64,
    bounds: Option<computer_use::Rect>,
    activity: Activity,
}

pub(crate) struct Candidate {
    pub(crate) id: u64,
    pub(crate) window: WindowInfo,
    revision: Option<u64>,
    tiles: Option<TileMap>,
    pub(crate) dynamic: bool,
    recent_motion: bool,
    timed_out: bool,
    note: Option<String>,
}

impl Candidate {
    /// A recently moving surface still requires detailed local evidence on
    /// the next press, even if the frame was quiet throughout PNG encoding.
    pub(crate) fn requires_detail(&self) -> bool {
        self.dynamic || self.recent_motion
    }

    pub(crate) fn take_tiles(&mut self) -> Option<TileMap> {
        self.tiles.take()
    }

    // The stream keeps sampling while the selected frame is
    // resized and encoded. A later frame does not invalidate these pixels.
    fn confirm_surface(
        &mut self,
        captured: &WindowInfo,
        current: Option<&WindowInfo>,
        latest: Option<u64>,
    ) -> Result<()> {
        let matches = |w: &WindowInfo| w.id == Some(self.id) && w.frame == self.window.frame;
        ensure!(
            matches(captured),
            "Captured window no longer matches the selected surface."
        );
        ensure!(
            current.is_some_and(matches),
            "Window changed during capture. Inspect the application again."
        );
        if let Some(selected) = self.revision {
            let latest = latest
                .ok_or_else(|| anyhow::anyhow!("window stream interrupted during capture"))?;
            self.dynamic |= selected != latest;
        }
        Ok(())
    }

    pub(crate) fn into_note(self) -> Option<String> {
        const DYNAMIC: &str = "dynamic: The view may still be changing. If the target is clear, \
            use the returned snapshot_id. Recheck only if unclear. Do not replay the action.";
        if self.dynamic {
            Some(match self.note {
                Some(note) => format!("{DYNAMIC}\n{note}"),
                None => DYNAMIC.to_owned(),
            })
        } else {
            self.note
        }
    }
}

impl Watch {
    // Wait for a real pre-input frame. Never backfill a missing baseline
    // with the first image after dispatch. Fail over to window metadata.
    pub(crate) fn prepare(&mut self, stopped: impl Fn() -> bool) -> Result<()> {
        self.prepare_source(stopped, false)
    }

    pub(crate) fn prepare_first_view(&mut self, stopped: impl Fn() -> bool) -> Result<()> {
        // In a fresh host process ScreenCaptureKit may spend over a second
        // constructing the first content filter, before it submits a frame.
        // Only a requested initial image gets this cold-start budget.
        self.prepare_source(stopped, true)
    }

    fn prepare_source(&mut self, stopped: impl Fn() -> bool, first_view: bool) -> Result<()> {
        if let Some(source) = &self.source {
            let deadline =
                |s: &Samples| prepare_until(self.started, self.resumed, first_view, s.first);
            let mut state = source.samples.0.lock().unwrap();
            let ready_at = |s: &Samples| {
                s.first.filter(|_| !self.resumed).map(|first| {
                    startup_ready_at(first, first_view && s.matrix.revision() == 1, deadline(s))
                })
            };
            // Idle frames are heartbeats, never replacement pixels. If the
            // stream lost its cadence, wait for a fresh sample on resume.
            let missing = |s: &Samples| {
                s.first.is_none()
                    // Started and the first Complete frame can both precede
                    // the fully composited surface. A second revision alone
                    // is not proof that compositor startup has finished.
                    || ready_at(s).is_some_and(|t| Instant::now() < t)
                    || source.stream.suspended()
                    || !source.worker.current(s)
                    || (self.resumed && !source.stream.fresh())
            };
            // The native callback can submit a newer sample even while
            // Samples is locked. Do not re-test a successful readiness
            // decision and drop a healthy source on that race. The actual
            // press and image paths still drain and validate the latest frame.
            let unavailable = loop {
                if !source.stream.valid() {
                    break true;
                }
                if !missing(&state) {
                    break false;
                }
                if Instant::now() >= deadline(&state) {
                    break true;
                }
                ensure!(!stopped(), "desktop control stopped");
                drop(state);
                self.grant.check()?;
                if self.resumed {
                    source.stream.probe(false);
                }
                state = source.samples.0.lock().unwrap();
                if !missing(&state) {
                    break !source.stream.valid();
                }
                let now = Instant::now();
                let until = deadline(&state);
                let next = ready_at(&state).filter(|&t| t > now).unwrap_or(until);
                let wait = next.min(until).saturating_duration_since(now).min(POLL);
                state = source.samples.1.wait_timeout(state, wait).unwrap().0;
            };
            drop(state);
            if unavailable {
                tracing::debug!(
                    elapsed_ms = self.started.elapsed().as_millis(),
                    valid = source.stream.valid(),
                    suspended = source.stream.suspended(),
                    "missing pre-input frame, falling back to window metadata"
                );
                self.source = None;
            }
        }
        self.grant.check()
    }

    pub(super) fn check_window(&self, window: &WindowInfo) -> Result<()> {
        self.grant.check()?;
        ensure!(
            self.window.id == window.id && self.window.frame == window.frame,
            "Window changed before clicking. Inspect a fresh observation."
        );
        Ok(())
    }

    // Do not reset the pre-action baseline. We only advance the lower bound
    // for evidence that can authorize a *subsequent* coordinate.
    pub(crate) fn dispatched(&self) {
        let tick = stream::now();
        if let Some(source) = &self.source {
            let mut state = source.samples.0.lock().unwrap();
            state.last_input = tick;
        }
    }

    pub(crate) fn arm(&mut self, expect: Expect) -> Result<()> {
        self.grant.check()?;
        if let Some(s) = &self.source {
            let Some(mut state) = s.current_samples() else {
                if self.feedback.activity == Activity::Scroll {
                    // Per-tick window checks remain mandatory, even when
                    // the observer is temporarily unable to supply pixels.
                    self.grant.check()?;
                    self.source = None;
                    self.expect = expect;
                    self.started = Instant::now();
                    return Ok(());
                }
                anyhow::bail!("stale_target: the window stream is behind. No input sent.");
            };
            for checked in std::mem::take(&mut state.checked) {
                ensure!(
                    state.matrix.still_matches(&checked),
                    "stale_target: the visual target changed before dispatch. No input sent."
                );
            }
            let tick = stream::now();
            let elapsed = stream::elapsed_ms(state.epoch, tick);
            let status = state.grid.status(elapsed);
            if !self.resumed && !state.armed && !state.delivered {
                state.matrix.baseline_before_input();
            }
            if self.resumed {
                self.idle_change = view_changed(status) || state.matrix.ready(Instant::now());
                self.previous_recovery |= status.recovered_largest >= MIN_PANEL_TILES;
                self.resumed = false;
            }
            self.batch_change |= state.armed && view_changed(status);
            let editor = self.feedback.activity == Activity::Typing
                && self.feedback.focus.is_some_and(|f| f.editable);
            if state.armed && self.expect.carry_into(expect, elapsed, status, editor) {
                state.last_input = tick;
                state.target(&self.window, &self.feedback);
                return Ok(());
            }
            self.previous_recovery |= state.arm(tick);
            state.target(&self.window, &self.feedback);
        }
        self.expect = expect;
        self.started = Instant::now();
        Ok(())
    }

    pub(crate) fn require_content(&self) -> Result<()> {
        ensure!(!self.content_pending, crate::ui::ContentPending);
        Ok(())
    }

    pub(crate) fn select_changed(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        stopped: impl Fn() -> bool,
    ) -> Result<bool> {
        let frame = self.window.frame;
        let selected = self.wait(original, before, stopped)?;
        if self.content_pending {
            // Keep the last committed mosaic. A placeholder cannot replace
            // its pixels or authorize coordinates for a later action.
            return Ok(false);
        }
        self.incremental =
            !self.transition.restored && selected.id == original && selected.window.frame == frame;
        // A history refresh determines the shape of the next *needed*
        // image. It must never manufacture a change on a static window.
        let changed = !self.incremental
            || self
                .source
                .as_ref()
                .and_then(Source::current_samples)
                .is_none_or(|mut s| {
                    !s.delivered
                        || s.matrix.ready(Instant::now())
                        || (self.expect == Expect::Panel
                            && s.matrix.recovered_since(s.action_revision))
                });
        if changed {
            self.selected = Some(selected);
        }
        Ok(changed)
    }

    pub(crate) fn wait(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        stopped: impl Fn() -> bool,
    ) -> Result<Candidate> {
        ensure!(
            self.pid == before.pid && before.ids.contains(&original),
            "application or window changed before observation"
        );
        if let Some(selected) = self.selected.take() {
            self.grant.check()?;
            ensure!(!stopped(), "observation cancelled");
            // The popup selected by automatic observation may have vanished
            // before the caller requested its image. Never encode it blindly.
            if selected.id == original && !self.transition.restored
                || self
                    .transition
                    .target(original, before, &sheet::stack(before.pid))?
                    .as_ref()
                    .is_some_and(|w| w.id == Some(selected.id) && w.frame == selected.window.frame)
            {
                return Ok(selected);
            }
        }
        let mut previous = None;
        let mut last_probe = self.started;
        let mut checked_focus = None;
        let mut editor = false;
        let mut since = Instant::now();
        let mut until = self.started + DEADLINE;
        loop {
            ensure!(!stopped(), "observation cancelled");
            self.grant.check()?;
            let target = self
                .transition
                .target(original, before, &sheet::stack(before.pid))?;
            let now = Instant::now();
            let elapsed = now.duration_since(self.started).as_millis() as u64;
            let mut surface_wake = None;
            if let Some(win) = target {
                let id = win.id.ok_or_else(|| anyhow::anyhow!("window missing ID"))?;
                let new = id != original && !before.ids.contains(&id);
                if self.window.id != win.id
                    || self.window.frame != win.frame
                    || (self.transition.restored && previous.is_none())
                {
                    // The pending PNG, action cursor and tile history belong
                    // to the old surface. Start fresh even if a popup appeared
                    // and closed between confirmation and the next poll.
                    self.pending = None;
                    self.incremental = false;
                    self.previous_recovery |= self.transition.restored;
                    self.source = None;
                    self.grant.check()?;
                    // sheet::stack just verified this on-screen surface. Do
                    // not enumerate off-screen windows while switching streams.
                    self.source = Source::new(before.pid, &win, &self.grant, true);
                    self.window = win.clone();
                    self.feedback = ActionState::default();
                    if new {
                        if let Some(source) = &self.source {
                            let mut samples = source.samples.0.lock().unwrap();
                            samples.opening_panel = true;
                            samples.matrix.target(None, Activity::Panel);
                        }
                    }
                }
                let same = previous
                    .as_ref()
                    .is_some_and(|w: &WindowInfo| w.id == win.id && w.frame == win.frame);
                if !same {
                    since = now;
                }
                let stats = self.source.as_ref().and_then(Source::stats);
                let status = stats.map(|(s, _, _)| s);
                let changed_window = id != original;
                let settling = changed_window || self.transition.restored;
                if let Some(source) = &self.source {
                    if self.expect.needs_probe(
                        now.duration_since(last_probe),
                        source.stream.fresh(),
                        settling,
                        status,
                    ) {
                        last_probe = now;
                        source
                            .stream
                            .probe(!settling && self.expect == Expect::Panel);
                    }
                }
                let placeholder = !settling
                    && self.expect == Expect::Response
                    && status.is_some_and(Status::placeholder);
                if placeholder {
                    // Keep listening for the first settled document, even
                    // when it begins drawing just before the soft deadline.
                    until = self.started + CONTENT_DEADLINE;
                }
                let suspended = self.source.as_ref().is_some_and(|s| s.stream.suspended());
                // A new panel must have stable geometry and time to draw
                // its first frame. Its contents may animate indefinitely.
                let surface_ready = if settling && same && !suspended {
                    let due = surface_ready_at(
                        since,
                        stats.map(|(_, _, frame)| frame),
                        self.source.as_ref().is_some_and(|s| s.stream.valid()),
                        until,
                    );
                    // A 33 ms poll can otherwise skip the last usable
                    // interval even after the panel has drawn.
                    surface_wake = (due > now).then_some(due);
                    now >= due
                } else {
                    !settling && !suspended
                };
                let moving = status.is_some_and(|s| s.moving);
                if self.expect == Expect::Response && !settling && elapsed >= 80 {
                    if let Some(src) = &self.source {
                        let revision = src.events.revision();
                        if src.events.focus_changed_since(self.feedback.cursor)
                            && checked_focus != Some(revision)
                        {
                            checked_focus = Some(revision);
                            editor = Focus::read(self.pid, &win).is_some_and(|f| {
                                f.editable
                                    && self.feedback.focus.is_none_or(|old| !old.same_element(f))
                            });
                        }
                    }
                }
                let progress = self.source.as_ref().and_then(|src| {
                    let mut s = src.ready_samples()?;
                    if !settling
                        && self.expect == Expect::Ordinary
                        && self.feedback.activity == Activity::Scroll
                    {
                        surface_wake = s.matrix.scroll_deadline().filter(|&at| at > now);
                        let current = src.worker.current(&s);
                        return Some(s.scroll_ready(now, elapsed, current));
                    }
                    let relevant = s.matrix.changed_since(s.action_revision, s.target);
                    let ready = s.matrix.response_ready(now);
                    let event = src.events.focus_changed_since(self.feedback.cursor)
                        || src.events.value_changed_since(self.feedback.cursor)
                        || src.events.invalidated_since(self.feedback.cursor);
                    let activity = s.matrix.changed_since(s.action_revision, None);
                    let due = ready && (relevant || (activity && elapsed >= 80));
                    let recovered = s.matrix.recovered_since(s.action_revision);
                    let pending = relevant
                        && s.target.map_or_else(
                            || !ready && s.matrix.deadline().is_some(),
                            |area| s.matrix.needs_context(area),
                        );
                    Some(if self.expect == Expect::Response {
                        status.is_some_and(|s| s.response_ready(elapsed, editor))
                            && !pending
                            && (due || event || recovered || elapsed >= 1350)
                    } else {
                        due || (event && elapsed >= 80 && !pending)
                            || (recovered && elapsed >= QUIET_MS && !pending)
                            || elapsed >= if pending { 1050 } else { 300 }
                    })
                });
                let panel_placeholder = new && status.is_some_and(Status::placeholder);
                let ready = surface_ready
                    && !panel_placeholder
                    && if settling {
                        true
                    } else if self.expect == Expect::Panel {
                        self.expect.ready(elapsed, status)
                            || status.is_some_and(|s| {
                                s.recovered_largest >= MIN_PANEL_TILES
                                    && !s.moving
                                    && s.largest < MIN_VIEW_TILES
                            })
                    } else {
                        progress.unwrap_or_else(|| self.expect.ready(elapsed, status))
                    };
                if ready || now >= until {
                    // The new window is identified and stationary but its
                    // live image can still be in flight at the deadline.
                    // Keep just that grant for a read-only refresh. Never
                    // bind the parent, replay the opener or use a late still.
                    let pending_panel = new
                        && same
                        && !suspended
                        && self.session.is_some()
                        && now.duration_since(since) >= Duration::from_millis(QUIET_MS)
                        && self.source.as_ref().is_some_and(|s| s.stream.valid())
                        && (!surface_ready || stats.is_none() || panel_placeholder);
                    ensure!(
                        surface_ready || pending_panel,
                        "New window did not settle before the observation deadline. Inspect it again."
                    );
                    self.grant.check()?;
                    if settling && stats.is_none() && !pending_panel {
                        // Do not race a still fallback with a first frame
                        // that has not passed the settling check above.
                        self.source = None;
                    }
                    self.content_pending = placeholder || pending_panel || panel_placeholder;
                    let note = if self.content_pending {
                        Some("content_pending: The response did not finish drawing before the deadline. This view is unconfirmed. Do not replay the input.".into())
                    } else if self.previous_recovery
                        || (!changed_window
                            && status.is_some_and(|s| {
                                s.recovered
                                    && (!s.changed
                                        || (s.recovered_largest >= MIN_PANEL_TILES
                                            && s.largest < MIN_PANEL_TILES))
                            }))
                    {
                        Some("A visual change appeared and reverted. The image shows the current window only. Verify the result before retrying.".into())
                    } else if self.idle_change {
                        Some("The window changed between calls. Inspect its current state before attributing any change to this action.".into())
                    } else if !changed_window && !ready && !moving && self.expect == Expect::Panel {
                        Some("No dialog was confirmed. Inspect the current window and window list before retrying.".into())
                    } else {
                        None
                    };
                    tracing::debug!(
                        elapsed_ms=elapsed, stream=stats.is_some(),
                        first_ms=?status.and_then(|s|s.first_ms),
                        largest=?status.map(|s|s.largest), ready,
                        content_pending=self.content_pending,
                        "window observation"
                    );
                    if let Some(mut state) = self.source.as_ref().and_then(Source::ready_samples) {
                        let ms = stream::elapsed_ms(state.epoch, stream::now());
                        state.grid.begin_capture(id, win.frame, ms);
                    }
                    return Ok(Candidate {
                        id,
                        window: win,
                        revision: stats.map(|(_, r, _)| r),
                        tiles: None,
                        dynamic: moving || !ready,
                        recent_motion: moving,
                        timed_out: !ready,
                        note,
                    });
                }
                previous = Some(win);
            } else {
                previous = None;
                ensure!(
                    elapsed < 300 && now < until,
                    "Target closed without a verified parent. Inspect the application again."
                );
            }
            let deadline = surface_wake.unwrap_or(until).min(until);
            let wait = POLL.min(deadline.saturating_duration_since(Instant::now()));
            if let Some(source) = self.source.as_ref() {
                let s = source.samples.0.lock().unwrap();
                let now = Instant::now();
                let wake = s
                    .matrix
                    .next_wakeup(now)
                    .map_or(wait, |t| t.saturating_duration_since(now).min(wait));
                drop(source.samples.1.wait_timeout(s, wake).unwrap());
            } else {
                std::thread::sleep(wait);
            }
        }
    }

    // A fallback screenshot can fail before confirmation if the popup
    // closed. Only the disappearance of the tracked popup warrants a retry.
    pub(crate) fn retry_transition(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        selected_id: u64,
    ) -> Result<bool> {
        self.grant.check()?;
        if !self.transition.following(selected_id) || self.started.elapsed() >= DEADLINE {
            return Ok(false);
        }
        before.check_background()?;
        let (_, retry) =
            self.capture_transition(original, before, selected_id, &sheet::stack(self.pid))?;
        self.grant.check()?;
        Ok(retry)
    }

    fn capture_transition(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        selected_id: u64,
        windows: &[WindowInfo],
    ) -> Result<(Option<WindowInfo>, bool)> {
        ensure!(
            self.pid == before.pid && before.ids.contains(&original),
            "application or window changed during capture"
        );
        let tracking = self.transition.following(selected_id);
        let current = self.transition.target(original, before, windows)?;
        let opened = selected_id == original
            && current
                .as_ref()
                .and_then(|w| w.id)
                .is_some_and(|id| !before.ids.contains(&id));
        let dismissed = tracking && self.transition.restored;
        let retry = (opened || dismissed) && self.started.elapsed() < DEADLINE;
        if retry {
            self.pending = None;
            self.incremental = false;
        }
        Ok((current, retry))
    }

    // Recheck both directions of a popup transition. Only the image is
    // retried. No input is reissued and a rejected image is never bound.
    pub(crate) fn confirm(
        &mut self,
        original: u64,
        before: &WindowBaseline,
        selected: &mut Candidate,
        captured: &WindowInfo,
    ) -> Result<bool> {
        self.grant.check()?;
        let (current, retry) =
            self.capture_transition(original, before, selected.id, &sheet::stack(self.pid))?;
        if retry {
            return Ok(false);
        }
        let mut state = self
            .source
            .as_ref()
            .and_then(|src| src.current_samples().or_else(|| src.ready_samples()));
        // Loading can begin after selection, while AX or PNG work is in
        // progress. Rejoin the existing watch, never bind that placeholder.
        let watching_response =
            selected.id == original && self.expect == Expect::Response && !self.transition.restored;
        if (watching_response || self.transition.following(selected.id))
            && state.as_ref().is_some_and(|s| {
                s.grid
                    .status(stream::elapsed_ms(s.epoch, stream::now()))
                    .placeholder()
            })
        {
            self.pending = None;
            self.content_pending = true;
            return Ok(false);
        }
        self.confirm_pixels(selected, captured, current.as_ref(), state.as_deref())?;
        // Resize/PNG encoding runs concurrently with the diff worker. If a
        // new layout replaced the chosen one, discard the uncommitted PNG
        // once. Reuse the original deadline, baseline and input receipt.
        if !self.refreshed_layout
            && self.pending.is_some()
            && selected.id == original
            && !self.transition.restored
            && (self.expect == Expect::Response
                || (self.feedback.activity == Activity::Scroll
                    && !selected.timed_out
                    && self.started.elapsed() < DEADLINE))
            && state
                .as_ref()
                .is_some_and(|s| s.grid.layout_changed_during_capture())
        {
            self.refreshed_layout = true;
            self.pending = None;
            return Ok(false);
        }
        // The coarse grid includes deferred areas. Only the delivered
        // mosaic may authorize points in a partial image.
        if self.pending.as_ref().is_none_or(|plan| plan.keyframe) {
            selected.tiles = state.as_mut().and_then(|s| s.grid.finish_capture());
        }
        Ok(true)
    }

    fn confirm_pixels(
        &self,
        selected: &mut Candidate,
        captured: &WindowInfo,
        current: Option<&WindowInfo>,
        state: Option<&Samples>,
    ) -> Result<()> {
        let latest = state.map(|s| s.matrix.revision());
        let Some(plan) = &self.pending else {
            return selected.confirm_surface(captured, current, latest);
        };
        // Validate the real revision even when only the compositor mask
        // changed. Earlier and later movement both tighten the next press.
        selected.recent_motion |= selected.revision != Some(plan.revision);
        selected.revision = Some(plan.revision);
        selected.confirm_surface(captured, current, latest)?;
        selected.recent_motion |= selected.dynamic;
        selected.dynamic =
            selected.timed_out || !state.is_some_and(|s| s.matrix.settled_at_capture(plan));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use computer_use::Rect;

    fn selected(window: &WindowInfo, revision: Option<u64>) -> Candidate {
        Candidate {
            id: window.id.unwrap(),
            window: window.clone(),
            revision,
            tiles: None,
            dynamic: false,
            recent_motion: false,
            timed_out: false,
            note: None,
        }
    }

    fn test_watch(win: &WindowInfo) -> Watch {
        Watch {
            session: None,
            pid: 1,
            selected: None,
            resumed: false,
            idle_change: false,
            batch_change: false,
            content_pending: false,
            grant: Arc::new(Grant {
                feedback: None,
                cancel: None,
                revoked: AtomicBool::new(false),
            }),
            source: None,
            transition: sheet::Transition::new(win.frame),
            window: win.clone(),
            started: Instant::now(),
            expect: Expect::Ordinary,
            previous_recovery: false,
            _restore: None,
            feedback: Default::default(),
            pending: None,
            incremental: false,
            refreshed_layout: false,
        }
    }

    #[test]
    fn capturing_a_transient_popup_retries_only_the_verified_surface() -> Result<()> {
        let doc = WindowInfo::new(Some(89), None, Rect::new(0., 0., 1072., 634.));
        let popup = WindowInfo::new(Some(96), None, Rect::new(40., 50., 280., 128.));
        let mut watch = test_watch(&doc);
        let mut before = WindowBaseline {
            pid: watch.pid,
            ids: vec![89],
            ..WindowBaseline::default()
        };
        let open = [popup, doc.clone()];
        let closed = std::slice::from_ref(&doc);
        watch.incremental = true;
        assert!(watch.capture_transition(89, &before, 89, &open)?.1);
        assert!(!watch.incremental);
        assert!(!watch.capture_transition(89, &before, 96, &open)?.1);
        assert!(!watch.retry_transition(89, &before, 97)?);
        before.pid = 2;
        assert!(watch.capture_transition(89, &before, 96, closed).is_err());
        before.pid = watch.pid;
        let (current, retry) = watch.capture_transition(89, &before, 96, closed)?;
        assert!(retry && watch.transition.restored);
        assert_eq!(current.as_ref(), Some(&doc));
        assert!(!watch.capture_transition(89, &before, 89, closed)?.1);
        assert!(watch.capture_transition(89, &before, 89, &open).is_err());
        Ok(())
    }

    #[test]
    fn cancelled_or_expired_popup_capture_cannot_retry() -> Result<()> {
        let doc = WindowInfo::new(Some(89), None, Rect::new(0., 0., 1072., 634.));
        let popup = WindowInfo::new(Some(96), None, Rect::new(40., 50., 280., 128.));
        let mut watch = test_watch(&doc);
        let before = WindowBaseline {
            pid: watch.pid,
            ids: vec![89],
            ..WindowBaseline::default()
        };
        watch.capture_transition(89, &before, 89, &[popup, doc.clone()])?;
        watch.started -= DEADLINE;
        assert!(!watch.retry_transition(89, &before, 96)?);
        assert!(!watch.capture_transition(89, &before, 96, &[doc])?.1);
        watch.grant.revoked.store(true, Ordering::Release);
        assert!(watch.retry_transition(89, &before, 96).is_err());
        Ok(())
    }

    #[test]
    fn saved_tiles_cannot_replace_a_live_stream_or_grant() {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 100., 100.));
        let mut shot = selected(&win, Some(0));
        let mut grid = Grid::new(8, 8);
        let mut pixels = [255; 8 * 8 * 4];
        pixels[..4 * 8 * 4].fill(0);
        grid.sample(&pixels, 32, 0);
        grid.begin_capture(shot.id, win.frame, 150);
        shot.tiles = grid.finish_capture();
        let tiles = shot.take_tiles().unwrap();
        assert!(shot.take_tiles().is_none());
        let point = win.frame.center();
        assert!(tiles.matches(&win, point, &grid));
        let watch = test_watch(&win);
        assert!(watch.check_point(&tiles, &win, point).is_err());
        watch.grant.revoked.store(true, Ordering::Release);
        let error = watch.check_point(&tiles, &win, point).unwrap_err();
        assert!(error.to_string().contains("revoked"));
    }

    #[test]
    fn a_settled_one_frame_response_is_not_dynamic_during_encoding() -> Result<()> {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 8., 8.));
        let mut watch = test_watch(&win);
        let mut state = Samples::new(8, 8);
        state.matrix = Matrix::new(8, 8, spatial::Config::default());
        let start = Instant::now();
        for (ms, value) in [(0, 255), (1, 128)] {
            let pixels = [value; 8 * 8 * 4];
            state.grid.sample(&pixels, 32, ms);
            assert!(state
                .matrix
                .sample(&pixels, 32, None, start + Duration::from_millis(ms)));
        }
        // The actual 50 ms stable window has elapsed, but the legacy motion
        // hint retains this one transition for a further 100 ms.
        let now = start + Duration::from_millis(51);
        assert!(state.matrix.ready(now));
        let mut shot = selected(&win, Some(state.matrix.revision()));
        shot.dynamic = state.grid.status(51).moving;
        assert!(shot.dynamic);
        watch.pending = Some(state.matrix.plan(now, true, None).unwrap());
        watch.confirm_pixels(&mut shot, &win, Some(&win), Some(&state))?;
        assert!(
            !shot.dynamic,
            "one settled change preceded the encoded frame"
        );
        assert!(shot.requires_detail());
        assert!(shot.into_note().is_none());
        Ok(())
    }

    #[test]
    fn capture_stability_uses_the_planned_pixels_and_preserves_click_checks() -> Result<()> {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 8., 8.));
        let mut watch = test_watch(&win);
        let mut state = Samples::new(8, 8);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let frame = || {
            let mut matrix = Matrix::new(8, 8, spatial::Config::default());
            assert!(matrix.sample(&[255; 256], 32, None, at(0)));
            assert!(matrix.sample(&[128; 256], 32, None, at(10)));
            matrix
        };
        state.matrix = frame();
        watch.pending = state.matrix.plan(at(60), true, None);
        let revision = watch.pending.as_ref().unwrap().revision;
        // One change after wait(), but already settled before selecting
        // the PNG. The note and the stricter click guard are independent.
        let mut prior = selected(&win, Some(revision - 1));
        watch.confirm_pixels(&mut prior, &win, Some(&win), Some(&state))?;
        assert!(!prior.dynamic && prior.requires_detail());
        let mut timeout = selected(&win, Some(revision));
        timeout.timed_out = true;
        watch.confirm_pixels(&mut timeout, &win, Some(&win), Some(&state))?;
        assert!(timeout.dynamic && timeout.requires_detail());

        // A capture can change during encoding and then revert. Both that
        // case and a new stream reusing the same revision stay conservative.
        for (ms, value) in [(61, 64), (62, 128)] {
            assert!(state.matrix.sample(&[value; 256], 32, None, at(ms)));
        }
        let mut drift = selected(&win, Some(revision));
        watch.confirm_pixels(&mut drift, &win, Some(&win), Some(&state))?;
        assert!(drift.dynamic && drift.requires_detail());
        state.matrix = frame();
        assert_eq!(state.matrix.revision(), revision);
        let mut replaced = selected(&win, Some(revision));
        watch.confirm_pixels(&mut replaced, &win, Some(&win), Some(&state))?;
        assert!(replaced.dynamic && replaced.requires_detail());
        Ok(())
    }

    #[test]
    fn a_single_window_mask_repaint_is_not_scroll_motion_or_new_press_evidence() -> Result<()> {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 192., 192.));
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut watch = test_watch(&win);
        let mut state = Samples::new(192, 192);
        let mut pixels = vec![255; 192 * 192 * 4];
        let offset = |x: usize, y: usize| 4 * (192 * y + x);
        let center = offset(96, 96);
        let mut corners = Vec::new();
        for x in 0..16 {
            for col in [x, 191 - x] {
                for row in [15 - x, 176 + x] {
                    let i = offset(col, row);
                    pixels[i..i + 4].fill(80);
                    corners.push(i);
                }
            }
        }
        let target = spatial::Rect {
            x: 88,
            y: 88,
            width: 16,
            height: 16,
        };
        state.matrix = Matrix::new(192, 192, spatial::Config::default());
        state.matrix.target(Some(target), Activity::Scroll);
        assert!(state.matrix.sample(&pixels, 768, None, at(0)));
        pixels[center] = 128;
        assert!(state.matrix.sample(&pixels, 768, None, at(10)));
        let early = state.matrix.plan(at(20), true, None);
        watch.pending = state.matrix.plan(at(100), true, None);
        let plan = watch.pending.as_ref().unwrap();
        let revision = plan.revision;
        let view = plan.reference();
        let check = |watch: &Watch, state: &Samples, expected: bool| -> Result<()> {
            let mut shot = selected(&win, Some(revision));
            watch.confirm_pixels(&mut shot, &win, Some(&win), Some(state))?;
            assert_eq!(shot.dynamic, expected);
            assert!(shot.requires_detail());
            assert_eq!(shot.revision, Some(revision));
            Ok(())
        };
        pixels[offset(70, 60)] -= 1;
        for i in corners {
            pixels[i..i + 4].fill(81);
        }
        assert!(state.matrix.sample(&pixels, 768, None, at(1010)));
        check(&watch, &state, false)?;
        let mut other = test_watch(&win);
        other.pending = early;
        check(&other, &state, true)?;
        // A real change in the same frame as the mask must still win.
        for (i, value) in [
            (center, 129),
            (offset(51, 75), 252),
            (offset(0, 15) + 3, 82),
            (offset(72, 75) + 3, 254),
        ] {
            let mut changed = Samples::new(192, 192);
            changed.matrix = Matrix::new(192, 192, spatial::Config::default());
            changed.matrix.target(Some(target), Activity::Scroll);
            assert!(changed.matrix.sample(&plan.pixels, 768, None, at(0)));
            let mut other = test_watch(&win);
            other.pending = changed.matrix.plan(at(100), true, None);
            let mut live = pixels.clone();
            live[i] = value;
            assert!(changed.matrix.sample(&live, 768, None, at(1010)));
            let mut shot = selected(&win, Some(1));
            other.confirm_pixels(&mut shot, &win, Some(&win), Some(&changed))?;
            assert!(shot.dynamic && shot.requires_detail());
        }
        assert!(state.matrix.commit(plan, at(1020)));
        assert!(!state.matrix.matches_delivery(&view));
        assert!(state.matrix.sample(&plan.pixels, 768, None, at(1030)));
        check(&watch, &state, true)
    }

    #[test]
    fn a_continuously_changing_target_is_dynamic_at_the_emission_deadline() -> Result<()> {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 8., 8.));
        let mut watch = test_watch(&win);
        let mut state = Samples::new(8, 8);
        state.matrix = Matrix::new(8, 8, spatial::Config::default());
        let start = Instant::now();
        assert!(state.matrix.sample(&[0; 256], 32, None, start));
        state.matrix.target(None, Activity::Target);
        for i in 1..=6 {
            let at = start + Duration::from_millis(i * 10);
            assert!(state.matrix.sample(&[i as u8; 256], 32, None, at));
        }
        // The deadline forces a view at 60 ms. A short gap between animation
        // frames is also not sufficient evidence that motion has stopped.
        for ms in [60, 80] {
            let now = start + Duration::from_millis(ms);
            let mut shot = selected(&win, Some(state.matrix.revision()));
            watch.pending = Some(state.matrix.plan(now, false, None).unwrap());
            watch.confirm_pixels(&mut shot, &win, Some(&win), Some(&state))?;
            assert!(shot.dynamic && shot.requires_detail());
            assert!(shot.into_note().unwrap().contains("dynamic"));
        }
        Ok(())
    }

    #[test]
    fn content_drift_returns_the_image_and_preserves_existing_evidence() -> Result<()> {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 1072., 634.));
        for (start, end, moving, dynamic) in [
            (Some(24), Some(46), false, true),
            (Some(24), Some(24), true, true),
            (Some(24), Some(24), false, false),
            (None, None, false, false),
        ] {
            let mut shot = selected(&win, start);
            shot.dynamic = moving;
            shot.note = Some("A visual change appeared and reverted.".into());
            shot.confirm_surface(&win, Some(&win), end)?;
            assert_eq!(shot.dynamic, dynamic);
            let note = shot.into_note().unwrap();
            assert!(note.contains("reverted"));
            assert_eq!(note.contains("dynamic"), dynamic);
        }
        Ok(())
    }

    #[test]
    fn dynamic_content_never_authorizes_another_surface_or_lost_stream() {
        let win = WindowInfo::new(Some(89), None, Rect::new(0., 0., 1072., 634.));
        let mut shot = selected(&win, Some(24));
        shot.dynamic = true;
        for other in [
            WindowInfo::new(Some(90), None, win.frame),
            WindowInfo::new(win.id, None, Rect::new(1., 0., 1072., 634.)),
            WindowInfo::new(win.id, None, Rect::new(0., 0., 1072., 640.)),
        ] {
            assert!(shot.confirm_surface(&other, Some(&win), Some(46)).is_err());
            assert!(shot.confirm_surface(&win, Some(&other), Some(46)).is_err());
        }
        assert!(shot.confirm_surface(&win, None, Some(46)).is_err());
        assert!(shot.confirm_surface(&win, Some(&win), None).is_err());
    }

    fn surface_settled(
        since: Instant,
        frame: Option<SurfaceFrame>,
        starting: bool,
        now: Instant,
        until: Instant,
    ) -> bool {
        now >= surface_ready_at(since, frame, starting, until)
    }

    #[test]
    fn only_a_late_cold_source_gets_time_to_settle_before_input() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let cold = |first| prepare_until(start, false, false, first);
        assert_eq!(cold(None), at(1500));
        assert_eq!(cold(Some(at(180))), at(850));
        for ms in [840, 1010, 1350] {
            let first = at(ms);
            let limit = cold(Some(first));
            assert!(startup_ready_at(first, false, limit) <= limit);
            assert!(limit <= cold(None));
        }
        assert_eq!(cold(Some(at(1480))), at(1500));
        assert!(startup_ready_at(at(1480), false, at(1500)) > at(1500));
        for first in [None, Some(at(305))] {
            assert_eq!(prepare_until(start, true, false, first), at(330));
            assert_eq!(prepare_until(start, true, true, first), at(330));
            assert_eq!(prepare_until(start, false, true, first), at(3000));
        }
    }

    #[test]
    fn a_lone_first_view_waits_for_drawing_without_extending_the_grant() {
        let first = Instant::now();
        let at = |ms| first + Duration::from_millis(ms);
        // Identical samples do not establish a new revision. A real redraw
        // can release the wait immediately after the compositor barrier.
        assert_eq!(startup_ready_at(first, true, at(3000)), at(600));
        assert_eq!(startup_ready_at(first, false, at(3000)), at(66));
        assert_eq!(startup_ready_at(first, true, at(260)), at(260));
        assert!(startup_ready_at(first, true, at(30)) > at(30));
    }

    #[test]
    fn a_new_surface_waits_for_its_own_stream_within_the_input_deadline() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let until = start + DEADLINE;
        let since = at(1000);
        let frame = |ms, drawn_panel| {
            Some(SurfaceFrame {
                first: at(ms),
                drawn_panel,
            })
        };
        let late = frame(1390, false);
        assert!(!surface_settled(since, None, true, since + RESUME, until));
        assert!(!surface_settled(since, late, true, at(1539), until));
        assert!(surface_settled(since, late, true, at(1540), until));
        // A quick frame does not incur the cold-start wait.
        assert!(surface_settled(
            since,
            frame(1010, false),
            true,
            at(1160),
            until
        ));
        assert!(surface_settled(since, None, false, at(1150), until));
        assert!(surface_settled(
            start,
            None,
            true,
            start + COLD_STARTUP,
            until
        ));
        // A late but otherwise healthy source must not be discarded when
        // there is still time to receive a composited panel.
        assert!(!surface_settled(since, None, true, at(1650), until));
        assert!(!surface_settled(since, None, true, at(1799), until));
        assert!(surface_settled(since, None, true, until, until));
        assert!(!surface_settled(at(1700), None, false, until, until));
        assert!(!surface_settled(
            since,
            frame(1700, false),
            true,
            until,
            until
        ));
    }

    #[test]
    fn a_drawn_panel_can_use_the_final_quiet_interval_without_accepting_a_fresh_or_moved_window() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let until = start + DEADLINE;
        let first = at(1685);
        let frame = Some(SurfaceFrame {
            first,
            drawn_panel: true,
        });
        assert_eq!(surface_ready_at(at(1000), frame, true, until), at(1751));
        assert!(!surface_settled(at(1660), frame, true, until, until));
        assert!(!surface_settled(at(1000), None, true, at(1751), until));
    }

    #[test]
    fn panel_waits_use_the_stream_before_falling_back_to_native_probes() {
        let mut last = 0;
        let mut probes = 0;
        let quiet = Status::default();
        for ms in 0..1000 {
            let gap = Duration::from_millis(ms - last);
            assert!(!Expect::Ordinary.needs_probe(gap, true, false, Some(quiet)));
            assert!(!Expect::Response.needs_probe(gap, true, false, Some(quiet)));
            if Expect::Panel.needs_probe(gap, true, false, Some(quiet)) {
                probes += 1;
                last = ms;
            }
        }
        assert_eq!(probes, 3);
        let visible = Status {
            largest: 12,
            largest_span: [4, 3],
            ..quiet
        };
        let transient = Status {
            recovered_largest: MIN_PANEL_TILES,
            ..quiet
        };
        for status in [visible, transient] {
            assert!(!Expect::Panel.needs_probe(DEADLINE, true, false, Some(status)));
        }
        assert!(!Expect::Panel.needs_probe(DEADLINE, true, true, Some(quiet)));
        assert!(Expect::Response.needs_probe(POLL * 3, false, false, Some(quiet)));
        assert!(!Expect::Response.needs_probe(POLL, false, false, Some(quiet)));
    }

    #[test]
    fn ordinary_input_finishes_without_waiting_for_a_dialog() {
        let quiet = Status::default();
        assert!(Expect::Ordinary.ready(300, Some(quiet)));
        assert!(!Expect::Panel.ready(1000, Some(quiet)));
        assert!(!Expect::Panel.ready(1000, None));
        let highlight = Status {
            changed: true,
            largest: 2,
            ..quiet
        };
        assert!(!Expect::Panel.ready(300, Some(highlight)));
        assert!(!Expect::Panel.ready(
            300,
            Some(Status {
                largest: 16,
                largest_span: [8, 2],
                ..highlight
            })
        ));
        let panel = Status {
            largest: 80,
            largest_span: [10, 8],
            ..highlight
        };
        assert!(!Expect::Panel.ready(
            1120,
            Some(Status {
                moving: true,
                ..panel
            })
        ));
        assert!(Expect::Panel.ready(1210, Some(panel)));
        let backdrop = Status {
            backdrop_only: true,
            ..panel
        };
        assert!(!Expect::Panel.ready(900, Some(backdrop)));
        assert!(!Expect::Response.ready(900, Some(backdrop)));
    }

    #[test]
    fn ordinary_steps_preserve_unfinished_responses_only() {
        let blank = Status {
            presentation: grid::Presentation {
                blank: true,
                changed_at: Some(60),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(Expect::Response.carry_into(Expect::Ordinary, 2000, blank, true));
        assert!(Expect::Response.carry_into(Expect::Ordinary, 10, Status::default(), false));
        assert!(!Expect::Response.carry_into(Expect::Panel, 2000, blank, false));
        assert!(!Expect::Response.carry_into(Expect::Response, 2000, blank, false));
        assert!(!Expect::Ordinary.carry_into(Expect::Ordinary, 20, blank, false));
        assert!(Expect::Panel.carry_into(Expect::Ordinary, 100, Status::default(), false));
        let drawn = Status {
            presentation: grid::Presentation {
                content: true,
                changed_at: Some(2000),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(Expect::Response.carry_into(Expect::Ordinary, 2050, drawn, false));
        assert!(!Expect::Response.carry_into(Expect::Ordinary, 2150, drawn, false));
        assert!(!Expect::Response.carry_into(Expect::Ordinary, 120, Status::default(), true));
    }

    #[test]
    fn pending_content_is_neither_unchanged_nor_confirmed() -> Result<()> {
        let window = WindowInfo::new(None, None, Rect::new(0., 0., 960., 540.));
        let mut watch = test_watch(&window);
        watch.require_content()?;
        watch.content_pending = true;
        assert!(watch
            .require_content()
            .unwrap_err()
            .is::<crate::ui::ContentPending>());
        let info = watch.status()?;
        assert_eq!(info["content_pending"], true);
        assert!(info.get("status").is_none());
        assert!(info.get("snapshot_id").is_none());
        watch.grant.revoked.store(true, Ordering::Release);
        assert!(watch.status().is_err());
        Ok(())
    }

    #[test]
    fn stream_dimensions_cover_landscape_and_portrait_without_a_large_buffer() {
        for (w, h, expected) in [
            (1920., 1080., (256, 144)),
            (900., 1440., (160, 256)),
            (9000., 90., (256, 8)),
        ] {
            assert_eq!(
                dimensions(&WindowInfo::new(Some(1), None, Rect::new(0., 0., w, h))),
                expected
            );
        }
    }

    #[test]
    fn automatic_images_ignore_a_single_noisy_tile_but_keep_reverted_content() {
        assert!(!view_changed(Status {
            largest: 1,
            changed: true,
            moving: true,
            ..Default::default()
        }));
        assert!(view_changed(Status {
            largest: 4,
            ..Default::default()
        }));
        assert!(view_changed(Status {
            recovered_largest: 128,
            ..Default::default()
        }));
    }

    #[test]
    fn late_pre_action_sample_is_not_a_new_transition() {
        let mut s = Samples {
            epoch: 0,
            ..Samples::new(8, 8)
        };
        let mut pixels = [255; 8 * 8 * 4];
        s.sample(&pixels, 32, 1);
        s.arm(5);
        pixels.fill(128);
        s.sample(&pixels, 32, 4);
        assert_eq!(s.last, Some(4));
        assert!(!s.grid.status(300).changed);
        s.sample(&pixels, 32, 6);
        assert!(!s.grid.status(300).changed);
        // Display time is measured in Mach ticks. Two frames in one
        // millisecond intentionally coalesce in the coarse grid.
        pixels.fill(32);
        s.sample(&pixels, 32, 1_000_000);
        assert!(s.grid.status(300).changed);
        s.arm(2_000_000);
        s.sample(&pixels, 32, 3_000_000);
        assert!(!s.grid.status(300).changed);
    }

    #[test]
    fn a_late_pre_wheel_sample_is_the_origin_not_scroll_evidence() {
        let mut state = Samples::new(8, 8);
        let now = Instant::now();
        state.matrix = Matrix::new(8, 8, spatial::Config::default());
        assert!(state.matrix.sample(&[255; 256], 32, None, now));
        state.sample(&[255; 256], 32, 1);
        state.arm(5);
        state.matrix.target(
            Some(spatial::Rect {
                x: 0,
                y: 0,
                width: 8,
                height: 8,
            }),
            Activity::Scroll,
        );
        assert!(state.matrix.sample(&[100; 256], 32, None, now));
        assert!(state.matrix.scroll_deadline().is_some());
        state.sample(&[100; 256], 32, 4);
        assert_eq!(state.matrix.scroll_deadline(), None);
        assert!(!state
            .matrix
            .scroll_ready(now + Duration::from_millis(200), 200, None));
    }

    #[test]
    fn scroll_with_only_a_status_mark_or_pending_sample_is_not_a_noop() {
        let mut s = Samples::new(64, 64);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut pixels = vec![255; 64 * 64 * 4];
        s.grid.sample(&pixels, 256, 0);
        s.arm(stream::now());
        assert!(s.scroll_ready(at(300), 300, true));
        assert!(!s.scroll_ready(at(300), 300, false));
        for row in pixels.chunks_exact_mut(256).take(8) {
            row[..32].fill(0);
        }
        s.grid.sample(&pixels, 256, 12);
        assert!(s.grid.status(302).changed);
        for ms in [302, 308, 317, 450, 1049] {
            assert!(!s.scroll_ready(at(ms), ms, true));
        }
        assert!(s.scroll_ready(at(1050), 1050, true));
        pixels.fill(255);
        s.grid.sample(&pixels, 256, 1100);
        assert!(!s.grid.status(1100).changed);
        assert!(s.scroll_ready(at(1100), 1100, true));
        s.arm(stream::now());
        assert!(s.scroll_ready(at(300), 300, true));
    }

    #[test]
    fn a_reverted_redraw_and_small_indicator_do_not_move_the_viewport() {
        let mut grid = Grid::new(64, 64);
        let mut surface = vec![255; 64 * 64 * 4];
        grid.sample(&surface, 256, 0);
        grid.reset();
        grid.sample(&vec![0; 64 * 64 * 4], 256, 10);
        assert_eq!(grid.scroll_redraw_age(160), Some(150));
        for y in 0..16 {
            for x in 0..16 {
                surface[(y * 64 + x) * 4..][..3].fill(0);
            }
        }
        grid.sample(&surface, 256, 200);
        assert!(grid.status(250).changed);
        assert!(grid.status(250).recovered);
        assert_eq!(grid.scroll_redraw_age(400), None);
    }

    #[test]
    fn warmup_flash_is_excluded_but_a_previous_steps_flash_is_kept() {
        let mut s = Samples {
            epoch: 0,
            ..Samples::new(32, 24)
        };
        let flash = |s: &mut Samples| {
            for (ms, value) in [(0, 255), (33, 64), (66, 255)] {
                s.grid.sample(&[value; 32 * 24 * 4], 32 * 4, ms);
            }
        };
        flash(&mut s);
        assert!(!s.arm(1));
        flash(&mut s);
        assert!(s.arm(2));
        assert_eq!(s.grid.status(0), Status::default());
    }

    #[test]
    fn revoked_input_cannot_resume_in_a_later_grant() {
        let cancel = Arc::new(AtomicBool::new(false));
        let grant = Grant {
            feedback: None,
            cancel: Some(cancel.clone()),
            revoked: AtomicBool::new(false),
        };
        assert!(grant.check().is_ok());
        cancel.store(true, Ordering::Release);
        assert!(grant.check().is_err());
        cancel.store(false, Ordering::Release);
        assert!(grant.check().is_err());
    }

    struct Approved;
    #[async_trait::async_trait]
    impl Feedback for Approved {
        fn automatic_observation(&self) -> bool {
            true
        }
        async fn before(&self, _: usize) -> Result<()> {
            unreachable!()
        }
        fn after(&self, _: usize, _: bool) {
            unreachable!()
        }
        async fn before_observe(&self, _: bool) -> Result<Box<dyn Send>> {
            unreachable!()
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[ignore = "requires the isolated HuskTileFixture and Screen Recording"]
    async fn live_tab_loading() -> Result<()> {
        use crate::ui::{Action, Location};
        let number = |key| std::env::var(key).unwrap().parse::<u64>().unwrap();
        assert_eq!(std::env::var("HUSK_TEST_PANEL_APP")?, "HuskTileFixture");
        let mode = std::env::var("HUSK_TEST_OBSERVE")?;
        assert!(matches!(
            mode.as_str(),
            "auto" | "screenshot" | "batch" | "pending" | "late" | "late_delta" | "cancel"
        ));
        let pid = number("HUSK_TEST_PID") as u32;
        let original = number("HUSK_TEST_PARENT_ID");
        let window = sheet::stack(pid)
            .into_iter()
            .find(|w| w.id == Some(original))
            .unwrap();
        assert_eq!(window.title.as_deref(), Some("Husk Observer Test"));
        let session = Arc::new(Session::default());
        let start = || session.start(pid, &window, Some(Arc::new(Approved)), None, None);
        let mut first = start()?;
        first.prepare_first_view(|| false)?;
        let (_, size, _) = first.keyframe()?.expect("initial window image");
        let reference = first.pending.as_ref().unwrap().reference();
        first.park(Some(1));
        session.acknowledge(1);

        let mut before = sheet::baseline(pid, original).unwrap();
        before.background = Some(crate::appkit::background::Target::begin(pid, original)?);
        let mut watch = start()?;
        watch.prepare(|| false)?;
        assert!(watch.resumed);
        let x = number("HUSK_TEST_CLICK_X") as f64 / 10_000.;
        let y = number("HUSK_TEST_CLICK_Y") as f64 / 10_000.;
        let frame = window.frame;
        let at = Point::new(
            frame.min_x() + x * frame.size.width,
            frame.min_y() + y * frame.size.height,
        );
        let pixel = [(x * size[0] as f64) as i32, (y * size[1] as f64) as i32];
        let action = Action::Click(Location::Pixel(pixel), crate::MouseButton::Left, 1);
        watch.arm_action(Expect::Response, &action, Some(at))?;
        // Only the fixture activates its tab. The first frame replaces the
        // viewport with a loading placeholder while showing a selected tab.
        std::fs::File::create_new(std::env::var("HUSK_TEST_TRIGGER")?)?;
        if mode == "batch" {
            // A later key must not erase the click's rendering history.
            // Only re-arm the observer, never inject OS input.
            let started = watch.started;
            loop {
                if watch
                    .source
                    .as_ref()
                    .and_then(Source::stats)
                    .is_some_and(|(s, _, _)| s.placeholder())
                {
                    break;
                }
                assert!(started.elapsed() < DEADLINE, "missing loading frame");
                tokio::time::sleep(POLL).await;
            }
            watch.arm_action(Expect::Ordinary, &Action::Key("Shift".into()), None)?;
            assert!(watch.expect == Expect::Response);
            assert_eq!(watch.started, started);
        }
        if mode == "cancel" {
            let started = watch.started;
            let cancel_at = DEADLINE + Duration::from_millis(100);
            let failure = watch
                .select_changed(original, &before, || started.elapsed() >= cancel_at)
                .unwrap_err();
            assert!(failure.to_string().contains("cancelled"));
            assert!(started.elapsed() < CONTENT_DEADLINE);
            assert!(watch.pending.is_none());
            before.check_background()?;
            return Ok(());
        }
        if matches!(mode.as_str(), "pending" | "late" | "late_delta") {
            assert!(!watch.select_changed(original, &before, || false)?);
            assert!(watch.started.elapsed() >= CONTENT_DEADLINE);
            assert!(watch.started.elapsed() < CONTENT_DEADLINE + Duration::from_secs(1));
            assert_eq!(watch.status()?["content_pending"], true);
            assert!(!watch.can_reuse(pid, &window, &reference));
            assert!(watch.pending.is_none() && watch.selected.is_none());
            before.check_background()?;
            if mode == "pending" {
                return Ok(());
            }
        } else if mode != "screenshot" {
            assert!(watch.select_changed(original, &before, || false)?);
        }
        let started = watch.started;
        let mut attempts = 0;
        let (png, elapsed) = if matches!(mode.as_str(), "late" | "late_delta") {
            // The content arrives after the original observation budget.
            // The next request can still use this stream without another tool.
            let same = Arc::downgrade(&watch.source.as_ref().unwrap().samples);
            watch.finish();
            let mut update = session.update(false)?.expect("pending observation");
            assert!(Arc::ptr_eq(
                &same.upgrade().unwrap(),
                &update.source.as_ref().unwrap().samples
            ));
            let replace = mode == "late";
            let (view, png, grid, _, info) = update
                .late_view(false, replace, || false)?
                .expect("request-time refresh after pending content");
            assert_eq!(view.id, Some(original));
            assert_eq!(grid, size);
            assert!(update.content_pending);
            let keyframe = update.pending.as_ref().unwrap().keyframe;
            if replace {
                assert!(keyframe);
            } else if !keyframe {
                let descriptor: serde_json::Value =
                    serde_json::from_str(info.lines().next().unwrap())?;
                assert_eq!(descriptor["base_snapshot_id"], 1);
            }
            println!(
                "late replacement={replace} full={keyframe} bytes={}",
                png.len()
            );
            attempts += 1;
            update.park(Some(2));
            if replace {
                session.acknowledge(2);
            } else {
                // A missed ACK must keep the old image and the pending
                // response. No input or extra capture is needed to retry.
                session.discard(2);
                let mut retry = session.update(false)?.expect("discarded late response");
                assert!(retry.content_pending);
                let (_, _, _, _, note) = retry.late_view(false, false, || false)?.expect("retry");
                if !retry.pending.as_ref().unwrap().keyframe {
                    let value: serde_json::Value =
                        serde_json::from_str(note.lines().next().unwrap())?;
                    assert_eq!(value["base_snapshot_id"], 1);
                }
                attempts += 1;
                retry.park(Some(3));
                session.acknowledge(3);
            }
            if let Some(mut same) = session.update(false)? {
                assert!(same.late_view(false, true, || false)?.is_none());
            }
            (png, started.elapsed())
        } else {
            loop {
                attempts += 1;
                assert!(attempts <= 2, "repeated layout refresh");
                let mut selected = watch.wait(original, &before, || false)?;
                let elapsed = watch.started.elapsed();
                assert!(!selected.timed_out && !watch.content_pending);
                assert!(
                    elapsed >= Duration::from_millis(number("HUSK_TEST_DELAY_MS")),
                    "{mode} selected the placeholder at {elapsed:?} before encoding"
                );
                assert_eq!(selected.id, original);
                let (png, _, _) = watch.encode(&selected)?.expect("returned stream image");
                let captured = selected.window.clone();
                if watch.confirm(original, &before, &mut selected, &captured)? {
                    break (png, elapsed);
                }
            }
        };
        before.check_background()?;
        // Decode only the returned bytes. A fresh read here would hide a
        // placeholder selected before the document arrived during encoding.
        let output = image::load_from_memory(&png)?.into_rgb8();
        if matches!(mode.as_str(), "screenshot" | "late") {
            assert_eq!(output.dimensions(), (size[0], size[1]));
        }
        let cells = output
            .pixels()
            .filter(|p| p[0] < 60 && p[1] > 130 && p[2] < 115)
            .count();
        assert!(
            cells > 256,
            "{mode} returned a loading view after {elapsed:?}, missing completed document"
        );
        println!("{mode} returned completed content at {elapsed:?}, confirmed after {:?}, encodes={attempts}",started.elapsed());
        Ok(())
    }

    // A panel that is still being drawn has no usable picture at the
    // action deadline. Follow the very same grant through delivery and
    // verify its pixels, instead of equating a pending status with success.
    fn verify_deferred_panel(
        mut watch: Watch,
        session: &Arc<Session>,
        before: &WindowBaseline,
        expected: u64,
    ) -> Result<()> {
        let started = watch.started;
        let deferred = started.elapsed();
        assert!(deferred >= DEADLINE && watch.content_pending);
        assert_eq!(watch.window.id, Some(expected));
        let status = watch.status()?;
        assert_eq!(status["content_pending"], true);
        assert!(status.get("snapshot_id").is_none() && watch.pending.is_none());
        let source = Arc::downgrade(&watch.source.as_ref().expect("panel stream").samples);
        before.check_background()?;
        watch.finish();
        let mut update = session.update(false)?.expect("pending panel grant");
        let (window, png, size, _, _) = update
            .late_view(false, false, || false)?
            .expect("panel after the action deadline");
        assert_eq!(window.id, Some(expected));
        assert!(update.pending.as_ref().is_some_and(|p| p.keyframe));
        let frame = image::load_from_memory(&png)?.into_rgb8();
        assert_eq!(frame.dimensions(), (size[0], size[1]));
        let [r, g, b] = frame.get_pixel(size[0] / 2, size[1] / 2).0;
        assert!(g > 130 && g.saturating_sub(r) > 70 && g.saturating_sub(b) > 30);
        update.park(Some(81));
        session.acknowledge(81);
        let mut next = session.start(before.pid, &window, Some(Arc::new(Approved)), None, None)?;
        next.prepare(|| false)?;
        assert!(next.resumed);
        let current = next.source.as_ref().unwrap();
        assert!(Arc::ptr_eq(&current.samples, &source.upgrade().unwrap()));
        {
            let sample = current.current_samples().unwrap();
            assert!(!sample.opening_panel && sample.delivered_snapshot == Some(81));
        }
        before.check_background()?;
        next.finish();
        println!(
            "deferred_at_ms={} delivered_at_ms={} panel_keyframe_acknowledged",
            deferred.as_millis(),
            started.elapsed().as_millis()
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    #[ignore = "requires the isolated HuskTileFixture and Screen Recording"]
    async fn live_delayed_surface() -> Result<()> {
        let number = |key| std::env::var(key).unwrap().parse::<u64>().unwrap();
        assert_eq!(std::env::var("HUSK_TEST_PANEL_APP")?, "HuskTileFixture");
        let pid = number("HUSK_TEST_PID") as u32;
        let original = number("HUSK_TEST_PARENT_ID");
        let expected = number("HUSK_TEST_PANEL_ID");
        let transient = number("HUSK_TEST_DURATION_MS") > 0;
        let dynamic = std::env::var("HUSK_TEST_DYNAMIC").as_deref() == Ok("1");
        let mut before = sheet::baseline(pid, original).unwrap();
        before.background = Some(crate::appkit::background::Target::begin(pid, original)?);
        let window = sheet::stack(pid)
            .into_iter()
            .find(|w| w.id == Some(original))
            .unwrap();
        assert_eq!(window.title.as_deref(), Some("Husk Observer Test"));
        let session = Arc::new(Session::default());
        let cancel = Arc::new(AtomicBool::new(false));
        let start = |win: &WindowInfo| {
            session.start(
                pid,
                win,
                Some(Arc::new(Approved)),
                Some(cancel.clone()),
                None,
            )
        };
        let mut watch = start(&window)?;
        let between = std::env::var_os("HUSK_TEST_IDLE").is_some();
        if between {
            watch.prepare_first_view(|| false)?;
        } else {
            watch.prepare(|| false)?;
        }
        assert!(
            watch.source.as_ref().and_then(Source::stats).is_some(),
            "missing a real pre-action frame after {:?}",
            watch.started.elapsed()
        );
        let startup = watch.started.elapsed();
        let first = Arc::downgrade(&watch.source.as_ref().unwrap().samples);
        if between {
            // ScreenCaptureKit changes the alpha and color of the entire
            // fixture about a second after startup. Test a *first* view
            // across that transition before taking the static reference.
            if std::env::var_os("HUSK_TEST_IDLE_PROBE").is_some() {
                watch.keyframe()?.expect("initial stream image");
                let Some(crate::appkit::ClickEvidence::Physical(map, reference)) = watch.evidence()
                else {
                    panic!("missing first view evidence")
                };
                watch.park(Some(40));
                session.acknowledge(40);
                tokio::time::sleep(Duration::from_millis(1400)).await;
                watch = start(&window)?;
                watch.prepare(|| false)?;
                let f = window.frame;
                let button = Point::new(
                    f.min_x() + f.size.width * number("HUSK_TEST_CLICK_X") as f64 / 10_000.,
                    f.min_y() + f.size.height * number("HUSK_TEST_CLICK_Y") as f64 / 10_000.,
                );
                watch.check_bgra(
                    &map,
                    &reference,
                    &window,
                    &[button, f.center()],
                    crate::appkit::ClickCheck::Direct,
                )?;
                println!("Verified the initial button and center after compositor startup");
            } else {
                tokio::time::sleep(Duration::from_millis(1400)).await;
            }
            // A real initial screenshot creates the reference. An unrelated
            // delivery receipt cannot confirm it.
            let (image, _, _) = watch.keyframe()?.expect("stream keyframe");
            assert!(image.starts_with(b"\x89PNG"));
            let Some(crate::appkit::ClickEvidence::Physical(map, reference)) = watch.evidence()
            else {
                panic!("missing stream pixel evidence");
            };
            watch.park(Some(42));
            session.acknowledge(41);
            assert!(session.stamp(pid, &window).is_none());
            session.acknowledge(42);
            watch = start(&window)?;
            watch.prepare(|| false)?;
            assert!(watch.resumed);
            assert!(
                watch
                    .source
                    .as_ref()
                    .unwrap()
                    .current_samples()
                    .unwrap()
                    .delivered
            );
            // An unchanged action returns no image. A later event happens
            // while no input call owns the observer.
            watch.arm(Expect::Ordinary)?;
            watch.dispatched();
            // A static window may send only idle heartbeats. On systems
            // supporting pixel probes, a second press must still be able to
            // obtain post-dispatch evidence without delivering another PNG.
            if std::env::var_os("HUSK_TEST_IDLE_PROBE").is_some() {
                watch.check_bgra(
                    &map,
                    &reference,
                    &window,
                    &[window.frame.center()],
                    crate::appkit::ClickCheck::Batch,
                )?;
            }
            assert!(!watch.select_changed(original, &before, || false)?);
            assert_eq!(watch.status()?["status"], "unchanged");
            assert!(watch.can_reuse(pid, &window, &reference));
            assert!(!watch.can_reuse(pid + 1, &window, &reference));
        } else {
            watch.arm(Expect::Panel)?;
        }
        let trigger = std::env::var("HUSK_TEST_TRIGGER")?;
        std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(trigger)?;
        if between {
            watch.finish();
            tokio::time::sleep(Duration::from_millis(number("HUSK_TEST_DELAY_MS") + 450)).await;
            let mut resumed = start(&window)?;
            resumed.prepare(|| false)?;
            assert!(resumed.resumed);
            assert!(Arc::ptr_eq(
                &first.upgrade().unwrap(),
                &resumed.source.as_ref().unwrap().samples
            ));
            println!(
                "Reused one stream after delayed change, prepare={:?}",
                resumed.started.elapsed()
            );
            resumed.arm(Expect::Ordinary)?;
            assert!(resumed.idle_change);
            assert!(resumed.select_changed(original, &before, || false)?);
            let candidate = resumed.wait(original, &before, || false)?;
            assert!(candidate.note.unwrap().contains("between calls"));
            resumed.finish();
            cancel.store(true, Ordering::Release);
            tokio::time::timeout(Duration::from_secs(2), async {
                while first.upgrade().is_some() {
                    tokio::time::sleep(POLL).await;
                }
            })
            .await
            .expect("idle samples still alive after revocation");
            println!("Released static stream on revocation");
            // A long model turn must retain its authorized view. Ending
            // the session releases it without waiting for another frame.
            cancel.store(false, Ordering::Release);
            let mut last = start(&window)?;
            assert!(!last.resumed);
            last.prepare(|| false)?;
            let samples = Arc::downgrade(&last.source.as_ref().unwrap().samples);
            last.finish();
            tokio::time::sleep(Duration::from_secs(16)).await;
            assert!(
                samples.upgrade().is_some(),
                "valid stream expired while idle"
            );
            session.stop();
            tokio::time::timeout(Duration::from_secs(2), async {
                while samples.upgrade().is_some() {
                    tokio::time::sleep(POLL).await;
                }
            })
            .await
            .expect("idle samples retained after stop");
            println!("Held the authorized stream across 16 seconds of idle time");
            return Ok(());
        }
        if !watch.select_changed(original, &before, || false)? {
            assert_ne!(expected, original, "missing same-window feedback");
            assert!(first.upgrade().is_none());
            let panel = Arc::downgrade(&watch.source.as_ref().expect("pending stream").samples);
            verify_deferred_panel(watch, &session, &before, expected)?;
            session.retain_target(pid, &window);
            assert!(panel.upgrade().is_none());
            return Ok(());
        }
        let mut candidate = watch.wait(original, &before, || false)?;
        let elapsed = watch.started.elapsed().as_millis() as u64;
        let status = watch
            .source
            .as_ref()
            .and_then(Source::stats)
            .expect("missing live source")
            .0;
        println!(
            "startup={startup:?} elapsed={elapsed}ms {status:?}, note={:?}",
            candidate.note
        );
        assert_eq!(candidate.id, expected);
        assert!(elapsed >= number("HUSK_TEST_DELAY_MS"));
        if transient {
            assert!(status.recovered && status.recovered_largest >= MIN_PANEL_TILES);
            assert!(candidate.note.as_deref().unwrap().contains("reverted"));
        } else if !dynamic {
            if expected == original {
                assert!(status.largest >= 12 && !status.moving);
            }
            assert!(elapsed < 1800);
        }
        before.check_background()?;
        let shot = sheet::pixels(pid, &candidate.window).expect("window surface");
        let still = crate::appkit::patch::PixelMap::from_image(&candidate.window, &shot)
            .expect("window screenshot evidence");
        let offset = ((shot.height / 2 * shot.width + shot.width / 2) * 4) as usize;
        let p = &shot.rgba[offset..offset + 3];
        assert_eq!(
            p[1] > 130 && p[1].saturating_sub(p[0]) > 70 && p[1].saturating_sub(p[2]) > 30,
            !transient
        );
        if dynamic {
            // Include the normal resize and PNG encoding cost. The window
            // can continue rendering after its pixels are already available.
            let png = computer_use::Screenshot::encode(
                shot,
                candidate.window.frame,
                Some(crate::MAX_PIXELS.isqrt() as u32),
            )?;
            assert!(png.png().starts_with(b"\x89PNG"));
            let latest = watch.source.as_ref().and_then(Source::stats).unwrap().1;
            println!("selected={:?} encoded={latest}", candidate.revision);
            assert_ne!(candidate.revision, Some(latest));
        }
        let captured = candidate.window.clone();
        assert!(watch.confirm(original, &before, &mut candidate, &captured)?);
        before.check_background()?;
        if dynamic {
            assert!(candidate.dynamic);
            assert!(elapsed < 1800, "unrelated animation held up the dialog");
            // The next action reuses the stream. A distant pulse must
            // invalidate its own tiles without affecting a stable button.
            let tiles = candidate.take_tiles().expect("missing capture tiles");
            watch.finish();
            tokio::time::sleep(Duration::from_millis(275)).await;
            let mut next = start(&captured)?;
            next.prepare(|| false)?;
            assert!(next.resumed);
            println!(
                "Reused dynamic stream, prepare={:?}",
                next.started.elapsed()
            );
            let f = captured.frame;
            let button = Point::new(
                f.min_x() + f.size.width * number("HUSK_TEST_CLICK_X") as f64 / 10_000.,
                f.min_y() + f.size.height * number("HUSK_TEST_CLICK_Y") as f64 / 10_000.,
            );
            next.check_point(&tiles, &captured, button)?;
            let pulse = Point::new(f.min_x() + 835., f.max_y() - 420.);
            assert!(next.check_point(&tiles, &captured, pulse).is_err());
            // The standalone screenshot path re-reads the original window at
            // full resolution. Animation elsewhere must not block the button.
            let live = sheet::pixels(pid, &captured).expect("second window surface");
            assert!(still.matches(&captured, button, &live));
            assert!(!still.matches(&captured, f.center(), &live));
            assert!(!still.matches(&captured, pulse, &live));
            assert!(candidate.into_note().unwrap().contains("dynamic"));
            session.stop();
            assert!(next.arm(Expect::Ordinary).is_err());
        } else {
            let active = Arc::downgrade(&watch.source.as_ref().unwrap().samples);
            watch.finish();
            if expected != original {
                assert!(first.upgrade().is_none());
                session.retain_target(pid, &window);
                assert!(
                    active.upgrade().is_none(),
                    "changing the window must release the panel"
                );
            } else {
                session.retain_target(pid + 1, &window);
                assert!(
                    active.upgrade().is_none(),
                    "changing the PID must release the stream"
                );
            }
        }
        Ok(())
    }
}
