//! One matrix belongs to exactly one authorized surface and coordinate system.
//! The only long-lived pixel buffers are current and committed. A plan pins
//! the frame it describes while cropping and encoding run outside the lock.
mod config;
mod merge;
mod schedule;
#[cfg(test)]
mod tests;

pub(crate) use config::Config;
pub(crate) use merge::{Rect, Region};
pub(crate) use schedule::Activity;
use schedule::Timing;
use std::{collections::VecDeque, sync::Arc, time::Instant};

pub(crate) struct Plan {
    pub(crate) pixels: Arc<Vec<u8>>,
    // Pin the prior confirmed surface only when this plan defers dirty
    // pixels outside its transmitted regions.
    base: Option<Arc<Vec<u8>>>,
    pub(crate) width: usize,
    pub(crate) height: usize,
    pub(crate) revision: u64,
    pub(crate) regions: Vec<Region>,
    pub(crate) keyframe: bool,
    pub(crate) tile_count: usize,
    pub(crate) changed_pixels: usize,
    settled: bool,
    generation: Arc<()>,
    captured_at: Instant,
    serial: u64,
}

/// Enough to identify exactly the acknowledged receiver mosaic without
/// retaining its full pixel buffer in every screenshot binding.
pub(crate) struct Reference {
    generation: Arc<()>,
    serial: u64,
    revision: u64,
    captured_at: Instant,
}

impl Plan {
    pub(super) fn reference(&self) -> Reference {
        Reference {
            generation: self.generation.clone(),
            serial: self.serial,
            revision: self.revision,
            captured_at: self.captured_at,
        }
    }

    /// Build click evidence from the same mosaic as the receiver. Normal
    /// plans have no deferred pixels and can borrow the actual frame.
    pub(super) fn observed_pixels(&self) -> std::borrow::Cow<'_, [u8]> {
        let Some(base) = &self.base else {
            return std::borrow::Cow::Borrowed(&self.pixels);
        };
        let mut pixels = base.as_ref().clone();
        let pitch = self.width * 4;
        for region in &self.regions {
            region
                .context_bounds
                .copy(&self.pixels, pitch, &mut pixels, pitch);
        }
        std::borrow::Cow::Owned(pixels)
    }
}

/// Snapshot only the checked neighbourhood. A focus lookup can race a
/// render between hit resolution and dispatch.
pub(super) struct CheckedPoint {
    generation: Arc<()>,
    area: Rect,
    pixels: Vec<u8>,
    confirmed_at: Instant,
}

struct ScrollResponse {
    origin: CheckedPoint,
    motion: Option<ScrollMotion>,
}

struct ScrollMotion {
    first: Instant,
    due: Instant,
}

#[derive(Default, Clone, Copy)]
struct Diff {
    bounds: Rect,
    pixels: usize,
    score: f32,
    idle_contrast: u32,
}

// Idle frames can differ by one level across a solid background and by
// more along antialiased edges. Weight each pixel separately so a handful
// of edge pixels cannot promote all the rounding noise in their tile.
const IDLE_CONTRAST: u8 = 96;

#[derive(Default)]
struct Tile {
    // Includes reversions since the accepted view. Changes elsewhere in
    // this tile must not veto a stable, opaque neighbourhood.
    touched: Rect,
    revision: u64,
    timing: Timing,
    diff: Diff,
}

#[derive(Clone, Default)]
struct Bitmap(Vec<u64>);

impl Bitmap {
    fn new(count: usize) -> Self {
        Self(vec![0; count.div_ceil(64)])
    }

    fn mark(&mut self, i: usize, on: bool) {
        let bit = 1 << (i % 64);
        if on {
            self.0[i / 64] |= bit;
        } else {
            self.0[i / 64] &= !bit;
        }
    }

    fn contains(&self, i: usize) -> bool {
        self.0[i / 64] & (1 << (i % 64)) != 0
    }

    fn indices(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(word, &bits)| {
            let mut pending = bits;
            std::iter::from_fn(move || {
                if pending == 0 {
                    return None;
                }
                let offset = pending.trailing_zeros() as usize;
                pending &= pending - 1;
                Some(word * 64 + offset)
            })
        })
    }
}

const HISTORY: usize = 16;

// Keep geometry and timing of brief messages or obstructions, never old
// screenshots. Coalesce all restorations in one sample into a single event.
struct Recovery {
    revision: u64,
    bounds: Rect,
    pixels: usize,
    targeted: bool,
}

// Geometry only. Holding a Plan here would force a full pixel-buffer copy
// on the next change, including while the model is still thinking.
struct Prepared {
    revision: u64,
    ready: Bitmap,
    context: Option<Rect>,
    // None after the consumer has taken this geometry. Keep the signature
    // until a revision, readiness or context change, even while encoding.
    regions: Option<Vec<Region>>,
}

pub(crate) struct Matrix {
    prepared: Option<Prepared>,
    config: Config,
    frame: Rect,
    cols: usize,
    tiles: Vec<Tile>,
    candidates: Bitmap,
    dirty: Bitmap,
    ready: Bitmap,
    urgent: Bitmap,
    latest: Arc<Vec<u8>>,
    committed: Arc<Vec<u8>>,
    sampled_at: Option<Instant>,
    revision: u64,
    generation: Arc<()>,
    next_plan: u64,
    input_revision: Option<u64>,
    last_commit: u64,
    // The still compositor independently reproduced the entire delivered
    // view. Only suppress redundant output for this exact stream revision.
    // Never clear dirty tiles or use the flag to approve another press.
    reproduced: Option<u64>,
    needs_keyframe: bool,
    keyframe_ready: bool,
    activity: Activity,
    target: Option<Rect>,
    // Only the wheel's 24-point neighbourhood, never an entire frame.
    scroll: Option<ScrollResponse>,
    recoveries: VecDeque<Recovery>,
}

impl Matrix {
    pub(crate) fn new(width: usize, height: usize, mut config: Config) -> Self {
        config.tile = config.tile.max(1);
        let cols = width.div_ceil(config.tile);
        let count = cols * height.div_ceil(config.tile);
        Self {
            prepared: None,
            config,
            frame: Rect {
                width,
                height,
                ..Rect::default()
            },
            cols,
            tiles: (0..count).map(|_| Tile::default()).collect(),
            candidates: Bitmap::new(count),
            dirty: Bitmap::new(count),
            ready: Bitmap::new(count),
            urgent: Bitmap::new(count),
            latest: Arc::default(),
            committed: Arc::default(),
            sampled_at: None,
            revision: 0,
            generation: Arc::new(()),
            next_plan: 0,
            input_revision: None,
            last_commit: 0,
            reproduced: None,
            needs_keyframe: false,
            keyframe_ready: false,
            activity: Activity::Ordinary,
            target: None,
            scroll: None,
            recoveries: VecDeque::with_capacity(HISTORY),
        }
    }

    /// Never let an outstanding encoder confirm a replacement surface.
    pub(crate) fn invalidate(&mut self) {
        self.prepared = None;
        self.generation = Arc::new(());
        self.reproduced = None;
        self.latest = Arc::default();
        self.committed = Arc::default();
        self.sampled_at = None;
        self.needs_keyframe = true;
        self.keyframe_ready = false;
        self.tiles.fill_with(Tile::default);
        self.dirty.0.fill(0);
        self.ready.0.fill(0);
        self.urgent.0.fill(0);
        self.recoveries.clear();
        self.target(None, Activity::Ordinary);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    /// Only the slow path with pixels racing or deferred by delivery
    /// needs a new thumbnail of the receiver's actual mosaic.
    pub(super) fn dirty_base(&self) -> Option<&[u8]> {
        self.dirty
            .indices()
            .next()
            .map(|_| self.committed.as_slice())
    }

    pub(crate) fn pixels(&self) -> Option<Arc<Vec<u8>>> {
        self.sampled_at.map(|_| self.latest.clone())
    }

    /// Startup frames are pre-input history only. This operation never
    /// acknowledges an in-flight image or a parked session's dirty tiles.
    pub(super) fn baseline_before_input(&mut self) {
        if self.last_commit != 0 || self.sampled_at.is_none() {
            return;
        }
        self.prepared = None;
        self.committed = self.latest.clone();
        self.dirty.0.fill(0);
        self.ready.0.fill(0);
        self.urgent.0.fill(0);
        self.recoveries.clear();
        for tile in &mut self.tiles {
            tile.diff = Diff::default();
            tile.timing = Timing::default();
            tile.touched = Rect::default();
        }
    }

    pub(super) fn begin_input(&mut self) {
        self.input_revision = Some(self.revision);
    }

    pub(super) fn pending_at(&self, area: Rect) -> bool {
        area.intersection(self.frame).is_some_and(|clip| {
            let pitch = self.frame.width * 4;
            self.sampled_at.is_some()
                && clip.rows().any(|y| {
                    clip.line(&self.latest, pitch, y) != clip.line(&self.committed, pitch, y)
                })
        })
    }

    /// A frame can race PNG encoding and precede the idle grid's reset.
    /// Use net differences from the acknowledged mosaic, regardless of tile
    /// size. This filters idle refreshes only, never targeted input feedback.
    pub(super) fn significant_dirty(&self) -> bool {
        let mut contrast = 0;
        let mut bounds = Rect::default();
        for i in self.dirty.indices() {
            let diff = self.tiles[i].diff;
            if diff.idle_contrast == 0 {
                continue;
            }
            contrast += diff.idle_contrast;
            bounds = bounds.union(diff.bounds);
            // Equivalent to a 16x16 patch at full weight. A vertical
            // Retina caret can itself cross several tile borders.
            if contrast >= 16 * 16 * u32::from(IDLE_CONTRAST)
                && (bounds.width > 4 || bounds.height > 96)
            {
                return true;
            }
        }
        false
    }

    /// A → B → A still advances the revision, but the receiver already
    /// has every current pixel. Only the precise acknowledged mosaic can
    /// be renewed, never a pending, invalidated or superseded image.
    pub(super) fn matches_delivery(&self, view: &Reference) -> bool {
        self.confirmed(view).is_some()
            && (self.reproduced == Some(self.revision) || self.dirty.indices().next().is_none())
    }

    pub(super) fn confirmed(&self, view: &Reference) -> Option<&[u8]> {
        (self.last_commit == view.serial
            && Arc::ptr_eq(&self.generation, &view.generation)
            && self.sampled_at.is_some()
            && !self.needs_keyframe)
            .then_some(self.committed.as_slice())
    }

    /// A remote animation may have marked the entire observation dynamic.
    /// Require the same delivered frame and local stability before relying
    /// on a flat button or canvas without contrast at the press point.
    pub(super) fn stable_reference(
        &self,
        view: &Reference,
        checked: &CheckedPoint,
        quiet: Option<std::time::Duration>,
    ) -> bool {
        self.last_commit == view.serial
            && Arc::ptr_eq(&self.generation, &view.generation)
            && Arc::ptr_eq(&self.generation, &checked.generation)
            && checked
                .pixels
                .as_chunks::<4>()
                .0
                .iter()
                .all(|p| p[3] >= 128)
            && quiet.is_none_or(|quiet| {
                checked.area.indices(self.cols, self.config.tile).all(|i| {
                    let tile = &self.tiles[i];
                    if tile.revision <= view.revision {
                        tile.timing.settled(view.captured_at, quiet)
                    } else {
                        tile.touched.intersection(checked.area).is_none()
                            || tile.timing.settled(checked.confirmed_at, quiet)
                    }
                })
            })
    }

    pub(super) fn checked_point(&self, area: Rect) -> Option<CheckedPoint> {
        let area = area.intersection(self.frame)?;
        let at = self.sampled_at?;
        (!self.pending_at(area)).then(|| self.remember_point(area, at))
    }

    /// Independent evidence must agree exactly with the delivered pixels.
    /// Retain the live stream patch for the final pre-dispatch race check.
    pub(super) fn corroborated_point(
        &mut self,
        area: Rect,
        view: &Reference,
        fresh: &[u8],
        stride: usize,
    ) -> Option<CheckedPoint> {
        // Contradictory evidence revokes an earlier equivalence even
        // before a delayed stream has delivered another revision.
        self.reproduced = None;
        let area = area.intersection(self.frame)?;
        let base = self.confirmed(view)?;
        let pitch = self.frame.width * 4;
        if stride < pitch
            || fresh.len() / stride < self.frame.height
            || !area
                .rows()
                .all(|y| area.line(base, pitch, y) == area.line(fresh, stride, y))
        {
            return None;
        }
        // A matching patch warrants only the local check. Only a full,
        // byte-identical probe and insignificant stream drift can suppress
        // a repeat image. Compare rows in place, skipping native padding.
        self.reproduced = (!self.significant_dirty()
            && base
                .chunks_exact(pitch)
                .zip(fresh.chunks_exact(stride))
                .all(|(a, b)| a == &b[..pitch]))
        .then_some(self.revision);
        Some(self.remember_point(area, Instant::now()))
    }

    pub(super) fn remember_point(&self, area: Rect, confirmed_at: Instant) -> CheckedPoint {
        let mut pixels = Vec::with_capacity(area.area() * 4);
        for row in area.rows() {
            pixels.extend_from_slice(area.line(&self.latest, self.frame.width * 4, row));
        }
        CheckedPoint {
            generation: self.generation.clone(),
            area,
            pixels,
            confirmed_at,
        }
    }

    pub(super) fn still_matches(&self, checked: &CheckedPoint) -> bool {
        let area = checked.area;
        Arc::ptr_eq(&checked.generation, &self.generation)
            && area
                .rows()
                .zip(checked.pixels.chunks_exact(area.width * 4))
                .all(|(y, row)| area.line(&self.latest, self.frame.width * 4, y) == row)
    }

    pub(crate) fn target(&mut self, bounds: Option<Rect>, activity: Activity) {
        self.target = bounds.and_then(|b| b.intersection(self.frame));
        self.activity = activity;
        self.rebase_scroll();
    }

    pub(super) fn rebase_scroll(&mut self) {
        self.scroll = match (self.activity, self.target, self.sampled_at) {
            (Activity::Scroll, Some(area), Some(at)) => Some(ScrollResponse {
                origin: self.remember_point(area, at),
                motion: None,
            }),
            _ => None,
        };
    }

    pub(crate) fn changed_since(&self, revision: u64, rect: Option<Rect>) -> bool {
        self.sampled_at.is_some()
            && self.revision > revision
            && match rect {
                None => true,
                Some(bounds) => bounds.intersection(self.frame).is_some_and(|area| {
                    area.indices(self.cols, self.config.tile)
                        .any(|i| self.tiles[i].revision > revision)
                }),
            }
    }

    #[cfg(test)]
    pub(crate) fn recovered(&self) -> bool {
        self.recovered_since(0)
    }

    pub(crate) fn recovered_since(&self, revision: u64) -> bool {
        self.recoveries
            .iter()
            .any(|event| event.revision > revision && (event.targeted || event.pixels >= 64))
    }

    fn baseline(&mut self, bgra: &[u8], stride: usize, now: Instant) {
        let width = self.frame.width * 4;
        let mut packed = Vec::with_capacity(width * self.frame.height);
        for y in 0..self.frame.height {
            packed.extend_from_slice(&bgra[y * stride..][..width]);
        }
        self.latest = Arc::new(packed);
        self.committed = self.latest.clone();
        self.sampled_at = Some(now);
        self.revision += 1;
        for tile in &mut self.tiles {
            tile.revision = self.revision;
        }
    }

    /// Dirty rectangles are conservative hints in *physical buffer* pixels.
    /// Missing or invalid hints mean compare every tile against the live frame.
    pub(crate) fn sample(
        &mut self,
        bgra: &[u8],
        stride: usize,
        dirty: Option<&[Rect]>,
        now: Instant,
    ) -> bool {
        if self.sampled_at.is_some_and(|at| now < at) {
            return false;
        }
        if self.frame.width == 0
            || self.frame.height == 0
            || stride / 4 < self.frame.width
            || bgra.len() / stride < self.frame.height
        {
            self.invalidate();
            return false;
        }
        if self.sampled_at.is_none() {
            self.baseline(bgra, stride, now);
            return true;
        }
        self.sampled_at = Some(now);
        let side = self.config.tile;
        self.candidates.0.fill(0);
        if let Some(rects) =
            dirty.filter(|rects| rects.iter().all(|&r| r.intersection(self.frame) == Some(r)))
        {
            for r in rects {
                for i in r.indices(self.cols, side) {
                    self.candidates.mark(i, true);
                }
            }
        } else {
            self.candidates.0.fill(!0);
        }
        // A first response just after input is not evidence of a periodic
        // animation across separate actions. Never move an existing deadline.
        let first_response = self.input_revision == Some(self.revision);
        let next = self.revision + 1;
        let mut scrolled = false;
        let mut recovered = Recovery {
            revision: next,
            bounds: Rect::default(),
            pixels: 0,
            targeted: false,
        };
        let count = self.tiles.len();
        for i in self.candidates.indices().take_while(|&i| i < count) {
            let area = self.frame.tile(i, self.cols, side);
            let tile = &mut self.tiles[i];
            let pitch = self.frame.width * 4;
            // Whole-row comparisons skip static tiles, excluding row padding.
            // Clone the shared surface only on the first actual write.
            if area
                .rows()
                .all(|y| area.line(&self.latest, pitch, y) == area.line(bgra, stride, y))
            {
                continue;
            }
            if !scrolled {
                if let Some(local) = self
                    .scroll
                    .as_ref()
                    .and_then(|s| s.origin.area.intersection(area))
                {
                    scrolled = local
                        .rows()
                        .any(|y| local.line(&self.latest, pitch, y) != local.line(bgra, stride, y));
                }
            }
            let latest = Arc::make_mut(&mut self.latest);
            let diff = compare(area, bgra, stride, &self.committed, pitch);
            area.copy(bgra, stride, latest, pitch);
            tile.revision = next;
            self.revision = next;
            tile.touched = tile.touched.union(tile.diff.bounds).union(diff.bounds);
            let changed = diff.pixels != 0;
            let affected = if changed {
                diff.bounds
            } else {
                tile.diff.bounds
            };
            let targeted = self
                .target
                .is_some_and(|t| t.intersection(affected).is_some());
            let activity = if targeted || self.target.is_none() {
                self.activity
            } else {
                Activity::Ordinary
            };
            if !changed && tile.diff.pixels != 0 {
                recovered.bounds = recovered.bounds.union(tile.diff.bounds);
                recovered.pixels += tile.diff.pixels;
                recovered.targeted |= targeted || activity == Activity::Panel;
            }
            tile.diff = diff;
            if first_response && !self.dirty.contains(i) && activity == Activity::Ordinary {
                tile.timing.response();
            }
            tile.timing.change(now, activity, diff);
            self.dirty.mark(i, changed);
            self.urgent.mark(i, changed && activity == Activity::Panel);
            self.ready.mark(i, false);
        }
        if scrolled {
            self.update_scroll(now);
        }
        if recovered.pixels > 0 {
            if self.recoveries.len() == HISTORY {
                self.recoveries.pop_front();
            }
            self.recoveries.push_back(recovered);
        }
        true
    }

    pub(crate) fn deadline(&self) -> Option<Instant> {
        if self.reproduced == Some(self.revision) {
            return None;
        }
        if self.needs_keyframe {
            return self.sampled_at;
        }
        self.dirty
            .indices()
            .filter_map(|i| self.tiles[i].timing.deadline())
            .min()
    }

    /// Already-ready tiles can remain pending until the next tool response.
    /// Only wake a parked stream when *more* evidence becomes available.
    pub(crate) fn next_wakeup(&self, now: Instant) -> Option<Instant> {
        if self.reproduced == Some(self.revision) {
            return None;
        }
        if self.needs_keyframe && !self.keyframe_ready {
            return self.sampled_at.map(|_| now);
        }
        self.dirty
            .indices()
            .filter(|&i| !self.ready.contains(i))
            .filter_map(|i| self.tiles[i].timing.deadline())
            .min()
            .map(|at| at.max(now))
    }

    pub(crate) fn ready(&mut self, now: Instant) -> bool {
        self.keyframe_ready = self.needs_keyframe && self.sampled_at.is_some();
        let mut any = self.keyframe_ready;
        self.ready.0.fill(0);
        if self.reproduced == Some(self.revision) {
            return false;
        }
        for i in self.dirty.indices() {
            if self.urgent.contains(i)
                || self.tiles[i].timing.deadline().is_some_and(|at| now >= at)
            {
                self.ready.mark(i, true);
                any = true;
            }
        }
        any
    }

    /// Other tiles keep their own deadlines. A ready sidebar cannot
    /// stand in for the pending response of a click, editor or viewport.
    pub(super) fn response_ready(&mut self, now: Instant) -> bool {
        if !self.ready(now) {
            return false;
        }
        self.keyframe_ready || self.target.is_none_or(|area| !self.needs_context(area))
    }

    fn update_scroll(&mut self, now: Instant) {
        let Some(mut scroll) = self.scroll.take() else {
            return;
        };
        // An older mark in the same tile owns its emission deadline. The
        // wheel clock starts only when the actual neighbourhood changes.
        scroll.motion =
            if self.still_matches(&scroll.origin) || !self.pending_at(scroll.origin.area) {
                None
            } else {
                let first = scroll.motion.map_or(now, |m| m.first);
                let [_, stable, limit] = Activity::Scroll.intervals();
                let quiet = std::time::Duration::from_millis(super::QUIET_MS);
                // A redraw can repaint the indicator too. Honor the capture
                // stability of this revision, without following unrelated later
                // motion or extending the scroll burst's maximum deadline.
                let repeated = self
                    .tiles
                    .iter()
                    .any(|t| t.revision == self.revision && !t.timing.settled(now + stable, quiet));
                let due = now + if repeated { stable.max(quiet) } else { stable };
                Some(ScrollMotion {
                    first,
                    due: due.min(first + limit),
                })
            };
        self.scroll = Some(scroll);
    }

    pub(super) fn scroll_deadline(&self) -> Option<Instant> {
        Some(self.scroll.as_ref()?.motion.as_ref()?.due)
    }

    // An indicator or an AX event can precede the first scrolled frame.
    // Check against the actual pre-wheel pixels as well as the delivered
    // mosaic. A pre-existing dirty tile or a flash that reverted is neither
    // sufficient evidence nor a reason to extend the no-change timeout.
    pub(super) fn scroll_ready(
        &mut self,
        now: Instant,
        elapsed: u64,
        redraw_age: Option<u64>,
    ) -> bool {
        let ready = self.ready(now);
        if let Some(scroll) = self.scroll.as_ref() {
            if let Some(motion) = &scroll.motion {
                let origin = &scroll.origin;
                // Wait for *all* changed pieces under the wheel. The first
                // tile can mature while another part of the target is moving.
                return elapsed >= 1050
                    || (now >= motion.due
                        && ready
                        && origin.area.indices(self.cols, self.config.tile).all(|i| {
                            self.ready.contains(i)
                                || !self.dirty.contains(i)
                                || self.tiles[i]
                                    .diff
                                    .bounds
                                    .intersection(origin.area)
                                    .is_none_or(|area| !self.pending_at(area))
                        }));
            }
        }
        // A wheel over a blank gutter may move the document without
        // changing the point. Allow one quiet interval for a late redraw,
        // without letting unrelated motion park a scroll indefinitely.
        match redraw_age {
            Some(age) => (ready && age >= super::QUIET_MS) || elapsed >= 300 + super::QUIET_MS,
            None => elapsed >= 300,
        }
    }

    // Call after ready(). A newly focused field can differ from the opener.
    pub(super) fn needs_context(&self, area: Rect) -> bool {
        let (Some(area), Some(start)) = (area.intersection(self.frame), self.input_revision) else {
            return false;
        };
        let mut pending = false;
        for i in area.indices(self.cols, self.config.tile) {
            let tile = &self.tiles[i];
            if tile.revision > start
                && self.dirty.contains(i)
                && tile.diff.bounds.intersection(area).is_some()
            {
                if self.ready.contains(i) {
                    return false;
                }
                pending = true;
            }
        }
        pending
    }

    fn prepared_for(&self, context: Option<Rect>) -> bool {
        self.prepared.as_ref().is_some_and(|p| {
            p.revision == self.revision && p.context == context && p.ready.0 == self.ready.0
        })
    }

    fn remember_target_regions(&mut self, regions: Option<Vec<Region>>) {
        self.prepared = Some(Prepared {
            revision: self.revision,
            ready: self.ready.clone(),
            context: self.target,
            regions,
        });
    }

    /// Called on readiness transitions by the stream worker. No crop,
    /// encoding, publication or acknowledgement occurs here.
    pub(super) fn prepare_regions(&mut self, now: Instant) {
        if !self.response_ready(now) || self.needs_keyframe || self.last_commit == 0 {
            self.prepared = None;
            return;
        }
        if !self.prepared_for(self.target) {
            self.remember_target_regions(Some(self.merge(self.target)));
        }
    }

    pub(crate) fn plan(
        &mut self,
        now: Instant,
        force_full: bool,
        context: Option<Rect>,
    ) -> Option<Plan> {
        let pixels = self.pixels()?;
        if !self.ready(now) && !force_full {
            return None;
        }
        let mut keyframe = force_full || self.needs_keyframe;
        let mut regions = Vec::new();
        if !keyframe {
            let context = context.and_then(|c| c.intersection(self.frame));
            let prepared = if self.prepared_for(context) {
                self.prepared.as_mut().and_then(|p| p.regions.take())
            } else {
                // The consumer may acquire the lock at the deadline before
                // the worker. Leave the same consumed signature in either
                // order, without evicting a different target's geometry.
                if context == self.target {
                    self.remember_target_regions(None);
                }
                None
            };
            regions = prepared.unwrap_or_else(|| self.merge(context));
            let cost: u64 = regions
                .iter()
                .map(|r| self.config.cost(r.context_bounds))
                .fold(0, u64::saturating_add);
            let changed: usize = regions.iter().map(|r| r.changed_pixels).sum();
            keyframe = cost >= self.config.cost(self.frame) || changed >= self.frame.area() * 3 / 4;
        }
        if keyframe {
            let mut full = Region::default();
            for i in self.dirty.indices() {
                full.add(i, &self.tiles[i]);
            }
            if full.tile_ids.is_empty() {
                full.dirty_bounds = self.frame;
            }
            full.context_bounds = self.frame;
            full.revision = self.revision;
            regions = vec![full];
        }
        self.next_plan += 1;
        let tile_count = regions.iter().map(|r| r.tile_ids.len()).sum();
        let base = (!keyframe && tile_count < self.dirty.indices().count())
            .then(|| self.committed.clone());
        let quiet = std::time::Duration::from_millis(super::QUIET_MS);
        Some(Plan {
            settled: self.tiles.iter().all(|t| t.timing.settled(now, quiet)),
            pixels,
            base,
            width: self.frame.width,
            height: self.frame.height,
            revision: self.revision,
            tile_count,
            changed_pixels: regions.iter().map(|r| r.changed_pixels).sum(),
            regions,
            keyframe,
            generation: self.generation.clone(),
            captured_at: now,
            serial: self.next_plan,
        })
    }

    /// Report motion against the frozen frame. A newer generation can
    /// reuse a revision number. Never infer stability from encoding time.
    pub(super) fn settled_at_capture(&self, plan: &Plan) -> bool {
        plan.settled
            && !self.needs_keyframe
            && Arc::ptr_eq(&self.generation, &plan.generation)
            && (self.revision == plan.revision
                || (self.revision == plan.revision + 1
                    && plan.base.is_none()
                    && self.activity == Activity::Scroll
                    && self.only_window_mask_changed(plan)))
    }

    // When a cold stream goes idle macOS can redraw all four rounded
    // corners together and round RGB elsewhere. Only suppress the motion
    // hint for that exact pattern. Do not modify revisions or hit evidence.
    fn only_window_mask_changed(&self, plan: &Plan) -> bool {
        let (w, h) = (plan.width, plan.height);
        let pitch = w * 4;
        let Some(target) = self.target else {
            return false;
        };
        const CORNER: usize = 64; // Upper bound in physical pixels.
        if w < CORNER * 2
            || h < CORNER * 2
            || target
                .rows()
                .any(|y| target.line(&plan.pixels, pitch, y) != target.line(&self.latest, pitch, y))
        {
            return false;
        }
        let mut mask_pixels = 0;
        for (i, tile) in self.tiles.iter().enumerate() {
            if tile.revision <= plan.revision {
                continue;
            }
            let area = self.frame.tile(i, self.cols, self.config.tile);
            for y in area.rows() {
                let before = area.line(&plan.pixels, pitch, y);
                let after = area.line(&self.latest, pitch, y);
                if before == after {
                    continue;
                }
                for (dx, (a, b)) in before
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .zip(after.as_chunks::<4>().0)
                    .enumerate()
                {
                    if a == b {
                        continue;
                    }
                    let alpha = a[3].abs_diff(b[3]);
                    if (0..3).any(|c| a[c].abs_diff(b[c]) > alpha.max(1)) {
                        return false;
                    }
                    if alpha == 0 {
                        continue;
                    }
                    // A translucent edge must have the same old and new
                    // alpha at both mirrors. An isolated edit never qualifies.
                    let x = area.x + dx;
                    let (mx, my) = (w - 1 - x, h - 1 - y);
                    if x.min(mx) >= CORNER
                        || y.min(my) >= CORNER
                        || a[3].max(b[3]) == 255
                        || [(mx, y), (x, my)].into_iter().any(|(u, v)| {
                            let j = (v * w + u) * 4 + 3;
                            self.latest[j] != b[3] || plan.pixels[j] != a[3]
                        })
                    {
                        return false;
                    }
                    mask_pixels += 1;
                }
            }
        }
        mask_pixels >= 4 * 8
    }

    /// Acknowledge only transmitted pixels. Padding may have exposed part of
    /// a deferred tile. Rebase that tile and any racing revision against what
    /// the receiver actually saw, retaining the original waiting deadline.
    pub(crate) fn commit(&mut self, plan: &Plan, now: Instant) -> bool {
        if !Arc::ptr_eq(&self.generation, &plan.generation) || plan.serial <= self.last_commit {
            return false;
        }
        self.prepared = None;
        self.last_commit = plan.serial;
        self.reproduced = None;
        self.needs_keyframe = false;
        self.keyframe_ready = false;
        self.recoveries
            .retain(|event| event.revision > plan.revision);
        let pitch = self.frame.width * 4;
        self.candidates.0.fill(0);
        self.ready.0.fill(0);
        if plan.keyframe {
            self.committed = plan.pixels.clone();
            self.candidates.0.fill(!0);
        } else {
            let committed = Arc::make_mut(&mut self.committed);
            for region in &plan.regions {
                for &i in &region.tile_ids {
                    self.ready.mark(i, true);
                }
                let bounds = region.context_bounds;
                bounds.copy(&plan.pixels, pitch, committed, pitch);
                for i in bounds.indices(self.cols, self.config.tile) {
                    self.candidates.mark(i, true);
                }
            }
        }
        let count = self.tiles.len();
        for i in self.candidates.indices().take_while(|&i| i < count) {
            let tile = &mut self.tiles[i];
            let current = tile.revision <= plan.revision;
            if current {
                tile.touched = Rect::default();
            }
            if current && !self.dirty.contains(i) {
                continue;
            }
            tile.diff = if current && (plan.keyframe || self.ready.contains(i)) {
                Diff::default()
            } else {
                let area = self.frame.tile(i, self.cols, self.config.tile);
                compare(area, &self.latest, pitch, &self.committed, pitch)
            };
            let pending = tile.diff.pixels != 0;
            tile.timing.committed(now, pending);
            self.dirty.mark(i, pending);
            self.ready.mark(i, false);
            if !pending {
                self.urgent.mark(i, false);
            }
        }
        true
    }
}

fn compare(area: Rect, source: &[u8], stride: usize, base: &[u8], pitch: usize) -> Diff {
    let mut x0 = area.x + area.width;
    let mut x1 = 0;
    let mut y0 = area.y + area.height;
    let mut y1 = 0;
    let mut pixels = 0;
    let mut intensity = 0u64;
    let mut idle_contrast = 0;
    for y in area.rows() {
        let now = area.line(source, stride, y);
        let old = area.line(base, pitch, y);
        if now == old {
            continue;
        }
        for (x, (a, b)) in now
            .as_chunks::<4>()
            .0
            .iter()
            .zip(old.as_chunks::<4>().0)
            .enumerate()
        {
            if a == b {
                continue;
            }
            pixels += 1;
            let distance = a[0]
                .abs_diff(b[0])
                .max(a[1].abs_diff(b[1]))
                .max(a[2].abs_diff(b[2]))
                .max(a[3].abs_diff(b[3]));
            intensity += u64::from(distance);
            idle_contrast += u32::from(distance.saturating_sub(3).min(IDLE_CONTRAST));
            x0 = x0.min(area.x + x);
            x1 = x1.max(area.x + x + 1);
        }
        y0 = y0.min(y);
        y1 = y + 1;
    }
    if pixels == 0 {
        return Diff::default();
    }
    Diff {
        bounds: Rect {
            x: x0,
            y: y0,
            width: x1 - x0,
            height: y1 - y0,
        },
        pixels,
        idle_contrast,
        score: intensity as f32 / (pixels as f32 * 255.0),
    }
}
