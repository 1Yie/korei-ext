//! Pixel summaries for a single authorized window stream. No frame survives
//! the callback. A change is evidence of activity, not proof a control is ready.
use computer_use::{Point, Rect, WindowInfo};
use std::collections::VecDeque;

const SIDE: usize = 8;
const ENTER: u8 = 8;
const EXIT: u8 = 3;
const ACTIVITY: u8 = 4;
pub(super) const QUIET_MS: u64 = 150;
const HISTORY: usize = 16;
const DETAIL_LIMIT: usize = 16;

fn pixel(p: &[u8; 4]) -> (u16, u16, u16, u8) {
    // ScreenCaptureKit supplies premultiplied BGRA. Composite onto
    // neutral grey so transparent corners have a constant value.
    let background = (255 - p[3]) / 2;
    let channel = |v: u8| {
        u16::from(if p[3] == 0 {
            background
        } else {
            v.saturating_add(background)
        })
    };
    let (r, g, b) = (channel(p[2]), channel(p[1]), channel(p[0]));
    let luma = ((54 * r + 183 * g + 19 * b + 128) >> 8) as u8;
    (r, g, b, luma)
}

// RGB means, four quadrant luminances, mean horizontal/vertical edge contrast.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Features([u8; 8]);

impl Features {
    fn read(bgra: &[u8], stride: usize) -> Self {
        let mut sums = [0u16; 8];
        let mut above = [0u8; SIDE];
        for y in 0..SIDE {
            let row = &bgra[y * stride..][..SIDE * 4];
            let mut left = 0;
            for (x, p) in row.as_chunks::<4>().0.iter().enumerate() {
                let (r, g, b, luma) = pixel(p);
                sums[0] += r;
                sums[1] += g;
                sums[2] += b;
                sums[3 + 2 * (y / 4) + x / 4] += u16::from(luma);
                if x > 0 {
                    sums[7] += u16::from(luma.abs_diff(left));
                }
                if y > 0 {
                    sums[7] += u16::from(luma.abs_diff(above[x]));
                }
                left = luma;
                above[x] = luma;
            }
        }
        let sizes = [64, 64, 64, 16, 16, 16, 16, 112];
        Self(std::array::from_fn(|i| {
            ((sums[i] + sizes[i] / 2) / sizes[i]) as u8
        }))
    }

    fn delta(self, from: Self) -> (u8, i8) {
        delta(self.0, from.0)
    }
}

// The signed index of the strongest channel also identifies reversals.
fn delta<const N: usize>(now: [u8; N], from: [u8; N]) -> (u8, i8) {
    let mut peak = (0, 0);
    for (index, (a, b)) in now.into_iter().zip(from).enumerate() {
        let distance = a.abs_diff(b);
        if distance > peak.0 {
            let axis = index as i8 + 1;
            peak = (distance, if a > b { axis } else { -axis });
        }
    }
    peak
}

// 4×4 luminance grid. Each cell covers 2×2 pixels of the original 8×8
// sample, which may reveal motion within an otherwise unchanged quadrant.
struct Detail {
    index: u16,
    anchor: [u8; 16],
}

impl Detail {
    fn read(bgra: &[u8], stride: usize) -> [u8; 16] {
        let mut sums = [0u16; 16];
        for y in 0..SIDE {
            let row = &bgra[y * stride..][..SIDE * 4];
            for (x, p) in row.as_chunks::<4>().0.iter().enumerate() {
                sums[(y / 2) * 4 + x / 2] += u16::from(pixel(p).3);
            }
        }
        sums.map(|sum| ((sum + 2) / 4) as u8)
    }
}

#[derive(Clone, Default)]
struct Tile {
    baseline: Features,
    previous: Features,
    anchor: Features,
    last_tick: u16,
    direction: i8,
    amplitude: u8,
    reversals: u8,
    changed: bool,
    moved: bool,
    visited: bool,
}

impl Tile {
    fn new(value: Features) -> Self {
        Self {
            baseline: value,
            previous: value,
            anchor: value,
            ..Self::default()
        }
    }

    fn update(&mut self, now: Features, ms: u64) {
        self.visited = false;
        self.moved = false;
        if self.previous == now {
            return;
        }
        let offset = now.delta(self.baseline).0;
        let changed = if self.changed {
            offset > EXIT
        } else {
            offset >= ENTER
        };
        let accumulated = now.delta(self.anchor);
        let step = now.delta(self.previous);
        if changed != self.changed || (changed && (step.0 >= ACTIVITY || accumulated.0 >= ACTIVITY))
        {
            let direction = if step.0 >= ACTIVITY {
                step.1
            } else {
                accumulated.1
            };
            self.activity(ms, step.0.max(accumulated.0), direction);
            self.anchor = now;
        }
        self.previous = now;
        self.changed = changed;
    }

    fn activity(&mut self, ms: u64, amplitude: u8, direction: i8) {
        self.moved = true;
        // A wrapping tick is sufficient for adjacent changes in a short
        // observation. All observation deadlines use the full timestamp.
        let tick = ms as u16;
        if tick.wrapping_sub(self.last_tick) > 500
            || amplitude.abs_diff(self.amplitude) > ENTER
            || direction.abs() != self.direction.abs()
        {
            self.reversals = 0;
        } else if self.direction == -direction {
            self.reversals = self.reversals.saturating_add(1);
        }
        self.last_tick = tick;
        self.amplitude = amplitude;
        self.direction = direction;
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Status {
    pub(super) changed: bool,
    pub(super) moving: bool,
    pub(super) largest_stable: bool,
    pub(super) backdrop_only: bool,
    pub(super) recovered: bool,
    /// Most connected tiles returning to baseline together since reset.
    pub(super) recovered_largest: usize,
    pub(super) largest: usize,
    /// Bounding box of the current largest component, in columns and rows.
    pub(super) largest_span: [usize; 2],
    pub(super) first_ms: Option<u64>,
    pub(super) presentation: Presentation,
}

/// A pressed control and an empty viewport can both settle long before the
/// response is drawn. Use the existing coarse features, independent of the
/// per-tile delivery clocks. This is a readiness hint, never success evidence.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Presentation {
    pub(super) blank: bool,
    pub(super) content: bool,
    pub(super) changed_at: Option<u64>,
}

// The most recent recoveries also identify tiny recurring regions whose
// individual pixels do not consistently reverse along a single colour axis.
struct Recovery {
    at: u64,
    bounds: [u8; 4],
    amplitude: u8,
}

#[derive(Default)]
struct Region {
    bounds: [u8; 4],
    amplitude: u8,
    moving: bool,
    reversing: bool,
    adjacent_live: bool,
}

// At most 32×32 summaries, with no retained frame. None latches a change
// during capture, even when the tile returns to its original appearance.
#[derive(Clone)]
pub(crate) struct TileMap {
    id: u64,
    frame: Rect,
    cols: usize,
    tiles: Box<[Option<Features>]>,
}

impl TileMap {
    pub(super) fn matches(&self, window: &WindowInfo, point: Point, live: &Grid) -> bool {
        let frame = self.frame;
        if window.id != Some(self.id)
            || window.frame != frame
            || !frame.contains(point)
            || !frame.size.width.is_finite()
            || !frame.size.height.is_finite()
            || !live.initialized
            || live.cols != self.cols
            || live.tiles.len() != self.tiles.len()
        {
            return false;
        }
        let rows = self.tiles.len() / self.cols;
        let x = ((point.x - frame.min_x()) / frame.size.width * self.cols as f64) as usize;
        let y = ((point.y - frame.min_y()) / frame.size.height * rows as f64) as usize;
        // A featureless background cannot identify a control. Require
        // visible detail at the point and an unchanged 3×3 neighbourhood.
        if x >= self.cols || y >= rows || live.tiles[y * self.cols + x].previous.0[7] == 0 {
            return false;
        }
        for row in y.saturating_sub(1)..=(y + 1).min(rows - 1) {
            for col in x.saturating_sub(1)..=(x + 1).min(self.cols - 1) {
                let i = row * self.cols + col;
                let tile = &live.tiles[i];
                if self.tiles[i] != Some(tile.previous)
                    || tile.baseline != tile.previous
                    || tile.amplitude != 0
                {
                    return false;
                }
            }
        }
        true
    }
}

pub(super) struct Grid {
    cols: usize,
    tiles: Vec<Tile>,
    pending: Option<TileMap>,
    presentation: Presentation,
    captured_layout: Option<u64>,
    queue: Vec<u16>,
    details: Vec<Detail>,
    recoveries: VecDeque<Recovery>,
    initialized: bool,
    sampled_at: Option<u64>,
    first_ms: Option<u64>,
    last_move: Option<u64>,
    largest_move: Option<u64>,
    recovered_largest: usize,
    backdrop_only: bool,
    largest: usize,
    largest_span: [usize; 2],
    revision: u64,
}

impl Grid {
    pub(super) fn new(width: usize, height: usize) -> Self {
        assert!((SIDE..=256).contains(&width) && width.is_multiple_of(SIDE));
        assert!((SIDE..=256).contains(&height) && height.is_multiple_of(SIDE));
        let cols = width / SIDE;
        let len = cols * (height / SIDE);
        Self {
            cols,
            tiles: vec![Tile::default(); len],
            pending: None,
            presentation: Presentation::default(),
            captured_layout: None,
            queue: Vec::with_capacity(len),
            details: Vec::with_capacity(DETAIL_LIMIT),
            recoveries: VecDeque::with_capacity(HISTORY),
            initialized: false,
            sampled_at: None,
            first_ms: None,
            last_move: None,
            largest_move: None,
            recovered_largest: 0,
            backdrop_only: false,
            largest: 0,
            largest_span: [0; 2],
            revision: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        for tile in &mut self.tiles {
            *tile = Tile::new(tile.previous);
        }
        self.pending = None;
        self.presentation = Presentation::default();
        self.captured_layout = None;
        self.sampled_at = None;
        self.first_ms = None;
        self.last_move = None;
        self.largest_move = None;
        self.recovered_largest = 0;
        self.backdrop_only = false;
        self.largest = 0;
        self.largest_span = [0; 2];
        self.recoveries.clear();
        self.details.clear();
        // Keep revision monotonic across action boundaries.
    }

    /// Recompute only the net transition from the accepted view. Preserve
    /// the latest tile features when a render raced encoding or delivery.
    pub(super) fn delivered(&mut self, base: Option<&[u8]>, size: [usize; 2]) {
        self.reset();
        let Some(base) = base else {
            return;
        };
        let cols = self.cols;
        let width = cols * SIDE;
        let height = self.tiles.len() / cols * SIDE;
        let stride = width * 4;
        let mut preview = vec![0; stride * height];
        super::worker::summarize(base, size[0] * 4, size, [width, height], &mut preview);
        for (i, tile) in self.tiles.iter_mut().enumerate() {
            let current = tile.previous;
            let start = (i / cols) * SIDE * stride + (i % cols) * SIDE * 4;
            *tile = Tile::new(Features::read(&preview[start..], stride));
            tile.update(current, 0);
        }
        self.regions(0);
    }

    #[cfg(test)]
    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    pub(super) fn begin_capture(&mut self, id: u64, frame: Rect, ms: u64) {
        self.captured_layout = self.presentation.changed_at;
        self.pending = self.initialized.then(|| TileMap {
            id,
            frame,
            cols: self.cols,
            tiles: self
                .tiles
                .iter()
                .map(|tile| {
                    let recent = tile.amplitude != 0
                        && u64::from((ms as u16).wrapping_sub(tile.last_tick)) < QUIET_MS;
                    (!recent).then_some(tile.previous)
                })
                .collect(),
        });
    }

    pub(super) fn layout_changed_during_capture(&self) -> bool {
        self.pending.is_some() && self.captured_layout != self.presentation.changed_at
    }

    pub(super) fn finish_capture(&mut self) -> Option<TileMap> {
        self.pending.take()
    }

    // The first panel image is itself the baseline, so it has no changed
    // tiles yet. Look for distributed edges inside the body, excluding the
    // title and border. This is only a readiness hint, never hit evidence.
    pub(super) fn has_panel_detail(&self) -> bool {
        if !self.initialized || self.cols < 5 {
            return false;
        }
        let rows = self.tiles.len() / self.cols;
        self.tiles
            .chunks_exact(self.cols)
            .take(rows.saturating_sub(1))
            .skip((rows / 6).max(1))
            .filter(|row| {
                row[1..self.cols - 1]
                    .iter()
                    .filter(|t| t.previous.0[7] >= ACTIVITY)
                    .nth(2)
                    .is_some()
            })
            .nth(2)
            .is_some()
    }

    fn redraw_threshold(&self) -> usize {
        (self.tiles.len() / 48).max(8)
    }

    /// A gutter can stay still during a large scroll. Require the broad
    /// change to still be present, not just a timestamp from a reversion.
    pub(super) fn scroll_redraw_age(&self, elapsed_ms: u64) -> Option<u64> {
        if self.largest < self.redraw_threshold()
            && !self.presentation.content
            && !self.presentation.blank
        {
            return None;
        }
        Some(elapsed_ms.saturating_sub(self.presentation.changed_at?))
    }

    pub(super) fn status(&self, elapsed_ms: u64) -> Status {
        Status {
            changed: self.largest > 0,
            backdrop_only: self.backdrop_only,
            largest_stable: self
                .largest_move
                .is_some_and(|t| elapsed_ms.saturating_sub(t) >= QUIET_MS),
            moving: self
                .last_move
                .is_some_and(|ms| elapsed_ms.saturating_sub(ms) < QUIET_MS),
            recovered: self.recovered_largest != 0,
            recovered_largest: self.recovered_largest,
            largest: self.largest,
            largest_span: self.largest_span,
            first_ms: self.first_ms,
            presentation: self.presentation,
        }
    }

    pub(super) fn sample(&mut self, bgra: &[u8], stride: usize, elapsed_ms: u64) {
        let row_bytes = self.cols * SIDE * 4;
        let height = self.tiles.len() / self.cols * SIDE;
        if self.sampled_at.is_some_and(|last| elapsed_ms <= last)
            || stride < row_bytes
            || (height - 1)
                .saturating_mul(stride)
                .saturating_add(row_bytes)
                > bgra.len()
        {
            return;
        }
        self.sampled_at = Some(elapsed_ms);
        let cols = self.cols;
        let pixels = |i: usize| &bgra[(i / cols) * SIDE * stride + (i % cols) * SIDE * 4..];
        for (i, tile) in self.tiles.iter_mut().enumerate() {
            let now = Features::read(pixels(i), stride);
            if self.initialized {
                tile.update(now, elapsed_ms);
            } else {
                *tile = Tile::new(now);
            }
        }
        if self.initialized {
            self.refine(elapsed_ms, |i| Detail::read(pixels(i), stride));
            if let Some(map) = &mut self.pending {
                for (saved, tile) in map.tiles.iter_mut().zip(&self.tiles) {
                    if tile.moved || *saved != Some(tile.previous) {
                        *saved = None;
                    }
                }
            }
            self.regions(elapsed_ms);
        }
        self.initialized = true;
    }

    fn refine(&mut self, ms: u64, read: impl Fn(usize) -> [u8; 16]) {
        // A flat fill cannot hide a moving glyph. Release restored or flat
        // tiles before assigning slots so a large backdrop never starves text.
        let textured = |t: &Tile| t.changed && t.previous.0[7] != 0;
        self.details
            .retain(|d| textured(&self.tiles[usize::from(d.index)]));
        for detail in &mut self.details {
            let i = usize::from(detail.index);
            let tile = &mut self.tiles[i];
            let now = read(i);
            if tile.moved {
                detail.anchor = now;
                continue;
            }
            let (amplitude, direction) = delta(now, detail.anchor);
            if amplitude >= ENTER {
                // Distinct axes for subcells, same reversal and region filters.
                tile.activity(ms, amplitude, direction + direction.signum() * 8);
                detail.anchor = now;
            }
        }
        for (i, tile) in self.tiles.iter().enumerate() {
            if self.details.len() == DETAIL_LIMIT {
                break;
            }
            if textured(tile) && !self.details.iter().any(|d| usize::from(d.index) == i) {
                self.details.push(Detail {
                    index: i as u16,
                    anchor: read(i),
                });
            }
        }
    }

    fn regions(&mut self, ms: u64) {
        let mut largest = 0;
        let mut span = [0; 2];
        let mut moving = false;
        let mut largest_cycle = 0;
        let mut largest_moving = false;
        let mut changed = 0;
        let mut moved = 0;
        let mut textured = 0;
        let mut rows = [0u8; 32];
        for start in 0..self.tiles.len() {
            let tile = &self.tiles[start];
            moved += usize::from(tile.moved);
            if tile.changed {
                changed += 1;
                if tile.previous.0[7] >= ACTIVITY {
                    textured += 1;
                    rows[start / self.cols] += 1;
                }
            }
            if tile.visited || !(tile.changed || tile.moved) {
                continue;
            }
            let live = tile.changed;
            let region = self.component(start, live);
            let area = self.queue.len();
            if !live {
                // A popup can disappear while a neighbouring caret stays lit.
                // Keep the peak independent of the short animation history.
                self.recovered_largest = self.recovered_largest.max(area);
            } else if area > largest {
                largest = area;
                largest_moving = region.moving;
                let [left, top, right, bottom] = region.bounds.map(usize::from);
                span = [right - left + 1, bottom - top + 1];
            }
            if !region.moving {
                continue;
            }
            let recurring = area <= 4
                && !region.adjacent_live
                && (region.reversing
                    || self
                        .recoveries
                        .iter()
                        .rev()
                        .take_while(|event| ms - event.at <= 1000)
                        .filter(|event| {
                            event.bounds == region.bounds
                                && event.amplitude.abs_diff(region.amplitude) <= ENTER
                        })
                        .nth(1)
                        .is_some());
            if !live && !region.adjacent_live {
                if self.recoveries.len() == HISTORY {
                    self.recoveries.pop_front();
                }
                self.recoveries.push_back(Recovery {
                    at: ms,
                    bounds: region.bounds,
                    amplitude: region.amplitude,
                });
            }
            if recurring {
                largest_cycle = largest_cycle.max(area);
            } else {
                moving = true;
            }
        }
        // Ignore a small spinner, focus ring or caret even on a large
        // uniform fill. Text or controls distributed across the changed
        // surface can settle independently of such animation.
        let threshold = self.redraw_threshold();
        // A single rectangular border crossing many rows and columns
        // cannot substitute for detail inside the viewport.
        let content = textured >= threshold && rows.iter().filter(|&&n| n >= 3).count() >= 3;
        let blank = changed * 6 >= self.tiles.len() && (!content || textured * 16 < changed);
        if moved >= threshold
            || self.presentation.content != content
            || self.presentation.blank != blank
        {
            self.presentation.changed_at = Some(ms);
        }
        self.presentation.content = content;
        self.presentation.blank = blank;

        // A separate video or pulse must not reset a settled panel's timer.
        if largest == 0 {
            self.largest_move = None;
        } else if largest_moving || self.largest != largest || self.largest_span != span {
            self.largest_move = Some(ms);
        }
        self.largest = largest;
        self.largest_span = span;
        self.backdrop_only = largest * 4 >= self.tiles.len() * 3 && self.is_backdrop();
        // With no known target, a tiny animation is only ignorable when
        // another, larger, disjoint live region is visible.
        if moving || (largest_cycle > 0 && largest_cycle >= largest) {
            self.first_ms.get_or_insert(ms);
            self.last_move = Some(ms);
            self.revision += 1;
        }
    }

    // A dark scrim can precede the actual dialog by many frames. Estimate
    // the common brightness ratio from changed tiles, then look for content
    // the tint cannot explain. Keep recording the raw motion either way.
    fn is_backdrop(&self) -> bool {
        const SCALE: usize = 32;
        let mut ratios = [0u16; SCALE];
        for tile in self.tiles.iter().filter(|t| t.changed) {
            let sum = |f: Features| f.0[..3].iter().map(|&v| usize::from(v)).sum::<usize>();
            let (base, now) = (sum(tile.baseline), sum(tile.previous));
            if base >= 48 && now < base {
                ratios[now * SCALE / base] += 1;
            }
        }
        let Some((ratio, _)) = ratios
            .iter()
            .enumerate()
            .max_by_key(|(_, n)| **n)
            .filter(|(_, n)| **n > 0)
        else {
            return false;
        };
        let mut tinted = 0;
        let mut different = 0;
        for (i, tile) in self.tiles.iter().enumerate() {
            // Ignore mixed title-bar and border tiles at the window edges.
            let (x, y) = (i % self.cols, i / self.cols);
            if !tile.changed
                || x == 0
                || x + 1 == self.cols
                || y < 2
                || i + self.cols >= self.tiles.len()
            {
                continue;
            }
            if (0..3).all(|c| {
                let expected = usize::from(tile.baseline.0[c]) * (2 * ratio + 1) / (2 * SCALE);
                expected.abs_diff(usize::from(tile.previous.0[c])) <= 16
            }) {
                tinted += 1;
            } else {
                different += 1;
            }
        }
        tinted > self.tiles.len() / 2 && different < super::MIN_PANEL_TILES
    }

    // Flood fill current changes and newly restored tiles separately. A
    // shrinking edge beside a live region isn't a disappeared popup.
    fn component(&mut self, start: usize, live: bool) -> Region {
        let rows = self.tiles.len() / self.cols;
        let mut region = Region {
            bounds: [self.cols as u8, rows as u8, 0, 0],
            reversing: true,
            ..Region::default()
        };
        self.queue.clear();
        self.queue.push(start as u16);
        self.tiles[start].visited = true;
        let mut cursor = 0;
        while cursor < self.queue.len() {
            let index = usize::from(self.queue[cursor]);
            cursor += 1;
            let (x, y) = (index % self.cols, index / self.cols);
            let tile = &self.tiles[index];
            region.moving |= tile.moved;
            region.reversing &= tile.reversals >= 3;
            region.amplitude = region.amplitude.max(tile.amplitude);
            let [left, top, right, bottom] = region.bounds;
            region.bounds = [
                left.min(x as u8),
                top.min(y as u8),
                right.max(x as u8),
                bottom.max(y as u8),
            ];
            for row in y.saturating_sub(1)..=(y + 1).min(rows - 1) {
                for col in x.saturating_sub(1)..=(x + 1).min(self.cols - 1) {
                    let neighbor = row * self.cols + col;
                    let other = &mut self.tiles[neighbor];
                    region.adjacent_live |= !live && other.changed;
                    if !other.visited && other.changed == live && (live || other.moved) {
                        other.visited = true;
                        self.queue.push(neighbor as u16);
                    }
                }
            }
        }
        region
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw(cols: usize, rows: usize, value: impl Fn(usize, usize) -> u8) -> Vec<u8> {
        let mut pixels = Vec::with_capacity(cols * rows * SIDE * SIDE * 4);
        for y in 0..rows * SIDE {
            for x in 0..cols * SIDE {
                let c = value(x, y);
                pixels.extend_from_slice(&[c, c, c, 255]);
            }
        }
        pixels
    }

    fn gray(c: u8) -> Vec<u8> {
        draw(1, 1, |_, _| c)
    }

    #[test]
    fn session_93_response_ignores_highlight_and_loading_then_accepts_stable_text() {
        let mut grid = Grid::new(128, 96);
        let draw_page = |phase, pulse| {
            draw(16, 12, |x, y| match (x, y) {
                (0..=12, 0..=7) if phase > 0 => 20,
                (20..=119, 10..=95) if phase == 2 => 255,
                (20..=119, 10..=95) if phase == 3 => {
                    if y % 6 == 0 {
                        10
                    } else {
                        255
                    }
                }
                (120..=127, 64..=71) => pulse,
                _ => 140,
            })
        };
        grid.sample(&draw_page(0, 0), 512, 0);
        grid.reset();
        grid.sample(&draw_page(1, 0), 512, 15);
        assert!(!grid.status(300).response_ready(300, false));
        assert!(grid.status(100).response_ready(100, true));
        grid.sample(&draw_page(2, 0), 512, 70);
        assert!(!grid.status(1500).response_ready(1500, true));
        grid.begin_capture(93, Rect::new(0., 0., 128., 96.), 200);
        grid.sample(&draw_page(2, 180), 512, 330);
        assert!(!grid.layout_changed_during_capture());
        grid.sample(&draw_page(3, 180), 512, 750);
        assert!(grid.layout_changed_during_capture());
        assert!(!grid.status(800).response_ready(800, false));
        grid.sample(&draw_page(3, 90), 512, 890);
        assert!(grid.status(900).response_ready(900, false));
        grid.reset();
        grid.sample(&draw_page(2, 90), 512, 20);
        assert!(!grid.status(1490).response_ready(1490, false));
    }

    #[test]
    fn a_new_panel_needs_detail_below_its_title_bar_for_early_delivery() {
        let mut grid = Grid::new(128, 96);
        let view = |lines: usize| {
            draw(16, 12, |x, y| {
                if (y < 16 || (y >= 32 && y < 32 + lines * SIDE)) && x % 4 < 2 {
                    10
                } else {
                    240
                }
            })
        };
        assert!(!grid.has_panel_detail());
        grid.sample(&view(0), 512, 0);
        assert!(!grid.has_panel_detail(), "title bar only");
        grid.sample(&view(1), 512, 33);
        assert!(!grid.has_panel_detail(), "one loading label");
        grid.sample(&view(4), 512, 66);
        assert!(grid.has_panel_detail());
        grid.sample(&draw(16, 12, |_, _| 228), 512, 99);
        assert!(!grid.has_panel_detail(), "cleared content");
    }

    #[test]
    fn panel_settles_independently_of_a_disjoint_pulse() {
        let mut grid = Grid::new(96, 64);
        grid.sample(&draw(12, 8, |_, _| 0), 96 * 4, 0);
        for ms in [10, 70, 130, 190] {
            let view = draw(12, 8, |x, y| {
                if x < 48 && y < 48 {
                    200
                } else if x >= 72 && y < 24 {
                    if ms % 120 == 10 {
                        70
                    } else {
                        180
                    }
                } else {
                    0
                }
            });
            grid.sample(&view, 96 * 4, ms);
        }
        let status = grid.status(190);
        assert!(status.moving && status.largest_stable);
        assert!(super::super::Expect::Panel.ready(190, Some(status)));
    }

    #[test]
    fn point_evidence_is_local_and_bound_to_the_observed_surface() {
        let frame = Rect::new(-800., 60., 500., 300.);
        let window = WindowInfo::new(Some(42), None, frame);
        let point = Point::new(-650., 210.);
        let pattern = |x: usize, _: usize| if x % 8 < 4 { 200 } else { 20 };
        let original = draw(5, 3, pattern);
        let remote = draw(5, 3, |x, y| if x >= 24 { 120 } else { pattern(x, y) });
        let local = draw(5, 3, |x, y| if x >= 16 { 120 } else { pattern(x, y) });
        let mut seen = Grid::new(40, 24);
        seen.sample(&original, 160, 0);
        seen.begin_capture(42, frame, 100);
        seen.sample(&remote, 160, 133);
        let map = seen.finish_capture().unwrap();
        assert!(seen.finish_capture().is_none());
        let mut live = Grid::new(40, 24);
        assert!(!map.matches(&window, point, &live));
        live.sample(&original, 160, 0);
        assert!(map.matches(&window, point, &live));
        assert!(map.matches(&window, frame.origin, &live));
        for p in [
            Point::new(frame.max_x(), point.y),
            Point::new(point.x, frame.max_y()),
            Point::new(f64::NAN, point.y),
        ] {
            assert!(!map.matches(&window, p, &live));
        }
        for other in [
            WindowInfo::new(None, None, frame),
            WindowInfo::new(Some(43), None, frame),
            WindowInfo::new(Some(42), None, frame.offset(1., 0.)),
        ] {
            assert!(!map.matches(&other, point, &live));
        }
        live.sample(&remote, 160, 33);
        assert!(map.matches(&window, point, &live));
        live.sample(&local, 160, 66);
        assert!(!map.matches(&window, point, &live));
        live.sample(&original, 160, 99);
        assert!(!map.matches(&window, point, &live));
    }

    #[test]
    fn capture_rejects_blank_recent_or_transiently_changed_tiles() {
        let frame = Rect::new(0., 0., 100., 100.);
        let window = WindowInfo::new(Some(42), None, frame);
        let blank = gray(120);
        let mark = draw(1, 1, |x, _| if x < 4 { 200 } else { 20 });
        let mut seen = Grid::new(8, 8);
        let mut live = Grid::new(8, 8);
        seen.begin_capture(42, frame, 0);
        assert!(seen.finish_capture().is_none());
        seen.sample(&blank, 32, 0);
        live.sample(&blank, 32, 0);
        seen.begin_capture(42, frame, 100);
        let matches = |seen: &mut Grid, live: &Grid| {
            seen.finish_capture()
                .unwrap()
                .matches(&window, frame.center(), live)
        };
        assert!(!matches(&mut seen, &live));
        seen.sample(&mark, 32, 133);
        live.sample(&mark, 32, 33);
        live.reset();
        seen.begin_capture(42, frame, 150);
        assert!(!matches(&mut seen, &live));
        seen.begin_capture(42, frame, 300);
        assert!(matches(&mut seen, &live));
        seen.begin_capture(42, frame, 300);
        seen.sample(&blank, 32, 333);
        seen.sample(&mark, 32, 366);
        assert!(!matches(&mut seen, &live));
        seen.begin_capture(42, frame, 600);
        seen.reset();
        assert!(seen.finish_capture().is_none());
    }

    #[test]
    fn refinement_detects_motion_hidden_by_identical_coarse_summaries() {
        let dot = |at| draw(1, 1, |x, y| if x == at && y == 1 { 200 } else { 0 });
        let (left, right) = (dot(1), dot(2));
        // Both pixels have four dark neighbours in the same quadrant.
        assert_eq!(Features::read(&left, 32).0, Features::read(&right, 32).0);
        let mut g = Grid::new(8, 8);
        g.sample(&gray(0), 32, 0);
        g.sample(&left, 32, 10);
        assert!(!g.status(160).moving);
        g.begin_capture(42, Rect::new(0., 0., 8., 8.), 160);
        g.sample(&right, 32, 170);
        assert!(g.finish_capture().unwrap().tiles[0].is_none());
        assert!(g.status(170).moving);
        assert_eq!(g.revision(), 2);
        g.sample(&right, 32, 250);
        assert!(!g.status(320).moving);
        assert_eq!(g.revision(), 2);
        g.sample(&gray(0), 32, 330);
        assert!(g.details.is_empty());
    }

    #[test]
    fn fine_motion_respects_disjoint_animation_filter() {
        let mut g = Grid::new(40, 8);
        g.sample(&draw(5, 1, |_, _| 0), 160, 0);
        for n in 1..=14 {
            let frame = draw(5, 1, |x, y| {
                if x < 16 || (x == 33 + n % 2 && y == 1) {
                    200
                } else {
                    0
                }
            });
            g.sample(&frame, 160, 33 * n as u64);
        }
        assert_eq!(g.status(462).largest, 2);
        assert!(!g.status(462).moving);
        assert_eq!(g.details.len(), 1);
    }

    #[test]
    fn refinement_cache_is_bounded_and_reuses_slots() {
        assert_eq!(std::mem::size_of::<Detail>(), 18);
        let mut g = Grid::new(256, 8);
        let capacity = g.details.capacity();
        let all = draw(32, 1, |x, y| if x % 8 == 1 && y == 1 { 200 } else { 0 });
        g.sample(&draw(32, 1, |_, _| 0), 1024, 0);
        for n in 1..=20 {
            g.sample(&all, 1024, 33 * n);
        }
        assert_eq!(g.details.len(), DETAIL_LIMIT);
        assert_eq!(g.revision(), 1);
        let right = draw(32, 1, |x, y| {
            if x >= 128 && x % 8 == 1 && y == 1 {
                200
            } else {
                0
            }
        });
        g.sample(&right, 1024, 700);
        assert_eq!(g.details.len(), DETAIL_LIMIT);
        assert!(g.details.iter().all(|d| d.index >= 16));
        assert_eq!(g.details.capacity(), capacity);
        g.reset();
        assert!(g.details.is_empty());
    }

    #[test]
    fn window_dimming_alone_does_not_identify_a_dialog() {
        let mut g = Grid::new(128, 96);
        let base = |x: usize, y: usize| {
            if (x / 8 + y / 8).is_multiple_of(2) {
                200
            } else {
                100
            }
        };
        g.sample(&draw(16, 12, base), 512, 0);
        let dim = |x, y| base(x, y) / 2;
        g.sample(&draw(16, 12, dim), 512, 33);
        let status = g.status(300);
        assert!(status.changed && status.backdrop_only && !status.moving);
        let dialog = draw(16, 12, |x, y| {
            if (40..80).contains(&x) && (32..64).contains(&y) {
                245
            } else {
                dim(x, y)
            }
        });
        g.sample(&dialog, 512, 1000);
        assert!(!g.status(1000).backdrop_only);
        assert!(g.status(1000).moving);
        assert!(!g.status(1150).moving);
    }

    #[test]
    fn equal_means_can_differ_in_direction_or_edges() {
        let left = draw(1, 1, |x, _| if x < 4 { 0 } else { 200 });
        let right = draw(1, 1, |x, _| if x < 4 { 200 } else { 0 });
        let checker = draw(1, 1, |x, y| ((x + y) % 2 * 200) as u8);
        for (a, b) in [(left, right), (gray(100), checker)] {
            let mut g = Grid::new(8, 8);
            g.sample(&a, 32, 0);
            g.sample(&b, 32, 30);
            assert!(g.status(30).changed);
        }
    }

    #[test]
    fn stride_alpha_and_chroma() {
        let frame = |color: [u8; 4], padding| {
            let mut row = color.repeat(8);
            row.resize(48, padding);
            row.repeat(8)
        };
        let mut g = Grid::new(8, 8);
        g.sample(&frame([0, 0, 0, 0], 0), 48, 0);
        g.sample(&frame([255, 255, 255, 0], 255), 48, 10);
        assert_eq!(g.status(10), Status::default());
        g.sample(&frame([0, 0, 255, 255], 0), 48, 20);
        g.reset();
        g.sample(&frame([0, 75, 0, 255], 0), 48, 30);
        assert!(g.status(30).changed);
    }

    #[test]
    fn single_flash_is_remembered_but_not_current() {
        let mut g = Grid::new(8, 8);
        g.sample(&gray(100), 32, 0);
        g.sample(&gray(108), 32, 1000);
        assert_eq!(g.status(1000).largest, 1);
        g.sample(&gray(104), 32, 1033);
        assert!(g.status(1033).changed);
        g.sample(&gray(103), 32, 1066);
        let s = g.status(1066);
        assert!(!s.changed && s.recovered && s.moving);
        assert_eq!(s.recovered_largest, 1);
        assert_eq!(s.largest_span, [0, 0]);
        assert_eq!(s.first_ms, Some(1000));
        assert!(!g.status(1216).moving);
        assert_eq!(g.revision(), 3);
    }

    #[test]
    fn flash_recovery_survives_a_residual_tile_and_history_rollover() {
        let mut g = Grid::new(48, 24);
        let empty = draw(6, 3, |_, _| 0);
        let flash = draw(6, 3, |x, _| if x < 40 { 200 } else { 0 });
        let residual = draw(6, 3, |x, y| if x < 8 && y < 8 { 200 } else { 0 });
        g.sample(&empty, 192, 0);
        g.sample(&flash, 192, 1000);
        assert_eq!(g.status(1000).largest_span, [5, 3]);
        g.sample(&residual, 192, 1085);
        let s = g.status(1085);
        assert!(s.recovered && s.changed);
        assert_eq!(s.recovered_largest, 14);
        assert_eq!(s.largest, 1);
        assert_eq!(s.largest_span, [1, 1]);
        for n in 0..=HISTORY as u64 {
            g.sample(&empty, 192, 1200 + 66 * n);
            g.sample(&residual, 192, 1233 + 66 * n);
        }
        assert_eq!(g.recoveries.len(), HISTORY);
        assert_eq!(g.status(3000).recovered_largest, 14);
        g.reset();
        assert_eq!(g.status(0), Status::default());
    }

    #[test]
    fn fade_uses_frozen_baseline_then_cumulative_motion() {
        let mut g = Grid::new(8, 8);
        for n in 0..=8 {
            g.sample(&gray(100 + n), 32, 30 * u64::from(n));
        }
        assert_eq!(g.status(240).first_ms, Some(240));
        for n in 9..=12 {
            g.sample(&gray(100 + n), 32, 30 * u64::from(n));
        }
        assert_eq!(g.revision(), 2);
        assert!(g.status(509).moving);
        assert!(!g.status(510).moving);
        assert!(g.status(510).changed);
    }

    #[test]
    fn stale_and_malformed_samples_cannot_replace_baseline() {
        let mut g = Grid::new(8, 8);
        g.sample(&gray(50), 32, 90);
        for (stride, ms) in [(32, 90), (32, 10), (31, 100), (33, 100), (usize::MAX, 100)] {
            g.sample(&gray(255), stride, ms);
        }
        assert_eq!(g.status(100), Status::default());
        g.sample(&gray(255), 32, 100);
        g.reset();
        assert_eq!(g.status(0), Status::default());
        g.sample(&gray(50), 32, 0);
        assert_eq!(g.status(0).first_ms, Some(0));
        assert_eq!(g.revision(), 2);
    }

    #[test]
    fn adjacent_tiles_merge_without_wrapping_rows() {
        let mut g = Grid::new(40, 16);
        g.sample(&draw(5, 2, |_, _| 0), 160, 0);
        let marks = draw(5, 2, |x, y| match (x / 8, y / 8) {
            (4, 0) | (0, 1) | (1, 0) => 200,
            _ => 0,
        });
        g.sample(&marks, 160, 10);
        assert_eq!(g.status(10).largest, 2);
        assert_eq!(g.status(10).largest_span, [2, 2]);
        g.sample(&draw(5, 2, |_, y| if y < 8 { 200 } else { 0 }), 160, 30);
        assert_eq!(g.status(30).largest_span, [5, 1]);
    }

    #[test]
    fn only_disjoint_repetitive_motion_can_be_ignored() {
        for panel in [0, 2, 4] {
            let mut g = Grid::new(40, 8);
            g.sample(&draw(5, 1, |_, _| 0), 160, 0);
            for n in 1..=11 {
                let frame = draw(5, 1, |x, _| {
                    if x / 8 < panel || (x / 8 == 4 && n % 2 == 1) {
                        200
                    } else {
                        0
                    }
                });
                g.sample(&frame, 160, 33 * n);
            }
            assert_eq!(g.status(363).moving, panel != 2);
            if panel == 2 {
                assert_eq!(g.revision(), 3);
                assert_eq!(g.status(363).largest, 2);
            }
        }
    }

    #[test]
    fn new_content_in_a_formerly_cyclic_tile_restarts_the_clock() {
        let mut g = Grid::new(40, 8);
        g.sample(&draw(5, 1, |_, _| 0), 160, 0);
        for n in 1..=10 {
            let frame = draw(5, 1, |x, _| match x / 8 {
                0 | 1 => 200,
                4 if n % 2 == 1 => 40,
                _ => 0,
            });
            g.sample(&frame, 160, 33 * n);
        }
        assert!(!g.status(330).moving);
        let rev = g.revision();
        let new_control = draw(5, 1, |x, _| match x / 8 {
            0 | 1 | 4 => 200,
            _ => 0,
        });
        g.sample(&new_control, 160, 363);
        assert!(g.status(363).moving);
        assert_eq!(g.revision(), rev + 1);
    }

    #[test]
    fn bounded_storage_even_for_noisy_square_windows() {
        assert_eq!(std::mem::size_of::<Features>(), 8);
        assert!(std::mem::size_of::<Tile>() <= 32);
        let mut g = Grid::new(256, 256);
        let empty = draw(32, 32, |_, _| 0);
        let spots = draw(
            32,
            32,
            |x, y| if x % 16 < 8 && y % 16 < 8 { 255 } else { 0 },
        );
        let capacities = (g.queue.capacity(), g.recoveries.capacity());
        g.sample(&empty, 1024, 0);
        g.sample(&spots, 1024, 33);
        assert_eq!(g.status(33).largest, 1);
        g.sample(&empty, 1024, 66);
        assert_eq!(g.recoveries.len(), HISTORY);
        g.sample(&draw(32, 32, |_, _| 255), 1024, 99);
        assert_eq!(g.status(99).largest, 1024);
        assert_eq!(capacities, (g.queue.capacity(), g.recoveries.capacity()));
    }
}
