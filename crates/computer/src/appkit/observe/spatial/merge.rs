use super::{Bitmap, Config, Matrix, Tile};
use std::{collections::BinaryHeap, ops::Range};

impl Config {
    pub(super) fn cost(self, rect: Rect) -> u64 {
        self.fixed_cost
            .saturating_add(self.pixel_cost.saturating_mul(rect.area() as u64))
    }

    // All entries in this index belong to the same surface generation.
    // Padding can overlap heavily even when the changed glyphs are sparse.
    fn gain(self, a: &Region, b: &Region, expanded: bool) -> Option<u64> {
        let (left, right) = (a.context_bounds, b.context_bounds);
        let union = left.union(right);
        let gain = self
            .cost(left)
            .saturating_add(self.cost(right))
            .checked_sub(self.cost(union))?;
        if gain == 0 {
            return None;
        }
        if expanded {
            let area = left.intersection(right)?.area();
            return (area as f32
                >= self.min_projection_overlap * left.area().min(right.area()) as f32)
                .then_some(gain);
        }
        let horizontal = left.width.saturating_add(right.width);
        let vertical = left.height.saturating_add(right.height);
        // Bound both axes even when projection overlap was set to zero.
        if union.width.saturating_sub(horizontal)
            > self.max_horizontal_gap.saturating_mul(self.tile)
            || union.height.saturating_sub(vertical)
                > self.max_vertical_gap.saturating_mul(self.tile)
        {
            return None;
        }
        let x_overlap =
            horizontal.saturating_sub(union.width) as f32 / left.width.min(right.width) as f32;
        let y_overlap =
            vertical.saturating_sub(union.height) as f32 / left.height.min(right.height) as f32;
        let density =
            a.changed_pixels.saturating_add(b.changed_pixels) as f32 / union.area() as f32;
        (x_overlap.max(y_overlap) >= self.min_projection_overlap && density >= self.min_density)
            .then_some(gain)
    }
}

/// Half-open physical pixel coordinates.
#[repr(C)]
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Rect {
    pub(crate) x: usize,
    pub(crate) y: usize,
    pub(crate) width: usize,
    pub(crate) height: usize,
}

impl Rect {
    fn right(self) -> usize {
        self.x.saturating_add(self.width)
    }

    fn bottom(self) -> usize {
        self.y.saturating_add(self.height)
    }

    pub(super) fn area(self) -> usize {
        self.width.saturating_mul(self.height)
    }

    pub(super) fn union(self, other: Self) -> Self {
        if self.width == 0 || self.height == 0 {
            return other;
        }
        if other.width == 0 || other.height == 0 {
            return self;
        }
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        Self {
            x,
            y,
            width: self.right().max(other.right()) - x,
            height: self.bottom().max(other.bottom()) - y,
        }
    }

    pub(super) fn intersection(self, other: Self) -> Option<Self> {
        let x = self.x.max(other.x);
        let y = self.y.max(other.y);
        let width = self.right().min(other.right()).saturating_sub(x);
        let height = self.bottom().min(other.bottom()).saturating_sub(y);
        (width > 0 && height > 0).then_some(Self {
            x,
            y,
            width,
            height,
        })
    }

    fn padded(self, dx: usize, dy: usize, frame: Self) -> Self {
        let x = self.x.saturating_sub(dx);
        let y = self.y.saturating_sub(dy);
        Self {
            x,
            y,
            width: self.right().saturating_add(dx).min(frame.width) - x,
            height: self.bottom().saturating_add(dy).min(frame.height) - y,
        }
    }

    pub(super) fn indices(self, cols: usize, side: usize) -> impl Iterator<Item = usize> {
        let first = self.x / side;
        let end = self.right().div_ceil(side);
        (self.y / side..self.bottom().div_ceil(side))
            .flat_map(move |row| row * cols + first..row * cols + end)
    }

    pub(super) fn tile(self, index: usize, cols: usize, side: usize) -> Self {
        let x = index % cols * side;
        let y = index / cols * side;
        Self {
            x,
            y,
            width: side.min(self.width - x),
            height: side.min(self.height - y),
        }
    }

    pub(super) fn rows(self) -> Range<usize> {
        self.y..self.bottom()
    }

    pub(super) fn line(self, frame: &[u8], pitch: usize, y: usize) -> &[u8] {
        &frame[y * pitch + self.x * 4..][..self.width * 4]
    }

    pub(super) fn copy(self, source: &[u8], stride: usize, dest: &mut [u8], pitch: usize) {
        for y in self.rows() {
            dest[y * pitch + self.x * 4..][..self.width * 4]
                .copy_from_slice(self.line(source, stride, y));
        }
    }
}

#[derive(Default)]
pub(crate) struct Region {
    pub(crate) id: u64,
    pub(crate) dirty_bounds: Rect,
    pub(crate) context_bounds: Rect,
    pub(crate) changed_pixels: usize,
    pub(crate) density: f32,
    pub(crate) revision: u64,
    pub(crate) tile_ids: Vec<usize>,
}

impl Region {
    pub(super) fn add(&mut self, index: usize, tile: &Tile) {
        if self.tile_ids.is_empty() {
            self.id = index as u64 + 1;
        }
        self.tile_ids.push(index);
        self.revision = self.revision.max(tile.revision);
        self.changed_pixels += tile.diff.pixels;
        self.dirty_bounds = self.dirty_bounds.union(tile.diff.bounds);
        self.context_bounds = self.dirty_bounds;
        self.density = self.changed_pixels as f32 / self.dirty_bounds.area() as f32;
    }

    fn combine(mut self, mut other: Self) -> Self {
        self.id = self.id.min(other.id);
        self.revision = self.revision.max(other.revision);
        self.changed_pixels += other.changed_pixels;
        self.dirty_bounds = self.dirty_bounds.union(other.dirty_bounds);
        self.context_bounds = self.context_bounds.union(other.context_bounds);
        self.density = self.changed_pixels as f32 / self.dirty_bounds.area() as f32;
        if self.tile_ids.len() < other.tile_ids.len() {
            std::mem::swap(&mut self.tile_ids, &mut other.tile_ids);
        }
        self.tile_ids.append(&mut other.tile_ids);
        self
    }
}

impl Matrix {
    // Grow only one ring from due tiles, never recursively through a moving
    // neighbour. A common control can absorb a deferred piece of its text.
    fn selected(&self, context: Option<Rect>) -> Bitmap {
        let mut selected = self.ready.clone();
        let Some(control) = context else {
            return selected;
        };
        for i in self.ready.indices() {
            let b = self.tiles[i].diff.bounds;
            if b.intersection(control).is_none() {
                continue;
            }
            let side = self.config.tile;
            for j in self
                .frame
                .tile(i, self.cols, side)
                .padded(side, side, self.frame)
                .indices(self.cols, side)
            {
                if self.dirty.contains(j)
                    && self.tiles[j].diff.bounds.intersection(control).is_some()
                {
                    selected.mark(j, true);
                }
            }
        }
        selected
    }

    /// Row runs are already sorted. Extend only identical [start, end) runs
    /// in the previous row, so missing corners never become dirty tiles.
    fn runs(&self, selected: &Bitmap) -> Vec<Region> {
        let mut regions = Vec::new();
        let mut previous: Vec<(Range<usize>, usize)> = Vec::new();
        let mut current = Vec::new();
        for row in (0..self.tiles.len()).step_by(self.cols) {
            let mut x = 0;
            let mut prior = previous.iter().peekable();
            while x < self.cols {
                if !selected.contains(row + x) {
                    x += 1;
                    continue;
                }
                let start = x;
                while x < self.cols && selected.contains(row + x) {
                    x += 1;
                }
                let span = start..x;
                while prior.peek().is_some_and(|(range, _)| range.start < start) {
                    prior.next();
                }
                let id = match prior.peek() {
                    Some((range, id)) if *range == span => *id,
                    _ => {
                        regions.push(Region::default());
                        regions.len() - 1
                    }
                };
                for i in row + start..row + x {
                    regions[id].add(i, &self.tiles[i]);
                }
                current.push((span, id));
            }
            std::mem::swap(&mut current, &mut previous);
            current.clear();
        }
        regions
    }

    pub(super) fn merge(&self, context: Option<Rect>) -> Vec<Region> {
        let runs = self.runs(&self.selected(context));
        #[cfg(feature = "metrics")]
        let before = runs.len();
        let regions = self.optimize(runs, false);
        let mut expanded = Vec::with_capacity(regions.len());
        let mut shared: Option<Region> = None;
        for mut region in regions {
            let b = region.dirty_bounds;
            let p = self.config.padding;
            region.context_bounds = b.padded(p, p, self.frame);
            if let Some(control) = context.filter(|c| c.intersection(b).is_some()) {
                region.context_bounds = region.context_bounds.union(control);
                // Many separate glyphs in one control can yield exactly the
                // same crop. Collapse these before populating spatial bins.
                if region.context_bounds == control && self.config.cost(control) > 0 {
                    shared = Some(match shared {
                        Some(other) => other.combine(region),
                        None => region,
                    });
                    continue;
                }
            }
            expanded.push(region);
        }
        expanded.extend(shared);
        let optimized = self.optimize(expanded, true);
        #[cfg(feature = "metrics")]
        crate::metrics::regions(before, optimized.len());
        optimized
    }

    // A merged rectangle always receives a new slot. Heap entries for a
    // retired slot are stale by construction. The index contains only live
    // entries and a new search touches only cells near the replacement.
    fn optimize(&self, regions: Vec<Region>, expanded: bool) -> Vec<Region> {
        if regions.len() < 2 {
            return regions;
        }
        let mut slots: Vec<Option<Region>> = Vec::with_capacity(2 * regions.len());
        let mut bins = vec![Vec::<usize>::new(); self.tiles.len()];
        let mut seen = vec![0; 2 * regions.len()];
        let mut heap = BinaryHeap::<(u64, usize, usize)>::new();
        let config = self.config;
        let reach = |gap: usize| {
            if expanded {
                0
            } else {
                gap.saturating_mul(config.tile).saturating_add(1)
            }
        };
        let mut initial = regions.into_iter();
        loop {
            let mut region = initial.next();
            if region.is_none() {
                while let Some((_, a, b)) = heap.pop() {
                    if slots[a].is_none() || slots[b].is_none() {
                        continue;
                    }
                    for i in [a, b] {
                        let area = slots[i].as_ref().unwrap().context_bounds;
                        for cell in area.indices(self.cols, config.tile) {
                            bins[cell].retain(|&index| index != i);
                        }
                    }
                    region = Some(slots[a].take().unwrap().combine(slots[b].take().unwrap()));
                    break;
                }
            }
            let Some(region) = region else { break };
            let id = slots.len();
            let bounds = region.context_bounds;
            let nearby = bounds.padded(
                reach(config.max_horizontal_gap),
                reach(config.max_vertical_gap),
                self.frame,
            );
            for cell in nearby.indices(self.cols, config.tile) {
                for &other in &bins[cell] {
                    if seen[other] == id {
                        continue;
                    }
                    seen[other] = id;
                    if let Some(gain) =
                        config.gain(&region, slots[other].as_ref().unwrap(), expanded)
                    {
                        heap.push((gain, id, other));
                    }
                }
            }
            for cell in bounds.indices(self.cols, config.tile) {
                bins[cell].push(id);
            }
            slots.push(Some(region));
        }
        slots.into_iter().flatten().collect()
    }
}
