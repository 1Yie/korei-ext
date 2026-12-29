//! Opt-in counters for isolated device tests. No pixels, text, IDs or timing logs.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static TREES: AtomicU64 = AtomicU64::new(0);
static LOCAL: AtomicU64 = AtomicU64::new(0);
static STILL_ENCODINGS: AtomicU64 = AtomicU64::new(0);
static STREAM_KEYFRAMES: AtomicU64 = AtomicU64::new(0);
static STREAM_ENCODINGS: AtomicU64 = AtomicU64::new(0);
static CHANGED_PIXELS: AtomicU64 = AtomicU64::new(0);
static COMPARABLE_PIXELS: AtomicU64 = AtomicU64::new(0);
static FULL: AtomicU64 = AtomicU64::new(0);
static FRAMES: AtomicU64 = AtomicU64::new(0);
static BEFORE: AtomicU64 = AtomicU64::new(0);
static AFTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn request(tree: bool, screenshot: bool) {
    TREES.fetch_add(tree as u64, Relaxed);
    FULL.fetch_add(screenshot as u64, Relaxed);
}

pub(crate) fn local() {
    LOCAL.fetch_add(1, Relaxed);
}

pub(crate) fn frame() {
    FRAMES.fetch_add(1, Relaxed);
}

pub(crate) fn regions(before: usize, after: usize) {
    BEFORE.fetch_add(before as u64, Relaxed);
    AFTER.fetch_add(after as u64, Relaxed);
}

pub(crate) fn still_encoded() {
    STILL_ENCODINGS.fetch_add(1, Relaxed);
}

pub(crate) fn stream_encoded(keyframe: bool, changed: usize, frame: usize) {
    STREAM_ENCODINGS.fetch_add(1, Relaxed);
    STREAM_KEYFRAMES.fetch_add(keyframe as u64, Relaxed);
    CHANGED_PIXELS.fetch_add(changed as u64, Relaxed);
    COMPARABLE_PIXELS.fetch_add(frame as u64, Relaxed);
}

/// Still PNGs, stream PNGs, stream keyframes, selected dirty pixels and
/// corresponding full-frame pixel counts. Startup frames may have no dirty pixels.
pub fn encodings() -> [u64; 5] {
    [
        &STILL_ENCODINGS,
        &STREAM_ENCODINGS,
        &STREAM_KEYFRAMES,
        &CHANGED_PIXELS,
        &COMPARABLE_PIXELS,
    ]
    .map(|n| n.load(Relaxed))
}

/// Tree requests, local target reads, still capture requests, stream samples,
/// candidate row-run rectangles and final optimized rectangles.
pub fn counts() -> [u64; 6] {
    [&TREES, &LOCAL, &FULL, &FRAMES, &BEFORE, &AFTER].map(|n| n.load(Relaxed))
}
