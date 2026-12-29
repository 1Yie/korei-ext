//! Local evidence for a window click. Compare raw pixels before PNG scaling.
//! A standalone image and a stream can have different grids and color spaces.
use computer_use::{Point, RawImage, Rect, WindowInfo};

const MAX_SIDE: usize = 192;
const BLOCK_PT: f64 = 10.;
const RADIUS_PT: f64 = 7.;

pub(crate) struct PixelMap {
    id: u64,
    frame: Rect,
    size: [usize; 2],
    layout: Layout,
    side: usize,
    tiles: Box<[u64]>,
}

#[derive(Clone, Copy, PartialEq)]
enum Layout {
    Still,
    Stream,
}

// Borrow either source in its original channel order. The fingerprint is
// compared only within one layout and both use the fourth byte for alpha.
#[derive(Clone, Copy)]
struct Pixels<'a> {
    bytes: &'a [[u8; 4]],
    size: [usize; 2],
    layout: Layout,
}

impl<'a> Pixels<'a> {
    fn new(bytes: &'a [u8], size: [usize; 2], layout: Layout) -> Option<Self> {
        let len = size[0].checked_mul(size[1])?.checked_mul(4)?;
        (len > 0 && len == bytes.len()).then_some(Self {
            bytes: bytes.as_chunks::<4>().0,
            size,
            layout,
        })
    }

    fn still(image: &'a RawImage) -> Option<Self> {
        Self::new(
            &image.rgba,
            [image.width as usize, image.height as usize],
            Layout::Still,
        )
    }
}

// At most 8×8 samples per tile. Stagger the rows and columns to avoid
// systematically skipping thin horizontal or vertical strokes on Retina.
fn fingerprint(
    image: Pixels<'_>,
    side: usize,
    col: usize,
    row: usize,
    mut visit: impl FnMut(usize, usize, [u8; 4]),
) -> u64 {
    let pixels = image.bytes;
    let [stride, height] = image.size;
    let (left, top) = (col * side, row * side);
    let w = side.min(stride - left);
    let h = side.min(height - top);
    let (nx, ny) = (w.min(8), h.min(8));
    let mut hash = 0xcbf29ce484222325u64;
    for j in 0..ny {
        for i in 0..nx {
            let x = left + (2 * i + j % 2) * w / (2 * nx);
            let y = top + (2 * j + i % 2) * h / (2 * ny);
            let rgba = pixels[y * stride + x];
            visit(x, y, rgba);
            hash = (hash ^ u64::from(u32::from_le_bytes(rgba))).wrapping_mul(0x100000001b3);
        }
    }
    hash
}

impl PixelMap {
    pub(crate) fn from_image(window: &WindowInfo, image: &RawImage) -> Option<Self> {
        Self::new(window, Pixels::still(image)?)
    }

    pub(crate) fn from_bgra(window: &WindowInfo, bgra: &[u8], size: [usize; 2]) -> Option<Self> {
        Self::new(window, Pixels::new(bgra, size, Layout::Stream)?)
    }

    fn new(window: &WindowInfo, image: Pixels<'_>) -> Option<Self> {
        let id = window.id.filter(|&id| id != 0)?;
        let frame = window.frame;
        let [w, h] = image.size;
        if !frame.min_x().is_finite()
            || !frame.min_y().is_finite()
            || !frame.max_x().is_finite()
            || !frame.max_y().is_finite()
            || !super::sheet::fits(frame, w.try_into().ok()?, h.try_into().ok()?)
        {
            return None;
        }
        // Keep at most 192² 64-bit fingerprints (288 KiB) even on large displays.
        let side = ((BLOCK_PT * w as f64 / frame.size.width).round() as usize)
            .max(w.max(h).div_ceil(MAX_SIDE));
        let cols = w.div_ceil(side);
        let tiles = (0..cols * h.div_ceil(side))
            .map(|i| fingerprint(image, side, i % cols, i / cols, |_, _, _| {}))
            .collect();
        Some(Self {
            id,
            frame,
            size: [w, h],
            layout: image.layout,
            side,
            tiles,
        })
    }

    #[cfg(test)]
    pub(crate) fn matches(&self, window: &WindowInfo, point: Point, image: &RawImage) -> bool {
        self.unchanged(window, point, image, true)
    }

    pub(super) fn unchanged(
        &self,
        window: &WindowInfo,
        point: Point,
        image: &RawImage,
        require_detail: bool,
    ) -> bool {
        Pixels::still(image).is_some_and(|image| self.compare(window, point, image, require_detail))
    }

    pub(crate) fn matches_bgra(
        &self,
        window: &WindowInfo,
        point: Point,
        bgra: &[u8],
        size: [usize; 2],
        require_detail: bool,
    ) -> bool {
        Pixels::new(bgra, size, Layout::Stream)
            .is_some_and(|image| self.compare(window, point, image, require_detail))
    }

    pub(super) fn covers(&self, window: &WindowInfo, point: Point, size: [usize; 2]) -> bool {
        window.id == Some(self.id)
            && window.frame == self.frame
            && self.frame.contains(point)
            && point.x < self.frame.max_x()
            && point.y < self.frame.max_y()
            && size == self.size
    }

    fn compare(
        &self,
        window: &WindowInfo,
        point: Point,
        image: Pixels<'_>,
        require_detail: bool,
    ) -> bool {
        if !self.covers(window, point, image.size) || image.layout != self.layout {
            return false;
        }
        let [w, h] = self.size;
        let sx = w as f64 / self.frame.size.width;
        let sy = h as f64 / self.frame.size.height;
        let x = ((point.x - self.frame.min_x()) * sx) as usize;
        let y = ((point.y - self.frame.min_y()) * sy) as usize;
        if x >= w || y >= h {
            return false;
        }
        let rx = (RADIUS_PT * sx).ceil() as usize;
        let ry = (RADIUS_PT * sy).ceil() as usize;
        let cols = w.div_ceil(self.side);
        let mut first = None;
        let mut detail = false;
        // Require contrast close to the point, including across a tile boundary.
        // A blank area next to an unrelated picture must not authorize a click.
        let mut inspect = |px: usize, py: usize, rgba: [u8; 4]| {
            if px.abs_diff(x) <= rx && py.abs_diff(y) <= ry && rgba[3] >= 128 {
                let base = first.get_or_insert(rgba);
                detail |= (0..3).any(|c| rgba[c].abs_diff(base[c]) >= 16);
            }
        };
        let blocks = |p: usize, radius, limit| {
            p.saturating_sub(radius) / self.side
                ..=p.saturating_add(radius).min(limit - 1) / self.side
        };
        for row in blocks(y, ry, h) {
            for col in blocks(x, rx, w) {
                let actual = fingerprint(image, self.side, col, row, &mut inspect);
                if actual != self.tiles[row * cols + col] {
                    return false;
                }
            }
        }
        // A static direct coordinate can be in the center of a solid
        // button or blank canvas. Transient and delegated hits require
        // distinctive detail as well as matching local fingerprints.
        first.is_some() && (!require_detail || detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn window() -> WindowInfo {
        WindowInfo::new(Some(71), None, Rect::new(-155., 37., 111., 65.))
    }

    fn blank(scale: u32) -> RawImage {
        let (width, height) = (111 * scale, 65 * scale);
        RawImage {
            width,
            height,
            rgba: vec![255; (width * height * 4) as usize],
        }
    }

    fn stroke(image: &mut RawImage, x: u32, y: u32, scale: u32) {
        let width = image.width;
        for row in y * scale..(y + 4) * scale {
            let start = (row * width + x * scale) as usize * 4;
            for px in image.rgba[start..start + 8 * scale as usize]
                .as_chunks_mut::<4>()
                .0
            {
                px[..3].fill(0);
            }
        }
    }

    #[test]
    fn physical_evidence_matches_its_committed_layout_and_visible_patch_only() {
        let win = window();
        let point = win.frame.center();
        let mut image = blank(2);
        let size = [222, 130];
        let map = PixelMap::from_bgra(&win, &image.rgba, size).unwrap();
        assert!(map.matches_bgra(&win, point, &image.rgba, size, false));
        assert!(!map.matches_bgra(&win, point, &image.rgba, size, true));
        assert!(!map.unchanged(&win, point, &image, false));
        assert!(!map.matches_bgra(&win, point, &image.rgba, [130, 222], false));
        assert!(PixelMap::from_bgra(&win, &image.rgba, [usize::MAX, 2]).is_none());
        stroke(&mut image, 10, 10, 2);
        assert!(map.matches_bgra(&win, point, &image.rgba, size, false));
        stroke(&mut image, 54, 30, 2);
        assert!(!map.matches_bgra(&win, point, &image.rgba, size, false));
        let latest = PixelMap::from_bgra(&win, &image.rgba, size).unwrap();
        assert!(latest.matches_bgra(&win, point, &image.rgba, size, true));
        image.rgba.pop();
        assert!(!latest.matches_bgra(&win, point, &image.rgba, size, false));
    }

    #[test]
    fn local_text_must_stay_in_place_but_a_nearby_avatar_can_animate() {
        let win = window();
        let point = Point::new(-106., 69.); // (49,32), just left of the label
        for scale in [1, 2] {
            let mut image = blank(scale);
            stroke(&mut image, 52, 30, scale);
            let map = PixelMap::from_image(&win, &image).unwrap();
            assert!(map.matches(&win, point, &image));
            stroke(&mut image, 28, 30, scale);
            assert!(map.matches(&win, point, &image));
            let mut moved = blank(scale);
            stroke(&mut moved, 54, 30, scale);
            assert!(!map.matches(&win, point, &moved));
            assert!(!map.matches(&win, point, &blank(scale)));
        }
    }

    #[test]
    fn a_blank_or_transparent_patch_is_not_click_evidence() {
        let win = window();
        let mut image = blank(1);
        let point = win.frame.center();
        stroke(&mut image, 67, 30, 1);
        let map = PixelMap::from_image(&win, &image).unwrap();
        assert!(!map.matches(&win, point, &image));
        stroke(&mut image, 55, 30, 1);
        for p in image.rgba.as_chunks_mut::<4>().0 {
            p[3] = 0;
        }
        let map = PixelMap::from_image(&win, &image).unwrap();
        assert!(!map.matches(&win, point, &image));
    }

    #[test]
    fn partial_edge_tiles_require_the_same_valid_window_and_image() {
        let win = window();
        let point = Point::new(-44.5, 101.5);
        let mut image = blank(2);
        stroke(&mut image, 109, 61, 2);
        let map = PixelMap::from_image(&win, &image).unwrap();
        assert!(map.matches(&win, point, &image));
        assert!(!map.matches(&win, Point::new(-44., 101.), &image));
        assert!(!map.matches(&win, Point::new(f64::NAN, 101.), &image));
        assert!(!map.matches(&win, point, &blank(1)));
        let mut other = win.clone();
        other.id = Some(72);
        assert!(!map.matches(&other, point, &image));
        other.id = None;
        assert!(PixelMap::from_image(&other, &image).is_none());
        other.id = win.id;
        other.frame = win.frame.offset(1., 0.);
        assert!(!map.matches(&other, point, &image));
        other.frame.size.width = 40.;
        assert!(PixelMap::from_image(&other, &image).is_none());
        image.rgba.pop();
        assert!(PixelMap::from_image(&win, &image).is_none());
        assert!(!map.matches(&win, point, &image));
        image.width = u32::MAX;
        image.height = u32::MAX;
        assert!(PixelMap::from_image(&win, &image).is_none());
    }
}
