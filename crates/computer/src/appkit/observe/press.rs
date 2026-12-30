//! Local press verification for an existing window view. A new press may
//! wait for pixels, but cannot grant observation or publish a new baseline.
use super::super::ClickCheck;
use super::*;
use output::physical;
use spatial::Rect;

type PressFrame<'a> = (MutexGuard<'a, Samples>, Option<stream::Sample>);

impl Watch {
    // Called after prepare, before arming the next action. Only the fresh
    // stream's local neighbourhood can corroborate an anonymous AX group.
    pub(crate) fn check_point(
        &self,
        tiles: &TileMap,
        window: &WindowInfo,
        point: Point,
    ) -> Result<()> {
        self.check_window(window)?;
        let matches = self
            .press_samples(|_| false)?
            .is_some_and(|(state, probe)| {
                (!state.armed || state.confirmed_press(window, point, probe.as_ref(), None))
                    && tiles.matches(window, point, &state.grid)
            });
        self.grant.check()?;
        ensure!(
            matches,
            "Cannot confirm stable content at the click point. Take a fresh app screenshot before clicking."
        );
        Ok(())
    }

    fn press_samples(&self, recheck: impl Fn(&Samples) -> bool) -> Result<Option<PressFrame<'_>>> {
        let Some(source) = &self.source else {
            return Ok(None);
        };
        let mut deadline = Instant::now() + POLL * 6;
        let mut probe = None;
        loop {
            self.grant.check()?;
            let state = source.samples.0.lock().unwrap();
            if !source.stream.valid() {
                return Ok(None);
            }
            if !source.stream.suspended() && state.first.is_some() && source.worker.current(&state)
            {
                if (!state.armed || state.after_dispatch()) && !recheck(&state) {
                    return Ok(Some((state, None)));
                }
                // Let the stream answer first. A busy bridge hasn't started
                // this check. Poll for a free slot within the original budget.
                let old = state.last.is_some_and(|tick| {
                    stream::elapsed_ms(tick, stream::now())
                        >= 2 * 1000u64.div_ceil(CAPTURE_FPS as u64)
                });
                if probe.is_none() && old && Instant::now() < deadline {
                    let wake = Arc::downgrade(&source.samples);
                    probe = source.stream.verify_press(move || {
                        if let Some(samples) = wake.upgrade() {
                            samples.1.notify_all();
                        }
                    });
                    if probe.is_some() {
                        // A single accepted raw check can take longer than
                        // the slot wait. Bound it like a stream resume, still
                        // checking revocation and newer frames every poll.
                        deadline = Instant::now() + RESUME;
                    }
                }
                if let Some(sample) = probe.as_ref().and_then(|rx| rx.try_recv().ok()) {
                    // The callback may wake a thread that was descheduled
                    // past its deadline. Never carry that sample forward.
                    return Ok((Instant::now() < deadline).then_some((state, Some(sample))));
                }
            }
            let delay = deadline.saturating_duration_since(Instant::now()).min(POLL);
            if delay.is_zero() {
                return Ok(None);
            }
            drop(source.samples.1.wait_timeout(state, delay).unwrap());
        }
    }

    pub(crate) fn check_bgra(
        &self,
        map: &super::super::patch::PixelMap,
        view: &Reference,
        window: &WindowInfo,
        points: &[Point],
        check: ClickCheck,
    ) -> Result<()> {
        self.check_window(window)?;
        // All endpoints of this one input share the same sample. Never
        // keep the raw probe for a later action or another grant.
        let valid = self
            .press_samples(|s| {
                check != ClickCheck::Detailed
                    && points.iter().any(|&point| {
                        press_area(window, s.size, point).is_some_and(|area| {
                            s.rounded(view, area) && !(check.plain() && s.same_detail(view, area))
                        })
                    })
            })?
            .map(|(mut state, probe)| {
                let [point] = points else {
                    return !points.is_empty()
                        && points.iter().all(|&point| {
                            state.verify_point(map, view, window, point, check, probe.as_ref())
                        });
                };
                if state.verify_point(map, view, window, *point, check, probe.as_ref()) {
                    return true;
                }
                // A just-arrived transition may revert on the next stream
                // frame. Recheck once before any dispatch, without asking
                // the model to retry, taking another still or rebasing.
                let Some(source) = &self.source else {
                    return false;
                };
                if !check.plain()
                    || probe.is_some()
                    || !map.covers(window, *point, state.size)
                    || state.matrix.confirmed(view).is_none()
                    || !state.last.is_some_and(|t| {
                        stream::elapsed_ms(t, stream::now()) < POLL.as_millis() as u64
                    })
                    || !press_area(window, state.size, *point)
                        .is_some_and(|a| state.matrix.pending_at(a))
                {
                    return false;
                }
                let previous = state.last;
                let (mut next, _) = source
                    .samples
                    .1
                    .wait_timeout_while(state, POLL, |s| s.last == previous)
                    .unwrap();
                next.last != previous
                    && source.stream.valid()
                    && !source.stream.suspended()
                    && source.worker.current(&next)
                    && next.matrix.confirmed(view).is_some()
                    && next.verify_point(map, view, window, *point, check, None)
            });
        self.grant.check()?;
        ensure!(
            valid.is_some(),
            "stale_target: no current window frame to verify the press. No input sent."
        );
        ensure!(
            valid == Some(true),
            "stale_target: the press area changed or lacks visible evidence. No input sent."
        );
        Ok(())
    }
}

fn press_area(window: &WindowInfo, size: [usize; 2], point: Point) -> Option<Rect> {
    physical(
        window,
        size,
        computer_use::Rect::new(point.x - 7., point.y - 7., 14., 14.),
    )
}

// A glyph can be drawn with different rounding on successive Chrome
// surfaces. Compare only against the delivered mosaic, never the previous
// sample. Each differing pixel must be on an existing high-contrast edge.
// This exception neither changes the matrix nor acknowledges dirty tiles.
fn same_visible_detail(base: &[u8], width: usize, area: Rect, live: &[u8], stride: usize) -> bool {
    let mut changed = 0;
    let end_x = area.x + area.width;
    let end_y = area.y + area.height;
    if area.width == 0 || area.height == 0 {
        return false;
    }
    let pixel = |x: usize, y: usize| &base[(y * width + x) * 4..][..4];
    let first = pixel(area.x, area.y);
    let mut detail = false;
    for y in area.y..end_y {
        for x in area.x..end_x {
            let a = pixel(x, y);
            let b = &live[y * stride + x * 4..][..4];
            if a[3] != 255 || b[3] != 255 {
                return false;
            }
            if !detail {
                detail = (0..3).any(|c| a[c].abs_diff(first[c]) >= 16);
            }
            if a == b {
                continue;
            }
            changed += 1;
            if changed > area.width * area.height / 8 || (0..3).any(|c| a[c].abs_diff(b[c]) > 1) {
                return false;
            }
            let edge = (y.saturating_sub(1).max(area.y)..(y + 2).min(end_y)).any(|row| {
                (x.saturating_sub(1).max(area.x)..(x + 2).min(end_x)).any(|col| {
                    let neighbor = pixel(col, row);
                    (0..3).any(|c| a[c].abs_diff(neighbor[c]) >= 16)
                })
            });
            if !edge {
                return false;
            }
        }
    }
    // Exact, textured patches can also establish local stability when
    // motion outside the patch spans the same tile. Flat areas still need
    // the regular quiet check.
    changed != 0 || detail
}

// ScreenCaptureKit's still compositor can round RGB by a level across the
// window and render the outer mask differently. Confirm the actual press
// neighbourhood, never feed those pixels into the stream or its tile history.
// Accept rounding only with corroboration away from the target. An isolated
// one-level edit or an alpha change at the press remains a mismatch.
fn matches_press(
    current: &[u8],
    [w, h]: [usize; 2],
    area: Rect,
    raw: &[u8],
    stride: usize,
) -> bool {
    if area.width == 0 || area.height == 0 {
        return false;
    }
    let delta = |x: usize, y: usize| {
        let a = &current[(y * w + x) * 4..][..4];
        let b = &raw[y * stride + x * 4..][..4];
        if a[3] < 128 || a[3] != b[3] {
            return u8::MAX;
        }
        a[0].abs_diff(b[0])
            .max(a[1].abs_diff(b[1]))
            .max(a[2].abs_diff(b[2]))
    };
    let mut rounded = false;
    for y in area.y..area.y + area.height {
        for x in area.x..area.x + area.width {
            match delta(x, y) {
                0 => {}
                1 => rounded = true,
                _ => return false,
            }
        }
    }
    if !rounded {
        return true;
    }
    let mut corroborating = 0;
    for row in 0..8 {
        for col in 0..8 {
            let (x, y) = ((2 * col + 1) * w / 16, (2 * row + 1) * h / 16);
            if !((area.x..area.x + area.width).contains(&x)
                && (area.y..area.y + area.height).contains(&y))
                && delta(x, y) == 1
            {
                corroborating += 1;
            }
        }
    }
    corroborating >= 8
}

impl Samples {
    fn after_dispatch(&self) -> bool {
        self.armed && self.last.is_some_and(|tick| tick > self.last_input)
    }

    fn same_detail(&self, view: &Reference, area: Rect) -> bool {
        self.matrix.confirmed(view).is_some_and(|base| {
            self.matrix.pixels().is_some_and(|live| {
                same_visible_detail(base, self.size[0], area, &live, self.size[0] * 4)
            })
        })
    }

    // A cold SCStream can switch compositors after its first image.
    // Distributed one-level rounding is only a reason to ask for a
    // separate check. It is never sufficient to approve the press.
    fn rounded(&self, view: &Reference, area: Rect) -> bool {
        let Some(base) = self.matrix.confirmed(view) else {
            return false;
        };
        self.matrix.pending_at(area)
            && self
                .matrix
                .pixels()
                .is_some_and(|live| matches_press(base, self.size, area, &live, self.size[0] * 4))
    }

    fn confirmed_press(
        &self,
        window: &WindowInfo,
        point: Point,
        probe: Option<&stream::Sample>,
        view: Option<&Reference>,
    ) -> bool {
        if self.after_dispatch() {
            return true;
        }
        let Some(raw) =
            probe.filter(|p| self.armed && p.tick > self.last_input && p.size == self.size)
        else {
            return false;
        };
        let Some(area) = press_area(window, self.size, point) else {
            return false;
        };
        let Some(pixels) = self.matrix.pixels() else {
            return false;
        };
        let mut matches = false;
        raw.read(|bgra, stride| {
            let base = view.and_then(|v| self.matrix.confirmed(v));
            // Do not add two tolerances: a one-level change on top of a
            // rounded stream must still agree with the delivered pixels.
            matches = if let Some(base) = base.filter(|base| {
                self.matrix.pending_at(area)
                    && same_visible_detail(base, self.size[0], area, &pixels, self.size[0] * 4)
            }) {
                same_visible_detail(base, self.size[0], area, bgra, stride)
            } else {
                matches_press(&pixels, self.size, area, bgra, stride)
                    || base.is_some_and(|base| {
                        same_visible_detail(base, self.size[0], area, bgra, stride)
                    })
            };
        }) && matches
    }

    fn verify_point(
        &mut self,
        map: &super::super::patch::PixelMap,
        view: &Reference,
        window: &WindowInfo,
        point: Point,
        check: ClickCheck,
        probe: Option<&stream::Sample>,
    ) -> bool {
        // Fingerprints and exact pixels share the same dispatch boundary.
        // Detailed covers subsequent drags and non-primary presses too.
        if (self.armed || check == ClickCheck::Batch)
            && !self.confirmed_press(window, point, probe, check.plain().then_some(view))
        {
            return false;
        }
        if !map.covers(window, point, self.size) {
            return false;
        }
        let Some(area) = press_area(window, self.size, point) else {
            return false;
        };
        // The old and current patches agree in structure and opacity, even
        // when a busy tile has not reached its emission deadline. Keep the
        // actual live bytes for the last race check just before dispatch.
        if check.plain() && self.same_detail(view, area) {
            self.checked
                .push(self.matrix.remember_point(area, Instant::now()));
            return true;
        }
        let checked = self.matrix.checked_point(area).or_else(|| {
            let raw = probe?;
            if check == ClickCheck::Detailed
                || raw.size != self.size
                || self.last.is_none_or(|last| raw.tick <= last)
                || (self.armed && raw.tick <= self.last_input)
                || !self.rounded(view, area)
            {
                return None;
            }
            let mut verified = None;
            raw.read(|bytes, stride| {
                verified = self.matrix.corroborated_point(area, view, bytes, stride);
            });
            verified
        });
        let Some(checked) = checked else {
            return false;
        };
        // Commit identifies the pixels the model actually received. An
        // interrupted stream must still pass the original binding's local
        // fingerprints. A later plain click may reuse the same stable
        // neighbourhood once a post-input frame has actually arrived.
        let exact = match check {
            ClickCheck::Direct | ClickCheck::Precise => {
                self.matrix.stable_reference(view, &checked, None)
            }
            ClickCheck::Dynamic | ClickCheck::Batch => {
                self.matrix
                    .stable_reference(view, &checked, Some(Duration::from_millis(QUIET_MS)))
            }
            ClickCheck::Detailed => false,
        };
        if !exact
            && !self.matrix.pixels().is_some_and(|p| {
                map.matches_bgra(window, point, &p, self.size, check.needs_detail())
            })
        {
            return false;
        }
        self.checked.push(checked);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_93_dynamic_window_can_have_a_stable_canvas_point() {
        use crate::appkit::{patch::PixelMap, ClickCheck};
        let window = WindowInfo::new(
            Some(93),
            None,
            computer_use::Rect::new(-900., 25., 855., 506.),
        );
        // The model addresses the scaled full-window PNG, including for a
        // packed delta. The stream uses 2x pixels on a secondary display.
        let point = Point::new(-900. + 500. * 855. / 1072., 25. + 380. * 506. / 634.);
        let mut s = Samples::new(256, 152);
        s.size = [1710, 1012];
        s.matrix = Matrix::new(1710, 1012, spatial::Config::default());
        let mut frame = vec![255; 1710 * 1012 * 4];
        let start = Instant::now();
        let quiet = start + Duration::from_millis(250);
        assert!(s.matrix.sample(&frame, 1710 * 4, None, start));
        let plan = s.matrix.plan(start, true, None).unwrap();
        let view = plan.reference();
        let map = PixelMap::from_bgra(&window, &plan.pixels, s.size).unwrap();
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Dynamic, None));
        assert!(s.matrix.commit(&plan, start));
        frame[0] = 0;
        assert!(s.matrix.sample(&frame, 1710 * 4, None, quiet));
        assert!(!s.matrix.settled_at_capture(&plan));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Detailed, None));
        // A later batch click needs a real sample captured after the
        // previous dispatch, even if the old point is entirely flat.
        s.arm(100);
        s.last = Some(99);
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        s.last = Some(105);
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        s.checked.clear();
        let mut other = window.clone();
        other.id = Some(94);
        assert!(!s.verify_point(&map, &view, &other, point, ClickCheck::Dynamic, None));
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Dynamic, None));
        let checked = s.checked.pop().unwrap();
        assert!(s.matrix.still_matches(&checked));
        // One physical pixel at this very point changes before dispatch.
        frame[(606 * 1710 + 797) * 4] = 0;
        assert!(s.matrix.sample(&frame, 1710 * 4, None, quiet));
        assert!(!s.matrix.still_matches(&checked));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Direct, None));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Dynamic, None));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        frame[(606 * 1710 + 797) * 4] = 255;
        assert!(s.matrix.sample(&frame, 1710 * 4, None, quiet));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Dynamic, None));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        s.matrix.invalidate();
        assert!(s.matrix.sample(&frame, 1710 * 4, None, quiet));
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Dynamic, None));
    }

    #[test]
    fn a_press_probe_only_tolerates_distributed_compositor_rounding() {
        let size = [96, 96];
        let pitch = 96 * 4;
        let stride = pitch + 16;
        let area = Rect {
            x: 41,
            y: 41,
            width: 14,
            height: 14,
        };
        let pixels = [100, 101, 102, 255].repeat(96 * 96);
        let mut raw = vec![0; stride * 96];
        for (src, dst) in pixels.chunks_exact(pitch).zip(raw.chunks_exact_mut(stride)) {
            dst[..pitch].copy_from_slice(src);
        }
        let local = 48 * stride + 48 * 4;
        let confirms = |sample: &[u8]| matches_press(&pixels, size, area, sample, stride);
        assert!(confirms(&raw));
        raw[local] += 1;
        assert!(!confirms(&raw), "one local pixel changed");
        for row in raw.chunks_exact_mut(stride) {
            for px in row[..pitch].as_chunks_mut::<4>().0 {
                px[0] = 101;
                px[1] = 100;
            }
        }
        raw[3] = 0; // Outer corner mask, far from this press.
        assert!(confirms(&raw));
        raw[local + 3] -= 1;
        assert!(!confirms(&raw), "alpha at the press changed");
        raw[local + 3] = 255;
        raw[local] += 1;
        assert!(
            !confirms(&raw),
            "rounding cannot hide a larger local change"
        );
        let mut exact = Matrix::new(96, 96, spatial::Config::default());
        let now = Instant::now();
        assert!(exact.sample(&pixels, pitch, None, now));
        let mut changed = pixels.clone();
        changed[48 * pitch + 48 * 4] += 1;
        assert!(exact.sample(&changed, pitch, None, now));
        assert!(exact.pending_at(area), "real stream stays byte-exact");
    }

    #[test]
    fn initial_compositor_rounding_needs_fresh_exact_evidence_against_the_delivered_pixels() {
        use crate::appkit::{patch::PixelMap, ClickCheck};
        let win = WindowInfo::new(Some(10), None, computer_use::Rect::new(0., 0., 128., 96.));
        let point = win.frame.center();
        let mut s = Samples::new(128, 96);
        s.size = [128, 96];
        s.matrix = Matrix::new(128, 96, spatial::Config::default());
        let mut original = [109, 109, 109, 255].repeat(128 * 96);
        let start = Instant::now() - Duration::from_secs(3);
        assert!(s.matrix.sample(&original, 512, None, start));
        let plan = s.matrix.plan(start, true, None).unwrap();
        let view = plan.reference();
        let map = PixelMap::from_bgra(&win, &original, s.size).unwrap();
        assert!(s.matrix.commit(&plan, start));
        let probe = |tick, bytes: &Vec<u8>| {
            stream::sample_bytes(tick, Arc::new(()), [128, 96], bytes.clone())
        };
        let exact = probe(102, &original);
        let mut changed = original.clone();
        let local = 48 * 512 + 64 * 4;
        changed[local] += 1;
        let at = start + Duration::from_secs(1);
        s.last = Some(100);
        assert!(s.matrix.sample(&changed, 512, None, at));
        let verify = |s: &mut Samples, evidence: Option<&stream::Sample>| {
            s.verify_point(&map, &view, &win, point, ClickCheck::Direct, evidence)
        };
        assert!(!verify(&mut s, Some(&exact)), "isolated edit");
        let mut rounded = [110, 110, 110, 255].repeat(128 * 96);
        assert!(s.matrix.sample(&rounded, 512, None, at));
        assert!(!verify(&mut s, None));
        let mut other = original.clone();
        other[0] -= 1;
        assert!(verify(&mut s, Some(&probe(101, &other))));
        assert!(
            !s.matrix.matches_delivery(&view),
            "the rest of the image also matters"
        );
        assert!(!verify(&mut s, Some(&probe(99, &original))), "old probe");
        assert!(
            !verify(&mut s, Some(&probe(102, &changed))),
            "probe disagrees"
        );
        assert!(verify(&mut s, Some(&exact)));
        assert!(
            s.matrix.matches_delivery(&view),
            "independently confirmed image"
        );
        assert!(s
            .matrix
            .pending_at(press_area(&win, s.size, point).unwrap()));
        assert!(!s.matrix.ready(Instant::now()));
        assert!(s.matrix.deadline().is_none());
        assert!(s.matrix.next_wakeup(Instant::now()).is_none());
        assert!(s.matrix.plan(Instant::now(), false, None).is_none());
        assert!(s.matrix.plan(Instant::now(), true, None).unwrap().keyframe);
        assert!(
            !verify(&mut s, None),
            "a match cannot approve a later press"
        );
        let checked = s.checked.pop().unwrap();
        assert!(s.matrix.still_matches(&checked));
        assert!(!verify(&mut s, Some(&probe(104, &changed))));
        assert!(!s.matrix.matches_delivery(&view));
        s.arm(105);
        assert!(!s.verify_point(&map, &view, &win, point, ClickCheck::Batch, Some(&exact)));
        let after = probe(110, &original);
        assert!(s.verify_point(&map, &view, &win, point, ClickCheck::Batch, Some(&after)));
        rounded[local] += 1;
        assert!(s.matrix.sample(&rounded, 512, None, at));
        assert!(!s.matrix.still_matches(&checked));
        assert!(
            !s.matrix.matches_delivery(&view),
            "a newer revision supersedes the check"
        );
        assert!(s.matrix.ready(Instant::now()));
        assert!(
            !verify(&mut s, Some(&after)),
            "local change beyond rounding"
        );
        original[local + 3] = 220;
        assert!(!verify(&mut s, Some(&probe(110, &original))));
    }

    #[test]
    fn a_textured_pre_dispatch_frame_cannot_authorize_a_second_click() {
        use crate::appkit::{patch::PixelMap, ClickCheck};
        let window = WindowInfo::new(Some(93), None, computer_use::Rect::new(0., 0., 240., 160.));
        let point = Point::new(120., 80.);
        let mut s = Samples::new(240, 160);
        s.size = [240, 160];
        s.matrix = Matrix::new(240, 160, spatial::Config::default());
        let mut frame = vec![255; 240 * 160 * 4];
        for y in 70..90 {
            for x in 110..120 {
                frame[(y * 240 + x) * 4] = 0;
            }
        }
        let start = Instant::now();
        assert!(s.matrix.sample(&frame, 240 * 4, None, start));
        let plan = s.matrix.plan(start, true, None).unwrap();
        let view = plan.reference();
        let map = PixelMap::from_bgra(&window, &plan.pixels, s.size).unwrap();
        assert!(s.matrix.commit(&plan, start));
        s.arm(100);
        s.last = Some(99);
        assert!(
            !s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None),
            "pre-input textured frame accepted"
        );
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Detailed, None));
        s.last = Some(101);
        s.last_input = 102; // entered pointer hover at 100, completed press at 102
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        s.last = Some(103);
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
    }

    #[test]
    fn an_unrelated_pixel_in_the_same_tile_does_not_block_a_flat_button() {
        use crate::appkit::{patch::PixelMap, ClickCheck};
        let window = WindowInfo::new(Some(93), None, computer_use::Rect::new(0., 0., 240., 160.));
        let point = Point::new(100., 100.);
        let mut s = Samples::new(240, 160);
        s.size = [240, 160];
        s.matrix = Matrix::new(240, 160, spatial::Config::default());
        let mut frame = vec![255; 240 * 160 * 4];
        for y in 84..116 {
            for x in 84..116 {
                frame[(y * 240 + x) * 4] = 128;
            }
        }
        let start = Instant::now();
        assert!(s.matrix.sample(&frame, 240 * 4, None, start));
        let quiet = start + Duration::from_millis(500);
        let plan = s.matrix.plan(quiet, true, None).unwrap();
        let view = plan.reference();
        let map = PixelMap::from_bgra(&window, &plan.pixels, s.size).unwrap();
        assert!(s.matrix.commit(&plan, quiet));
        s.arm(100);
        s.last = Some(105);
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None));
        s.checked.clear();
        frame[(65 * 240 + 65) * 4] = 0;
        assert!(s
            .matrix
            .sample(&frame, 240 * 4, None, quiet + Duration::from_millis(20)));
        assert!(s
            .matrix
            .sample(&frame, 240 * 4, None, quiet + Duration::from_millis(900)));
        s.last = Some(120);
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Direct, None));
        assert!(
            s.verify_point(&map, &view, &window, point, ClickCheck::Batch, None),
            "one unrelated pixel 35 points away rejects a flat button"
        );
    }

    #[test]
    fn rounded_edges_need_visible_structure_and_a_sparse_change() {
        let area = Rect {
            x: 0,
            y: 0,
            width: 8,
            height: 8,
        };
        let mut base = [240, 240, 240, 255].repeat(64);
        base[0] = 0;
        let mut live = base.clone();
        live[4 * 63] -= 1;
        assert!(!same_visible_detail(&base, 8, area, &live, 32));
        for x in (0..64).step_by(2) {
            base[4 * x] = 0;
        }
        let mut live = base.clone();
        for n in 0..9 {
            live[n * 4] ^= 1;
            assert_eq!(same_visible_detail(&base, 8, area, &live, 32), n < 8);
        }
    }

    #[test]
    fn sparse_text_rounding_survives_first_and_later_presses_without_rebasing() {
        use crate::appkit::{patch::PixelMap, ClickCheck};
        let window = WindowInfo::new(Some(89), None, computer_use::Rect::new(0., 0., 96., 64.));
        let point = Point::new(48., 54.);
        let mut s = Samples::new(96, 64);
        s.size = [96, 64];
        s.matrix = Matrix::new(96, 64, spatial::Config::default());
        let start = Instant::now() - Duration::from_secs(2);
        let mut original = [220, 220, 220, 255].repeat(96 * 64);
        let at = |x: usize, y: usize| (y * 96 + x) * 4;
        for y in 50..59 {
            for x in [45, 48, 51] {
                original[at(x, y)..][..3].fill(110);
            }
        }
        let map = PixelMap::from_bgra(&window, &original, s.size).unwrap();
        assert!(s.matrix.sample(&original, 384, None, start));
        let plan = s.matrix.plan(start, true, None).unwrap();
        let view = plan.reference();
        assert!(s.matrix.commit(&plan, start));
        let mut live = original.clone();
        // A different part of the same tile can animate independently.
        live[at(20, 50)] = 0;
        live[at(60, 50)] = 0;
        let click =
            |s: &mut Samples, check| s.verify_point(&map, &view, &window, point, check, None);
        assert!(s
            .matrix
            .sample(&live, 384, None, start + Duration::from_secs(1)));
        assert!(click(&mut s, ClickCheck::Dynamic));
        for (x, y) in [
            (51, 53),
            (48, 54),
            (45, 52),
            (51, 55),
            (45, 56),
            (48, 52),
            (51, 57),
        ] {
            live[at(x, y)] += 1;
            assert!(s
                .matrix
                .sample(&live, 384, None, start + Duration::from_secs(1)));
            assert!(click(&mut s, ClickCheck::Direct));
            assert!(click(&mut s, ClickCheck::Dynamic));
            assert!(!click(&mut s, ClickCheck::Detailed));
            assert!(!click(&mut s, ClickCheck::Precise));
        }
        let area = press_area(&window, s.size, point).unwrap();
        assert!(s.matrix.pending_at(area));
        assert_eq!(s.matrix.confirmed(&view).unwrap(), original);
        s.arm(100);
        s.last = Some(100);
        assert!(!click(&mut s, ClickCheck::Batch));
        let mut drift = live.clone();
        drift[at(48, 54)] += 1;
        for row in 0..8 {
            for col in 0..8 {
                let x = (2 * col + 1) * 96 / 16;
                let y = (2 * row + 1) * 64 / 16;
                if y < 32 {
                    drift[at(x, y)] += 1;
                }
            }
        }
        assert!(matches_press(&live, s.size, area, &drift, 384));
        let bad = stream::sample_bytes(101, Arc::new(()), s.size, drift);
        assert!(!s.verify_point(&map, &view, &window, point, ClickCheck::Batch, Some(&bad)));
        let probe = stream::sample_bytes(101, Arc::new(()), s.size, live.clone());
        assert!(s.verify_point(&map, &view, &window, point, ClickCheck::Batch, Some(&probe)));
        s.last = Some(102);
        assert!(click(&mut s, ClickCheck::Batch));
        let checked = s.checked.pop().unwrap();
        assert!(s.matrix.still_matches(&checked));
        for (offset, value) in [(0, 112), (0, 0), (3, 254), (3, 0)] {
            let mut modified = live.clone();
            modified[at(48, 54) + offset] = value;
            assert!(s.matrix.sample(&modified, 384, None, Instant::now()));
            assert!(!s.matrix.still_matches(&checked));
            assert!(!click(&mut s, ClickCheck::Direct));
            assert!(!click(&mut s, ClickCheck::Batch));
        }
        assert!(s.matrix.sample(&live, 384, None, Instant::now()));
        let newer = s.matrix.plan(Instant::now(), true, None).unwrap();
        assert!(s.matrix.commit(&newer, Instant::now()));
        assert!(s.matrix.confirmed(&view).is_none());
        live[at(48, 54)] -= 1;
        assert!(s.matrix.sample(&live, 384, None, Instant::now()));
        assert!(!click(&mut s, ClickCheck::Direct));
    }
}
