//! The host transports exactly one PNG. Pack disjoint crops vertically and
//! give their offsets in the original screenshot grid. The packed image is
//! never used as the input coordinate system.
use super::*;
use image::{ImageEncoder, RgbaImage};
use serde_json::json;
use spatial::Rect;

/// Encoded PNG, full coordinate grid and observation metadata.
type Encoded = (Vec<u8>, [u32; 2], String);
type Keyframe = (Vec<u8>, [u32; 2], bool);

pub(super) fn physical(
    window: &WindowInfo,
    size: [usize; 2],
    bounds: computer_use::Rect,
) -> Option<Rect> {
    let frame = window.frame;
    let b = frame.intersection(&bounds)?;
    let sx = size[0] as f64 / frame.size.width;
    let sy = size[1] as f64 / frame.size.height;
    let x = ((b.min_x() - frame.min_x()) * sx).floor() as usize;
    let y = ((b.min_y() - frame.min_y()) * sy).floor() as usize;
    let right = ((b.max_x() - frame.min_x()) * sx).ceil() as usize;
    let bottom = ((b.max_y() - frame.min_y()) * sy).ceil() as usize;
    Some(Rect {
        x,
        y,
        width: right.min(size[0]).checked_sub(x)?,
        height: bottom.min(size[1]).checked_sub(y)?,
    })
}

fn grid(plan: &Plan) -> [u32; 2] {
    let edge = plan.width.max(plan.height);
    let scale = (crate::MAX_PIXELS.isqrt() as f64 / edge as f64).min(1.);
    [plan.width, plan.height].map(|n| ((n as f64 * scale).round() as u32).max(1))
}

fn scaled(plan: &Plan, rect: Rect) -> Rect {
    let [w, h] = grid(plan).map(|n| n as usize);
    let x = rect.x * w / plan.width;
    let y = rect.y * h / plan.height;
    Rect {
        x,
        y,
        width: ((rect.x + rect.width) * w).div_ceil(plan.width) - x,
        height: ((rect.y + rect.height) * h).div_ceil(plan.height) - y,
    }
}

fn packing(plan: &Plan) -> (usize, usize) {
    plan.regions
        .iter()
        .enumerate()
        .fold((0, 0), |(w, h), (i, r)| {
            let b = scaled(plan, r.context_bounds);
            (w.max(b.width), h + b.height + if i > 0 { 4 } else { 0 })
        })
}

fn needs_full(plan: &Plan) -> bool {
    let [w, h] = grid(plan).map(|n| n as usize);
    let (width, height) = packing(plan);
    plan.regions.len() > 8 || width * height >= w * h || height > crate::MAX_EDGE as usize
}

// SCStream supplies premultiplied BGRA. Opaque grey behind transparent
// corners keeps hidden RGB out of both the image and its filtered edges.
#[inline]
fn opaque([blue, green, red, alpha]: [u8; 4]) -> [u8; 4] {
    if alpha == 255 {
        return [red, green, blue, 255];
    }
    let grey = (255 - alpha) / 2;
    // Each premultiplied component plus this background is at most 255.
    let channel = |c: u8| c.min(alpha) + grey;
    [channel(red), channel(green), channel(blue), 255]
}

// For each destination pixel, keep the first source index and the range
// of normalized triangle weights. Share the weight buffer between axes.
fn triangle(
    source: usize,
    target: usize,
    weights: &mut Vec<f32>,
) -> Vec<(usize, std::ops::Range<usize>)> {
    let ratio = source as f32 / target as f32;
    let radius = ratio.max(1.);
    (0..target)
        .map(|i| {
            let center = (i as f32 + 0.5) * ratio;
            let left = (center - radius).floor() as usize;
            let right = source.min((center + radius).ceil() as usize);
            let first = weights.len();
            let mut sum = 0.;
            for x in left..right {
                let distance = (x as f32 - (center - 0.5)) / radius;
                let weight = (1. - distance.abs()).max(0.);
                weights.push(weight);
                sum += weight;
            }
            for w in &mut weights[first..] {
                *w /= sum;
            }
            (left, first..weights.len())
        })
        .collect()
}

// Keep the vertical pass in a single row. This preserves the filter order
// of imageops::resize(Triangle) without materializing a second capture, an
// intermediate RGBA32F image and a resized crop for each atlas entry.
fn paint_crop(plan: &Plan, b: Rect, at: Rect, dest: &mut [u8], stride: usize) {
    let source = |row: usize| {
        let start = ((b.y + row) * plan.width + b.x) * 4;
        plan.pixels[start..start + b.width * 4].as_chunks::<4>().0
    };
    if (b.width, b.height) == (at.width, at.height) {
        for (y, line) in dest.chunks_exact_mut(stride).enumerate() {
            let row = source(y);
            let pixels = line.as_chunks_mut::<4>().0.iter_mut().zip(row);
            // Most rows are completely opaque. A single alpha reduction lets
            // the channel shuffle below run without a per-pixel branch.
            if row.iter().fold(255, |a, px| a & px[3]) == 255 {
                for (out, &[blue, green, red, _]) in pixels {
                    *out = [red, green, blue, 255];
                }
            } else {
                for (out, px) in pixels {
                    *out = opaque(*px);
                }
            }
        }
        return;
    }
    let mut weights = Vec::with_capacity((b.width + b.height + at.width + at.height) * 2);
    let columns = triangle(b.width, at.width, &mut weights);
    let rows = triangle(b.height, at.height, &mut weights);
    let mut row = vec![[0f32; 3]; b.width];
    for (line, (top, span)) in dest.chunks_exact_mut(stride).zip(rows) {
        row.fill([0.; 3]);
        for (dy, &w) in weights[span].iter().enumerate() {
            if w == 0. {
                continue;
            }
            for (sum, px) in row.iter_mut().zip(source(top + dy)) {
                let [r, g, b, _] = opaque(*px);
                sum[0] += r as f32 * w;
                sum[1] += g as f32 * w;
                sum[2] += b as f32 * w;
            }
        }
        for (out, (left, span)) in line.as_chunks_mut::<4>().0.iter_mut().zip(&columns) {
            let [mut r, mut g, mut b] = [0f32; 3];
            for (px, &w) in row[*left..].iter().zip(&weights[span.clone()]) {
                r += px[0] * w;
                g += px[1] * w;
                b += px[2] * w;
            }
            *out = [r.round() as u8, g.round() as u8, b.round() as u8, 255];
        }
    }
}

fn paint(plan: &Plan, info: &mut serde_json::Value) -> Result<Vec<u8>> {
    let (w, h) = packing(plan);
    let mut atlas = RgbaImage::new(w as u32, h as u32);
    let mut offset = 0usize;
    let mut regions = Vec::with_capacity(plan.regions.len());
    for region in &plan.regions {
        let b = region.context_bounds;
        let at = scaled(plan, b);
        let dest = &mut atlas.as_mut()[offset * w * 4..][..at.height * w * 4];
        paint_crop(plan, b, at, dest, w * 4);
        let dirty = scaled(plan, region.dirty_bounds);
        if !plan.keyframe || region.changed_pixels > 0 {
            regions.push(json!({
                "x":dirty.x,"y":dirty.y,"width":dirty.width,"height":dirty.height,
                "context":[at.x,at.y,at.width,at.height],"image_y":offset,
            }));
        }
        offset += at.height + 4;
    }
    info["grid"] = json!(grid(plan));
    info["changed_regions"] = json!(regions);
    info["view"] = json!(if plan.keyframe { "full" } else { "delta" });
    let mut png = Vec::new();
    image::codecs::png::PngEncoder::new(&mut png).write_image(
        atlas.as_raw(),
        w as u32,
        h as u32,
        image::ExtendedColorType::Rgba8,
    )?;
    Ok(png)
}

impl Watch {
    pub(crate) fn arm_action(
        &mut self,
        mut expect: Expect,
        action: &crate::ui::Action,
        point: Option<Point>,
    ) -> Result<()> {
        use crate::ui::Action;
        self.grant.check()?;
        let activity = match action {
            Action::Type(_) | Action::SetValue(..) => Activity::Typing,
            Action::Scroll(..) => Activity::Scroll,
            _ if point.is_some() => Activity::Target,
            _ => Activity::Ordinary,
        };
        let focus = Focus::read(self.pid, &self.window);
        let bounds = if activity == Activity::Typing {
            focus.and_then(|f| f.bounds)
        } else {
            point.map(|p| {
                let area = computer_use::Rect::new(p.x - 12., p.y - 12., 24., 24.);
                // The item under the wheel may leave the viewport immediately.
                if activity == Activity::Scroll {
                    area
                } else {
                    match super::super::hit::bounds_at(self.pid, &self.window, p) {
                        Some((bounds, local)) => {
                            if local && expect == Expect::Response {
                                expect = Expect::Ordinary;
                            }
                            bounds
                        }
                        None => area,
                    }
                }
            })
        };
        self.feedback = ActionState {
            focus,
            observed_focus: None,
            bounds,
            activity,
            cursor: self.source.as_ref().map_or(0, |s| s.events.revision()),
        };
        self.arm(expect)
    }

    pub(super) fn force_keyframe(&self) -> bool {
        self.grant
            .feedback
            .as_ref()
            .is_some_and(|f| f.force_keyframe())
    }

    /// Use the actual stream frame for the first authorized screenshot.
    /// A one-shot grant cannot create a continuing reference.
    pub(crate) fn keyframe(&mut self) -> Result<Option<Keyframe>> {
        self.grant.check()?;
        let Some(id) = self.window.id.filter(|_| self.session.is_some()) else {
            return Ok(None);
        };
        let mut candidate = Candidate {
            id,
            window: self.window.clone(),
            revision: None,
            tiles: None,
            dynamic: false,
            recent_motion: false,
            timed_out: false,
            note: None,
        };
        self.incremental = false;
        let Some((png, size, _)) = self.encode(&candidate)? else {
            return Ok(None);
        };
        let windows = sheet::stack(self.pid);
        let live = windows.iter().find(|w| w.id == Some(id));
        let Some(state) = self.source.as_ref().and_then(Source::current_samples) else {
            self.pending = None;
            self.grant.check()?;
            return Ok(None);
        };
        candidate.revision = self.pending.as_ref().map(|p| p.revision);
        self.confirm_pixels(&mut candidate, &self.window, live, Some(&state))?;
        drop(state);
        self.grant.check()?;
        Ok(Some((png, size, candidate.requires_detail())))
    }

    pub(crate) fn evidence(&self) -> Option<super::super::ClickEvidence> {
        let plan = self.pending.as_ref()?;
        let map = super::super::patch::PixelMap::from_bgra(
            &self.window,
            &plan.observed_pixels(),
            [plan.width, plan.height],
        )?;
        Some(super::super::ClickEvidence::Physical(map, plan.reference()))
    }

    pub(crate) fn observed_focus(&self) -> Option<Focus> {
        self.feedback.observed_focus
    }

    fn information(&self, focus: Option<Focus>) -> serde_json::Value {
        let mut info = json!({});
        if self.transition.restored {
            info["transient_change"] = json!(true);
        }
        if let Some(source) = &self.source {
            // A pending status is deliberately imageless. Do not spend a
            // second drain timeout waiting for a frame after the deadline.
            let state = if self.content_pending {
                source.ready_samples().filter(|s| source.worker.current(s))
            } else {
                source.current_samples()
            };
            if let Some(state) = state {
                info["screen_changed"] = json!(
                    self.batch_change || state.matrix.changed_since(state.action_revision, None)
                );
                if state.matrix.recovered_since(state.action_revision) {
                    info["transient_change"] = json!(true);
                }
            }
            if source.events.value_changed_since(self.feedback.cursor) {
                info["value_changed"] = json!(true);
            }
            if source.events.invalidated_since(self.feedback.cursor) {
                info["target_changed"] = json!(true);
            }
        }
        append_focus(
            &mut info,
            self.feedback.focus,
            focus,
            self.source
                .as_ref()
                .is_some_and(|s| s.events.focus_changed_since(self.feedback.cursor)),
        );
        info
    }

    pub(crate) fn can_reuse(&self, pid: u32, window: &WindowInfo, view: &Reference) -> bool {
        if self.pid != pid
            || self.window != *window
            || self.idle_change
            || self.batch_change
            || self.content_pending
            || self.previous_recovery
            || self.selected.is_some()
            || self.grant.check().is_err()
        {
            return false;
        }
        self.source.as_ref().is_some_and(|source| {
            source.stream.fresh()
                && !source.events.invalidated_since(self.feedback.cursor)
                && source
                    .current_samples()
                    .is_some_and(|s| s.armed && s.delivered && s.matrix.matches_delivery(view))
        })
    }

    pub(crate) fn status(&mut self) -> Result<serde_json::Value> {
        self.grant.check()?;
        self.feedback.observed_focus = Focus::read(self.pid, &self.window);
        let mut info = self.information(self.feedback.observed_focus);
        append_scroll_hint(&mut info, self.feedback.activity);
        if self.content_pending {
            info["content_pending"] = json!(true);
            info["hint"] = json!(crate::ui::ContentPending.to_string());
        } else if info["screen_changed"] == false
            && info["focus_changed"] != true
            && info["value_changed"] != true
            && info["target_changed"] != true
            && info["transient_change"] != true
        {
            info["status"] = json!("unchanged");
            info["new_information"] = json!(false);
        }
        self.grant.check()?;
        Ok(info)
    }

    pub(crate) fn encode(&mut self, selected: &Candidate) -> Result<Option<Encoded>> {
        self.pending = None;
        self.grant.check()?;
        let Some(source) = &self.source else {
            return Ok(None);
        };
        let focus = Focus::read(self.pid, &self.window);
        self.feedback.observed_focus = focus;
        let mut info = self.information(focus);
        let force = !self.incremental || self.force_keyframe();
        let plan = {
            let Some(mut state) = source.current_samples() else {
                return Ok(None);
            };
            let context = focus
                .filter(|f| f.editable && Some(*f) != self.feedback.focus)
                .and_then(|f| f.bounds)
                .or(self.feedback.bounds)
                .and_then(|b| physical(&selected.window, state.size, b));
            let now = Instant::now();
            // New target pixels can arrive between wait() and selection,
            // including a focused editor away from the original button.
            // Never return only an unrelated animation for this response.
            let force = force
                || !state.delivered
                || !state.matrix.response_ready(now)
                || context.is_some_and(|area| state.matrix.needs_context(area));
            let mut plan = state.matrix.plan(now, force, context);
            // A selected change could have reverted while the query ran.
            // Retain current evidence without emitting historical pixels.
            if plan.as_ref().is_none_or(|p| !p.keyframe && needs_full(p)) {
                plan = state.matrix.plan(now, true, None);
            }
            let Some(plan) = plan else {
                return Ok(None);
            };
            if !plan.keyframe {
                info["base_snapshot_id"] = json!(state.delivered_snapshot);
            }
            let ms = stream::elapsed_ms(state.epoch, stream::now());
            state
                .grid
                .begin_capture(selected.id, selected.window.frame, ms);
            info["screen_changed"] =
                json!(self.batch_change || state.matrix.changed_since(state.action_revision, None));
            plan
        };
        let size = grid(&plan);
        append_scroll_hint(&mut info, self.feedback.activity);
        let png = paint(&plan, &mut info)?;
        #[cfg(feature = "metrics")]
        crate::metrics::stream_encoded(
            plan.keyframe,
            plan.changed_pixels,
            plan.width * plan.height,
        );
        tracing::trace!(
            tiles = plan.tile_count,
            changed_pixels = plan.changed_pixels,
            regions = plan.regions.len(),
            bytes = png.len(),
            "encoded window observation"
        );
        self.grant.check()?;
        let hint = if plan.keyframe {
            String::new()
        } else {
            "\nCrops are stacked. For each context [x,y,w,h], add (x,y) to the crop pixel after subtracting image_y from its row. Use the full window grid for input.".to_owned()
        };
        self.pending = Some(plan);
        Ok(Some((png, size, format!("{info}{hint}"))))
    }

    #[cfg(all(test, feature = "metrics"))]
    pub(super) fn acknowledge(&mut self) -> Result<()> {
        let source = self.source.as_ref().unwrap();
        ensure!(
            source.commit(&self.pending.take().unwrap(), 1),
            "invalidated test frame"
        );
        Ok(())
    }
}

impl Source {
    pub(super) fn commit(&self, plan: &Plan, snapshot: u64) -> bool {
        let Some(mut state) = self.ready_samples() else {
            return false;
        };
        let accepted = state.commit(plan, snapshot);
        drop(state);
        self.worker.reschedule();
        accepted
    }
}

impl Samples {
    fn commit(&mut self, plan: &Plan, snapshot: u64) -> bool {
        let accepted = self.matrix.commit(plan, Instant::now());
        self.delivered = accepted;
        self.delivered_snapshot = accepted.then_some(snapshot);
        if accepted {
            self.opening_panel = false;
            self.epoch = self.last.unwrap_or_else(stream::now);
            self.grid.delivered(self.matrix.dirty_base(), self.size);
        }
        accepted
    }

    pub(super) fn target(&mut self, window: &WindowInfo, action: &ActionState) {
        self.target = action.bounds.and_then(|r| physical(window, self.size, r));
        self.matrix.target(self.target, action.activity);
    }
}

fn append_scroll_hint(info: &mut serde_json::Value, activity: Activity) {
    if activity == Activity::Scroll && info["screen_changed"] == false {
        info["scroll_progress"] = json!("no_visible_change");
        info["hint"] = json!("No visible scroll progress. Check the scroll area, boundary and loading state before repeating.");
    }
}

fn append_focus(
    info: &mut serde_json::Value,
    before: Option<Focus>,
    after: Option<Focus>,
    notified: bool,
) {
    if let Some(f) = after {
        let changed = before.map_or(notified, |b| !b.same_element(f));
        if before.is_some() || notified {
            info["focus_changed"] = json!(changed);
        }
        if changed || f.editable {
            info["focused_element"] = json!({"role":f.role,"editable":f.editable});
        }
        if changed && f.editable {
            info["event"] = json!("editable_field_focused");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_racing_frame_is_compared_with_the_acknowledged_document() {
        // Model a late document, then an idle compositor pass, a new
        // loading screen or a different document before the first ACK.
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let draw = |phase| {
            let mut bytes = Vec::with_capacity(128 * 96 * 4);
            for y in 0..96 {
                let v = match phase {
                    0 => 100,
                    1 | 2 if y % 6 == 0 => 20 + phase,
                    1 | 2 => 210 + phase,
                    3 => 255,
                    _ if y % 5 == 0 => 40,
                    _ => 140,
                };
                for _ in 0..128 {
                    bytes.extend_from_slice(&[v, v, v, 255]);
                }
            }
            bytes
        };
        for phase in [2, 3, 4] {
            let mut state = Samples::new(128, 96);
            state.size = [128, 96];
            state.matrix = Matrix::new(128, 96, spatial::Config::default());
            let sample = |state: &mut Samples, phase, ms| {
                let bytes = draw(phase);
                assert!(state.matrix.sample(&bytes, 512, None, at(ms)));
                state.grid.sample(&bytes, 512, ms);
            };
            sample(&mut state, 0, 0);
            let base = state.matrix.plan(at(0), true, None).unwrap();
            assert!(state.commit(&base, 1));
            state.arm(stream::now());
            sample(&mut state, 1, 100);
            let ready = state.grid.status(300);
            assert!(ready.response_ready(300, false) && view_changed(ready));
            let doc = state.matrix.plan(at(300), true, None).unwrap();
            sample(&mut state, phase, 400);
            assert!(state.matrix.revision() > doc.revision);
            assert!(state.commit(&doc, 2));
            let status = state.grid.status(300);
            assert_eq!(state.delivered_snapshot, Some(2));
            // Even a one-level difference remains visible to input guards.
            assert!(state.matrix.pending_at(Rect {
                x: 0,
                y: 0,
                width: 4,
                height: 4
            }));
            match phase {
                2 => {
                    assert!(!state.matrix.significant_dirty());
                    assert!(!view_changed(status), "{status:?}");
                }
                3 => assert!(status.placeholder(), "{status:?}"),
                _ => {
                    assert!(view_changed(status));
                    assert!(status.response_ready(300, false), "{status:?}");
                    assert!(state.matrix.response_ready(at(800)));
                }
            }
        }
    }

    // Replay only synthetic AppKit views. This exercises the real preview,
    // diff, selection and PNG paths even on a locked test machine.
    #[test]
    #[ignore = "scripts/check-window-observer.py --render-loading"]
    fn rendered_tab_loading() -> Result<()> {
        let dir = std::path::PathBuf::from(std::env::var("HUSK_TEST_RENDER_DIR")?);
        let load = |name: &str| -> Result<_> {
            let mut image = image::load_from_memory(&std::fs::read(dir.join(name))?)?.into_rgba8();
            for pixel in image.pixels_mut() {
                pixel.0.swap(0, 2);
            }
            Ok(image)
        };
        let initial = load("initial.png")?;
        let loading = load("loading.png")?;
        let presented = load("presented.png")?;
        let size = [initial.width() as usize, initial.height() as usize];
        assert_eq!(initial.dimensions(), loading.dimensions());
        assert_eq!(initial.dimensions(), presented.dimensions());
        let frame = computer_use::Rect::new(0., 0., 960., 540.);
        let window = WindowInfo::new(Some(93), None, frame);
        let (w, h) = dimensions(&window);
        let mut preview = vec![0; w * h * 4];
        let at = Instant::now();
        let mut grid = Grid::new(w, h);
        let mut matrix = Matrix::new(size[0], size[1], spatial::Config::default());
        let sample =
            |grid: &mut Grid, matrix: &mut Matrix, ms, image: &RgbaImage, preview: &mut [u8]| {
                assert!(matrix.sample(image, size[0] * 4, None, at + Duration::from_millis(ms)));
                worker::summarize(image, size[0] * 4, size, [w, h], preview);
                grid.sample(preview, w * 4, ms);
            };
        sample(&mut grid, &mut matrix, 0, &initial, &mut preview);
        let base = matrix.plan(at, true, None).unwrap();
        assert!(matrix.commit(&base, at));
        grid.reset();
        matrix.begin_input();
        sample(&mut grid, &mut matrix, 20, &loading, &mut preview);
        assert!(matrix.response_ready(at + Duration::from_millis(97)));
        for ms in [97, 300, 749] {
            let status = grid.status(ms);
            assert!(
                !status.response_ready(ms, false),
                "loading frame: {status:?}"
            );
        }
        grid.begin_capture(93, frame, 97);
        sample(&mut grid, &mut matrix, 750, &presented, &mut preview);
        assert!(grid.layout_changed_during_capture());
        let ready = 750 + QUIET_MS;
        let status = grid.status(ready);
        assert!(
            status.response_ready(ready, false),
            "completed frame: {status:?}"
        );
        let due = at + Duration::from_millis(ready);
        assert!(matrix.response_ready(due));
        for full in [false, true] {
            let plan = matrix.plan(due, full, None).unwrap();
            let mut info = json!({});
            let png = paint(&plan, &mut info)?;
            let out = image::load_from_memory(&png)?.into_rgb8();
            assert!(
                out.pixels()
                    .filter(|p| p[0] < 60 && p[1] > 130 && p[2] < 115)
                    .count()
                    > 256
            );
            println!(
                "full_requested={full}, selected_at={ready}ms (simulated), bytes={}, view={}",
                png.len(),
                info["view"]
            );
            if full {
                assert!(matrix.commit(&plan, due));
            }
        }
        // A no-op after the large tab replacement emits nothing. A small
        // edit in the new document should now be just one crop.
        let later = due + Duration::from_millis(200);
        assert!(matrix.sample(&presented, size[0] * 4, None, later));
        assert!(matrix.plan(later, false, None).is_none());
        matrix.begin_input();
        let mut edit = presented.clone();
        for row in 100..130 {
            for column in 300..348 {
                edit.get_pixel_mut(column, row).0 = [220, 60, 15, 255];
            }
        }
        assert!(matrix.sample(&edit, size[0] * 4, None, later));
        let end = later + Duration::from_millis(150);
        for full in [false, true] {
            let plan = matrix.plan(end, full, None).unwrap();
            assert_eq!(plan.keyframe, full);
            assert_eq!(plan.regions.len(), 1);
            let mut info = json!({});
            let png = paint(&plan, &mut info)?;
            println!(
                "local change: view={}, bytes={}, changed_pixels={}",
                info["view"],
                png.len(),
                plan.changed_pixels
            );
        }
        Ok(())
    }

    #[test]
    fn only_a_scroll_with_observed_unchanged_pixels_gets_a_hint() {
        for (activity, changed, hinted) in [
            (Activity::Scroll, json!(false), true),
            (Activity::Scroll, json!(true), false),
            (Activity::Scroll, json!(null), false),
            (Activity::Target, json!(false), false),
        ] {
            let mut info = json!({"screen_changed":changed});
            append_scroll_hint(&mut info, activity);
            assert_eq!(info.get("hint").is_some(), hinted);
            assert_eq!(info["scroll_progress"] == "no_visible_change", hinted);
        }
    }

    #[test]
    fn row_filter_matches_the_triangle_reference_at_crop_edges() {
        use image::imageops;
        let start = Instant::now();
        let mut matrix = Matrix::new(47, 41, spatial::Config::default());
        let mut seed = 7763u32;
        let pixels: Vec<_> = (0..47 * 41 * 4)
            .map(|_| {
                seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                (seed >> 24) as u8
            })
            .collect();
        assert!(matrix.sample(&pixels, 47 * 4, None, start));
        let plan = matrix.plan(start, true, None).unwrap();
        for (width, height, w, h) in [
            (44, 34, 23, 19),
            (19, 31, 19, 16),
            (43, 1, 1, 1),
            (1, 34, 1, 7),
            (17, 17, 9, 9),
            (3, 5, 4, 6),
            (12, 17, 12, 17),
        ] {
            let b = Rect {
                x: 3,
                y: 7,
                width,
                height,
            };
            let at = Rect {
                x: 0,
                y: 0,
                width: w,
                height: h,
            };
            let crop = RgbaImage::from_fn(width as u32, height as u32, |x, y| {
                let i = ((b.y + y as usize) * plan.width + b.x + x as usize) * 4;
                let [blue, green, red, alpha] = <[u8; 4]>::try_from(&pixels[i..i + 4]).unwrap();
                let channel = |c: u8| c.min(alpha).saturating_add((255 - alpha) / 2);
                image::Rgba([channel(red), channel(green), channel(blue), 255])
            });
            let expected =
                imageops::resize(&crop, w as u32, h as u32, imageops::FilterType::Triangle);
            let stride = (w + 5) * 4;
            let mut dest = vec![77; stride * h];
            paint_crop(&plan, b, at, &mut dest, stride);
            for (line, reference) in dest
                .chunks_exact(stride)
                .zip(expected.as_raw().chunks_exact(w * 4))
            {
                assert_eq!(&line[..w * 4], reference);
                assert_eq!(&line[w * 4..], &[77; 20]);
            }
        }
    }

    #[test]
    fn stacked_crops_keep_scaled_pixels_padding_and_transparent_corners_separate() -> Result<()> {
        for width in [320usize, 2200] {
            let start = Instant::now();
            let mut matrix = Matrix::new(width, 160, spatial::Config::default());
            let mut pixels = vec![255; width * 160 * 4];
            let areas = [
                (
                    Rect {
                        x: 10,
                        y: 10,
                        width: 110,
                        height: 48,
                    },
                    [23, 60, 127, 128],
                    [190, 123, 86, 255],
                ),
                (
                    Rect {
                        x: 210,
                        y: 100,
                        width: 50,
                        height: 44,
                    },
                    [30, 20, 10, 255],
                    [10, 20, 30, 255],
                ),
            ];
            for (b, pixel, _) in areas {
                for y in b.y..b.y + b.height {
                    for x in b.x..b.x + b.width {
                        let i = (width * y + x) * 4;
                        let color = if x < b.x + 10 && y < b.y + 10 {
                            [12, 100, 255, 0]
                        } else {
                            pixel
                        };
                        pixels[i..i + 4].copy_from_slice(&color);
                    }
                }
            }
            assert!(matrix.sample(&pixels, width * 4, None, start));
            let mut plan = matrix.plan(start, true, None).unwrap();
            plan.keyframe = false;
            plan.regions = areas
                .map(|(area, _, _)| spatial::Region {
                    dirty_bounds: area,
                    context_bounds: area,
                    ..Default::default()
                })
                .into();
            let mut info = json!({});
            let png = paint(&plan, &mut info)?;
            let rgba = image::load_from_memory(&png)?.to_rgba8();
            let mut offset = 0u32;
            for (i, (area, _, color)) in areas.into_iter().enumerate() {
                let b = scaled(&plan, area);
                let region = &info["changed_regions"][i];
                assert_eq!(region["image_y"], offset);
                assert_eq!(region["context"], json!([b.x, b.y, b.width, b.height]));
                assert_eq!(rgba.get_pixel(1, offset + 1).0, [127, 127, 127, 255]);
                assert_eq!(
                    rgba.get_pixel(b.width as u32 / 2, offset + b.height as u32 / 2)
                        .0,
                    color
                );
                if i == 1 {
                    assert_eq!(rgba.get_pixel(rgba.width() - 1, offset).0, [0; 4]);
                    assert_eq!(rgba.get_pixel(1, offset - 2).0, [0; 4]);
                }
                offset += b.height as u32 + 4;
            }
            assert_eq!(rgba.height(), offset - 4);
        }
        Ok(())
    }

    #[test]
    fn focused_search_field_and_second_crop_map_back_to_one_window() -> Result<()> {
        let start = Instant::now();
        let mut matrix = Matrix::new(640, 400, spatial::Config::default());
        let mut pixels = vec![255; 640 * 400 * 4];
        assert!(matrix.sample(&pixels, 640 * 4, None, start));
        let baseline = matrix.plan(start, true, None).unwrap();
        assert!(matrix.commit(&baseline, start));
        let window = WindowInfo::new(
            Some(4),
            None,
            computer_use::Rect::new(100., 50., 320., 200.),
        );
        let field = computer_use::Rect::new(120., 70., 120., 20.);
        let control = physical(&window, [640, 400], field).unwrap();
        let focus = Focus::editor_fixture(field);
        matrix.begin_input();
        matrix.target(Some(control), Activity::Target);
        for (x, y, bgra) in [
            (120, 50, [10, 20, 230, 255]),
            (535, 320, [190, 70, 30, 255]),
        ] {
            for row in y..y + 12 {
                for column in x..x + 2 {
                    let i = (row * 640 + column) * 4;
                    pixels[i..i + 4].copy_from_slice(&bgra);
                }
            }
        }
        assert!(matrix.sample(&pixels, 640 * 4, None, start + Duration::from_millis(1)));
        let due = start + Duration::from_millis(100);
        let plan = matrix.plan(due, false, Some(control)).unwrap();
        assert!(!plan.keyframe && !needs_full(&plan));
        let mut info = json!({});
        append_focus(&mut info, None, Some(focus), true);
        let png = paint(&plan, &mut info)?;
        let image = image::load_from_memory(&png)?.to_rgba8();
        assert_eq!(info["event"], "editable_field_focused");
        assert_eq!(
            info["focused_element"],
            json!({"editable":true,"role":"text_field"})
        );
        assert_eq!(info["grid"], json!([640, 400]));
        assert_eq!(info["view"], "delta");
        let regions = info["changed_regions"].as_array().unwrap();
        assert_eq!(regions.len(), 2);
        assert_ne!(regions[0]["image_y"], regions[1]["image_y"]);
        for r in regions {
            let [x, y, w, _]: [u32; 4] = serde_json::from_value(r["context"].clone())?;
            let dy = r["image_y"].as_u64().unwrap() as u32;
            let (px, py, color) = match r["x"].as_u64() {
                Some(120) => {
                    assert!(x <= 40 && x + w >= 280);
                    (120, 50, [230, 20, 10, 255])
                }
                Some(535) => (535, 320, [30, 70, 190, 255]),
                _ => panic!("unexpected crop"),
            };
            assert_eq!(r["width"], 2);
            assert_eq!(r["height"], 12);
            assert_eq!(image.get_pixel(px - x, dy + py - y).0, color);
        }
        assert!(info.get("verified").is_none() && info.get("status").is_none());
        assert!(matrix.commit(&plan, due));
        assert!(matrix.plan(due, false, None).is_none());
        Ok(())
    }

    #[test]
    fn missing_baseline_or_an_editor_resize_does_not_prove_a_focus_transition() {
        let focus = Focus::editor_fixture(computer_use::Rect::new(2., 3., 50., 20.));
        let moved = Focus::editor_fixture(computer_use::Rect::new(2., 3., 80., 20.));
        for before in [None, Some(focus)] {
            let mut info = json!({});
            append_focus(&mut info, before, Some(moved), false);
            assert_ne!(info["focus_changed"], true);
            assert!(info.get("event").is_none());
        }
    }
}
