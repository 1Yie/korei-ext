//! The host transports exactly one PNG. Pack disjoint crops vertically and
//! give their offsets in the original screenshot grid. The packed image is
//! never used as the input coordinate system.
use super::*;
use image::{imageops, ImageEncoder, RgbaImage};
use serde_json::json;
use spatial::Rect;

/// Encoded PNG, full coordinate grid and observation metadata.
type Encoded = (Vec<u8>, [u32; 2], String);
type Keyframe = (Vec<u8>, [u32; 2], bool);

fn physical(window: &WindowInfo, size: [usize; 2], bounds: computer_use::Rect) -> Option<Rect> {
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

fn paint(plan: &Plan, info: &mut serde_json::Value) -> Result<Vec<u8>> {
    let (w, h) = packing(plan);
    let mut atlas = RgbaImage::new(w as u32, h as u32);
    let mut offset = 0;
    let mut regions = Vec::with_capacity(plan.regions.len());
    for region in &plan.regions {
        let b = region.context_bounds;
        let at = scaled(plan, b);
        // SCStream is premultiplied BGRA. Composite transparent corners
        // over neutral grey so invisible RGB cannot leak into the PNG.
        let mut crop = RgbaImage::new(b.width as u32, b.height as u32);
        for (y, line) in crop.as_mut().chunks_exact_mut(4 * b.width).enumerate() {
            let start = ((b.y + y) * plan.width + b.x) * 4;
            let row = &plan.pixels[start..start + line.len()];
            for (out, px) in line
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(row.as_chunks::<4>().0)
            {
                let bg = (255 - px[3]) / 2;
                let channel = |c: u8| c.min(px[3]).saturating_add(bg);
                *out = [channel(px[2]), channel(px[1]), channel(px[0]), 255];
            }
        }
        if (b.width, b.height) != (at.width, at.height) {
            crop = imageops::resize(
                &crop,
                at.width as u32,
                at.height as u32,
                imageops::FilterType::Triangle,
            );
        }
        imageops::replace(&mut atlas, &crop, 0, offset);
        let dirty = scaled(plan, region.dirty_bounds);
        if !plan.keyframe || region.changed_pixels > 0 {
            regions.push(json!({
                "x":dirty.x,"y":dirty.y,"width":dirty.width,"height":dirty.height,
                "context":[at.x,at.y,at.width,at.height],"image_y":offset,
            }));
        }
        offset += at.height as i64 + 4;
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
        expect: Expect,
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
                    super::super::hit::bounds_at(self.pid, &self.window, p).unwrap_or(area)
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
        Some(super::super::ClickEvidence::Physical(map))
    }

    pub(crate) fn check_bgra(
        &self,
        map: &super::super::patch::PixelMap,
        window: &WindowInfo,
        point: Point,
        require_detail: bool,
    ) -> Result<()> {
        self.check_window(window)?;
        let valid =
            self.source
                .as_ref()
                .and_then(Source::current_samples)
                .is_some_and(|mut s| {
                    let area = physical(
                        window,
                        s.size,
                        computer_use::Rect::new(point.x - 7., point.y - 7., 14., 14.),
                    );
                    let Some(checked) = area.and_then(|r| s.matrix.checked_point(r)) else {
                        return false;
                    };
                    if !s.matrix.pixels().is_some_and(|p| {
                        map.matches_bgra(window, point, &p, s.size, require_detail)
                    }) {
                        return false;
                    }
                    s.checked.push(checked);
                    true
                });
        self.grant.check()?;
        ensure!(
            valid,
            "stale_target: visual target changed or is obscured. No input sent."
        );
        Ok(())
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
            if let Some(state) = source.current_samples() {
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

    pub(crate) fn can_reuse(&self, pid: u32, window: &WindowInfo) -> bool {
        if self.pid != pid
            || self.window != *window
            || self.idle_change
            || self.batch_change
            || self.previous_recovery
            || self.selected.is_some()
            || self.grant.check().is_err()
        {
            return false;
        }
        self.source.as_ref().is_some_and(|source| {
            source.stream.fresh()
                && !source.events.invalidated_since(self.feedback.cursor)
                && source.current_samples().is_some_and(|s| {
                    s.armed
                        && s.matrix.revision() == s.action_revision
                        && s.matrix.deadline().is_none()
                })
        })
    }

    pub(crate) fn status(&mut self) -> Result<serde_json::Value> {
        self.grant.check()?;
        self.feedback.observed_focus = Focus::read(self.pid, &self.window);
        let mut info = self.information(self.feedback.observed_focus);
        append_scroll_hint(&mut info, self.feedback.activity);
        if info["screen_changed"] == false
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
            source.commit(&self.pending.take().unwrap()),
            "invalidated test frame"
        );
        Ok(())
    }
}

impl Source {
    pub(super) fn commit(&self, plan: &Plan) -> bool {
        let Some(mut state) = self.ready_samples() else {
            return false;
        };
        let accepted = state.matrix.commit(plan, Instant::now());
        state.delivered = accepted;
        drop(state);
        self.worker.reschedule();
        accepted
    }
}

impl Samples {
    pub(super) fn target(&mut self, window: &WindowInfo, action: &ActionState) {
        self.target = action.bounds.and_then(|r| physical(window, self.size, r));
        self.matrix.begin_input();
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
