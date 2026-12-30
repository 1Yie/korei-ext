use super::*;
use std::time::Duration;

fn rect(x: usize, y: usize, width: usize, height: usize) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

struct Fixture {
    matrix: Matrix,
    pixels: Vec<u8>,
    stride: usize,
    start: Instant,
}

impl Fixture {
    fn new(w: usize, h: usize, config: Config) -> Self {
        let start = Instant::now();
        let stride = w * 4 + 8;
        let pixels = vec![0; stride * h];
        let mut matrix = Matrix::new(w, h, config);
        assert!(matrix.sample(&pixels, stride, None, start));
        Self {
            matrix,
            pixels,
            stride,
            start,
        }
    }

    fn at(&self, ms: u64) -> Instant {
        self.start + Duration::from_millis(ms)
    }

    fn paint(&mut self, area: Rect, shade: u8) {
        for y in area.rows() {
            self.pixels[y * self.stride + 4 * area.x..][..4 * area.width].fill(shade);
        }
    }

    fn sample(&mut self, ms: u64, dirty: Option<&[Rect]>) {
        assert!(self
            .matrix
            .sample(&self.pixels, self.stride, dirty, self.at(ms)));
    }

    fn plan(&mut self, ms: u64) -> Plan {
        self.matrix.plan(self.at(ms), false, None).unwrap()
    }
}

#[test]
fn static_samples_and_row_padding_do_not_emit() {
    let mut s = Fixture::new(129, 67, Config::default());
    let revision = s.matrix.revision();
    for n in 1..=100 {
        s.pixels[s.stride - 1] = n;
        s.sample(n.into(), None);
    }
    assert_eq!(s.matrix.revision(), revision);
    assert!(s.matrix.plan(s.at(200), false, None).is_none());
    let forced = s.matrix.plan(s.at(200), true, None).unwrap();
    assert_eq!((forced.width, forced.height), (129, 67));
    assert!(forced.keyframe);
    assert_eq!(forced.pixels.len(), 129 * 67 * 4);
    assert_eq!(forced.changed_pixels, 0);
}

#[test]
fn session_93_press_flash_renews_only_the_confirmed_unchanged_view() {
    let mut s = Fixture::new(129, 67, Config::default());
    let base = s.matrix.plan(s.at(1), true, None).unwrap();
    let old = base.reference();
    assert!(!s.matrix.matches_delivery(&old));
    assert!(s.matrix.commit(&base, s.at(2)));
    let button = rect(12, 12, 60, 24);
    s.matrix.begin_input();
    s.paint(button, 255);
    s.sample(10, Some(&[button]));
    assert!(!s.matrix.matches_delivery(&old));
    s.paint(button, 0);
    s.sample(85, Some(&[button]));
    assert!(s.matrix.recovered_since(base.revision));
    assert!(s.matrix.plan(s.at(300), false, None).is_none());
    assert!(s.matrix.matches_delivery(&old));
    let fresh = s.matrix.plan(s.at(301), true, None).unwrap();
    assert!(s.matrix.commit(&fresh, s.at(302)));
    assert!(!s.matrix.matches_delivery(&old));
    assert!(s.matrix.matches_delivery(&fresh.reference()));
    s.matrix.invalidate();
    assert!(!s.matrix.matches_delivery(&fresh.reference()));
}

#[test]
fn exact_caret_and_partial_edge_tile_use_physical_pixels() {
    let mut s = Fixture::new(257, 131, Config::default());
    let caret = rect(69, 67, 2, 20);
    let corner = rect(256, 130, 1, 1);
    s.paint(caret, 255);
    s.paint(corner, 64);
    s.sample(10, Some(&[caret, caret, corner]));
    let p = s.plan(60);
    assert!(!p.keyframe);
    assert_eq!(p.changed_pixels, 41);
    assert_eq!(p.tile_count, 2);
    assert_eq!(p.regions[0].dirty_bounds, caret);
    assert_eq!(p.regions[0].changed_pixels, 40);
    assert_eq!(p.regions[0].density, 1.);
    assert_eq!(p.regions[1].dirty_bounds, corner);
    assert_eq!(p.regions[1].context_bounds, rect(232, 106, 25, 25));
    assert_eq!(&p.pixels[p.pixels.len() - 4..], &[64; 4]);
    assert!(s.matrix.commit(&p, s.at(61)));
    s.sample(62, None);
    assert!(s.matrix.plan(s.at(200), false, None).is_none());
}

#[test]
fn idle_refresh_ignores_split_carets_specks_and_rounding() {
    for tile in [8, 64] {
        let mut s = Fixture::new(
            256,
            160,
            Config {
                tile,
                ..Config::default()
            },
        );
        assert!(!s.matrix.significant_dirty());
        let cursor = rect(62, 56, 4, 72);
        s.paint(cursor, 255);
        s.sample(1, None);
        assert!(s.matrix.dirty.indices().count() >= 4);
        assert!(!s.matrix.significant_dirty());
        s.paint(cursor, 0);
        s.paint(rect(0, 0, 3, 3), 255);
        s.paint(rect(253, 157, 3, 3), 255);
        s.sample(2, None);
        assert!(!s.matrix.significant_dirty());
        s.paint(rect(0, 0, 256, 160), 1);
        s.sample(3, None);
        assert!(!s.matrix.significant_dirty());
        s.paint(rect(0, 0, 256, 160), 0);
        s.paint(rect(56, 56, 16, 16), 100);
        s.sample(4, None);
        assert!(s.matrix.significant_dirty());
        s.paint(rect(56, 56, 16, 16), 0);
        s.sample(5, None);
        assert!(!s.matrix.significant_dirty());
    }
}

#[test]
fn idle_compositor_edges_do_not_hide_a_late_document_change() {
    for tile in [16, 64, 256] {
        let mut s = Fixture::new(
            512,
            320,
            Config {
                tile,
                ..Config::default()
            },
        );
        let base = s.matrix.plan(s.at(1), true, None).unwrap();
        assert!(s.matrix.commit(&base, s.at(2)));
        // A covered macOS window may be recomposited after it settles.
        // Preserve exact input evidence while suppressing a new preview.
        s.paint(rect(0, 0, 512, 320), 1);
        for x in [0, 504] {
            for y in [0, 312] {
                s.paint(rect(x, y, 8, 8), 48);
            }
        }
        s.sample(10, None);
        assert!(s.matrix.pending_at(rect(0, 0, 8, 8)));
        assert!(!s.matrix.significant_dirty());
        // The low-contrast background must not dilute a small real change
        // in the very same tile.
        s.paint(rect(44, 44, 16, 16), 120);
        s.sample(20, None);
        assert!(s.matrix.significant_dirty());
    }
}

#[test]
fn identical_horizontal_runs_extend_vertically_without_static_tiles() {
    let mut s = Fixture::new(
        576,
        320,
        Config {
            fixed_cost: 0,
            padding: 0,
            ..Config::default()
        },
    );
    let areas = [
        rect(64, 0, 192, 128),
        rect(384, 0, 128, 256),
        rect(64, 128, 128, 64),
    ];
    for area in areas {
        s.paint(area, 200);
    }
    s.sample(1, Some(&areas));
    let p = s.plan(51);
    assert_eq!(p.regions.len(), 3);
    for (r, area) in p.regions.iter().zip(areas) {
        assert_eq!(r.dirty_bounds, area);
        assert_eq!(r.changed_pixels, area.area());
    }
    assert_eq!(p.tile_count, 16);
}

#[test]
fn sparse_l_and_diagonal_remain_separate() {
    let mut s = Fixture::new(640, 640, Config::default());
    for area in [
        rect(0, 0, 64, 512),
        rect(0, 512, 512, 64),
        rect(512, 576, 64, 64),
    ] {
        s.paint(area, 123);
    }
    s.sample(1, None);
    let p = s.plan(51);
    assert_eq!(p.regions.len(), 3);
    assert_eq!(
        p.regions
            .iter()
            .map(|r| r.dirty_bounds.area())
            .sum::<usize>(),
        p.changed_pixels
    );
}

#[test]
fn only_profitable_gaps_merge_and_higher_gain_wins() {
    for (fixed_cost, max_horizontal_gap, expected) in [(4096, 1, 2), (4097, 1, 1), (8192, 0, 2)] {
        let mut s = Fixture::new(
            320,
            128,
            Config {
                fixed_cost,
                max_horizontal_gap,
                padding: 0,
                ..Config::default()
            },
        );
        s.paint(rect(0, 0, 64, 64), 77);
        s.paint(rect(128, 0, 64, 64), 77);
        s.sample(1, None);
        assert_eq!(s.plan(51).regions.len(), expected);
    }
    // Merging either neighbour of the middle is profitable. Its right
    // neighbour adds less static area. The three together are too sparse.
    let mut s = Fixture::new(
        512,
        192,
        Config {
            padding: 0,
            tile: 16,
            min_density: 0.57,
            max_horizontal_gap: 2,
            ..Config::default()
        },
    );
    for r in [rect(0, 0, 12, 16), rect(32, 0, 16, 16), rect(64, 0, 16, 16)] {
        s.paint(r, 120);
    }
    s.sample(1, None);
    let p = s.plan(51);
    assert_eq!(p.regions.len(), 2);
    assert_eq!(p.regions[1].dirty_bounds, rect(32, 0, 48, 16));
}

#[test]
fn overlapping_control_context_is_sent_once_and_high_cost_triggers_full() {
    let mut s = Fixture::new(512, 192, Config::default());
    let control = rect(0, 0, 300, 64);
    s.paint(rect(4, 6, 2, 12), 255);
    s.paint(rect(250, 7, 2, 12), 255);
    s.sample(1, None);
    let p = s.matrix.plan(s.at(51), false, Some(control)).unwrap();
    assert_eq!(p.regions.len(), 1);
    assert_eq!(p.regions[0].context_bounds, control);
    assert_eq!(p.regions[0].changed_pixels, 48);
    s.matrix.config.fixed_cost = 500_000;
    assert!(s.plan(51).keyframe);
}

#[test]
fn stream_updates_do_not_starve_and_final_frame_is_latest() {
    let mut s = Fixture::new(256, 256, Config::default());
    let area = rect(0, 0, 64, 64);
    for i in 1..=101u8 {
        s.paint(area, i);
        s.sample(i as u64 * 10, Some(&[area]));
    }
    assert!(s.matrix.ready(s.at(1010)));
    let p = s.plan(1010);
    assert_eq!(p.pixels[0], 101);
    assert!(s.matrix.commit(&p, s.at(1011)));
    assert!(s.matrix.deadline().is_none());
}

#[test]
fn unrelated_motion_never_delays_the_local_target() {
    let mut s = Fixture::new(512, 128, Config::default());
    let target = rect(0, 0, 16, 16);
    let far = rect(400, 0, 16, 16);
    s.matrix.target(Some(target), Activity::Target);
    s.paint(target, 255);
    s.sample(1, None);
    let revision = s.matrix.revision();
    s.paint(far, 128);
    s.sample(16, None);
    assert!(s.matrix.changed_since(revision, Some(far)));
    assert!(!s.matrix.changed_since(revision, Some(target)));
    assert_eq!(s.matrix.deadline(), Some(s.at(17)));
    let p = s.plan(17);
    assert_eq!(p.regions[0].dirty_bounds, target);
    assert_eq!(p.tile_count, 1);
    // A deferred control is absent from the crop. Never use its unseen
    // pixels as reference evidence on the next click.
    assert_eq!(p.pixels[far.x * 4], 128);
    assert_eq!(p.observed_pixels()[far.x * 4], 0);
    assert_eq!(p.observed_pixels()[0], 255);
    assert!(s.matrix.commit(&p, s.at(18)));
    assert_eq!(s.matrix.deadline(), Some(s.at(66)));
    assert_eq!(s.plan(66).regions[0].dirty_bounds, far);
}

#[test]
fn a_ready_sidebar_cannot_hide_a_pending_control() {
    for (activity, delay) in [
        (Activity::Target, 16),
        (Activity::Typing, 100),
        (Activity::Scroll, 80),
    ] {
        let mut s = Fixture::new(512, 128, Config::default());
        let target = rect(0, 0, 24, 24);
        s.matrix.begin_input();
        s.matrix.target(Some(target), activity);
        s.paint(rect(400, 0, 12, 12), 24);
        s.sample(1, None);
        s.paint(target, 255);
        s.sample(50, None);
        assert!(s.matrix.ready(s.at(51)));
        assert!(!s.matrix.response_ready(s.at(51)));
        assert!(s.matrix.response_ready(s.at(50 + delay)));
    }
}

#[test]
fn session_93_unrelated_changes_in_one_tile_do_not_cover_the_click() {
    let mut s = Fixture::new(128, 64, Config::default());
    let area = rect(24, 24, 14, 14);
    s.paint(rect(15, 26, 4, 4), 96);
    s.paint(rect(43, 26, 4, 4), 96);
    s.sample(1, None);
    // The union of these changes crosses the point, but the entire press
    // neighbourhood still exactly matches what the receiver saw.
    let checked = s.matrix.checked_point(area).expect("unchanged target");
    s.paint(rect(30, 26, 1, 1), 96);
    s.sample(2, None);
    assert!(s.matrix.checked_point(area).is_none());
    assert!(!s.matrix.still_matches(&checked));
}

#[test]
fn target_evidence_is_local_and_expires_on_change_or_stream_reset() {
    let mut s = Fixture::new(512, 128, Config::default());
    let area = rect(18, 20, 14, 14);
    let checked = s.matrix.checked_point(area).unwrap();
    s.paint(rect(400, 1, 12, 12), 200);
    s.sample(1, None);
    assert!(s.matrix.still_matches(&checked));
    s.paint(rect(24, 24, 1, 1), 255);
    s.sample(2, None);
    assert!(s.matrix.checked_point(area).is_none());
    assert!(!s.matrix.still_matches(&checked));
    let p = s.plan(52);
    assert!(s.matrix.commit(&p, s.at(53)));
    let accepted = s.matrix.checked_point(area).unwrap();
    assert!(s.matrix.still_matches(&accepted));
    s.matrix.invalidate();
    assert!(!s.matrix.still_matches(&accepted));
    s.sample(54, None);
    assert!(!s.matrix.still_matches(&accepted));
}

#[test]
fn quiet_deadline_needs_no_new_frame_and_panel_is_urgent() {
    for (activity, delay) in [
        (Activity::Ordinary, 50),
        (Activity::Typing, 100),
        (Activity::Scroll, 80),
        (Activity::Panel, 0),
    ] {
        let mut s = Fixture::new(160, 160, Config::default());
        s.matrix.target(None, activity);
        s.paint(rect(10, 20, 2, 20), 123);
        s.sample(1, None);
        assert_eq!(s.matrix.deadline(), Some(s.at(1 + delay)));
        if delay > 0 {
            assert!(!s.matrix.ready(s.at(delay)));
        }
        assert!(s.matrix.ready(s.at(1 + delay)));
    }
}

#[test]
fn old_encoder_cannot_acknowledge_new_pixels_even_if_they_reverted() {
    for next in [0, 99] {
        let mut s = Fixture::new(192, 128, Config::default());
        let area = rect(0, 0, 64, 64);
        s.paint(area, 220);
        s.sample(1, None);
        let first = s.plan(51);
        s.paint(area, next);
        s.sample(52, None);
        assert_eq!(first.pixels[0], 220);
        assert!(s.matrix.commit(&first, s.at(53)));
        assert!(s.matrix.significant_dirty());
        assert!(!s.matrix.commit(&first, s.at(54)));
        let second = s.plan(104);
        assert!(second.revision > first.revision);
        assert_eq!(second.pixels[0], next);
        assert_eq!(second.changed_pixels, 4096);
        assert!(s.matrix.commit(&second, s.at(105)));
        assert!(!s.matrix.significant_dirty());
        assert!(s.matrix.deadline().is_none());
    }
}

#[test]
fn padding_rebases_partial_neighbour_without_losing_the_rest() {
    let mut s = Fixture::new(256, 128, Config::default());
    let immediate = rect(63, 0, 1, 8);
    let neighbour = rect(64, 0, 64, 8);
    s.matrix.target(Some(immediate), Activity::Panel);
    s.paint(immediate, 1);
    s.paint(neighbour, 2);
    s.sample(1, None);
    let p = s.plan(1);
    assert_eq!(p.tile_count, 1);
    // A timer firing before the encoder returns is not an acknowledgement.
    assert!(s.matrix.ready(s.at(51)));
    assert!(s.matrix.commit(&p, s.at(52)));
    assert_eq!(s.plan(102).regions[0].dirty_bounds, rect(88, 0, 40, 8));
}

#[test]
fn regrouping_and_failed_output_never_restart_the_wait() {
    let mut s = Fixture::new(256, 128, Config::default());
    s.paint(rect(0, 0, 64, 64), 1);
    s.sample(1, None);
    s.paint(rect(64, 0, 64, 64), 2);
    s.sample(49, None);
    let control = rect(0, 0, 128, 64);
    let combined = s.matrix.plan(s.at(51), false, Some(control)).unwrap();
    assert_eq!(combined.tile_count, 2);
    assert_eq!(s.plan(51).tile_count, 1);
    s.paint(rect(64, 0, 64, 64), 0);
    s.sample(52, None);
    assert_eq!(s.matrix.deadline(), Some(s.at(51)));
    assert_eq!(s.plan(52).tile_count, 1);
}

#[test]
fn invalidated_surface_requires_new_keyframe_and_rejects_old_plans() {
    let mut s = Fixture::new(128, 128, Config::default());
    let old = s.matrix.plan(s.at(1), true, None).unwrap();
    assert!(!s.matrix.sample(&[], usize::MAX, None, s.at(2)));
    assert!(s.matrix.pixels().is_none());
    assert!(!s.matrix.commit(&old, s.at(3)));
    assert!(!s.matrix.ready(s.at(3)));
    s.sample(4, Some(&[]));
    let fresh = s.plan(4);
    assert!(fresh.keyframe);
    assert!(fresh.revision > old.revision);
    assert!(s.matrix.commit(&fresh, s.at(5)));
    assert!(s.matrix.deadline().is_none());
}

#[test]
fn bounded_recovery_metadata_without_duplicate_images_or_retained_frames() {
    let mut s = Fixture::new(129, 73, Config::default());
    let capacity = s.matrix.recoveries.capacity();
    let mut prior = Arc::downgrade(&s.matrix.latest);
    for i in 0..256 {
        s.paint(rect(0, 0, 10, 10), 127);
        s.sample(i * 2 + 1, None);
        let transient = Arc::downgrade(&s.matrix.latest);
        s.paint(rect(0, 0, 10, 10), 0);
        s.sample(i * 2 + 2, None);
        assert!(transient.upgrade().is_none());
        assert!(s.matrix.plan(s.at(i * 2 + 2), false, None).is_none());
    }
    assert!(s.matrix.recovered());
    assert_eq!(s.matrix.recoveries.len(), HISTORY);
    assert_eq!(s.matrix.recoveries.capacity(), capacity);
    assert!(prior.upgrade().is_some()); // committed baseline
    prior = Arc::downgrade(&s.matrix.latest);
    drop(s);
    assert!(prior.upgrade().is_none());
}

#[test]
fn idle_timer_only_wakes_for_newly_eligible_tiles() {
    let mut s = Fixture::new(256, 128, Config::default());
    assert_eq!(s.matrix.next_wakeup(s.at(0)), None);
    let target = rect(0, 0, 3, 3);
    s.matrix.target(Some(target), Activity::Target);
    s.paint(target, 127);
    s.paint(rect(192, 0, 8, 8), 1);
    s.sample(10, None);
    assert_eq!(s.matrix.next_wakeup(s.at(10)), Some(s.at(26)));
    assert_eq!(s.matrix.next_wakeup(s.at(27)), Some(s.at(27)));
    assert!(s.matrix.ready(s.at(27)));
    assert_eq!(s.matrix.next_wakeup(s.at(27)), Some(s.at(60)));
    assert!(s.matrix.ready(s.at(60)));
    assert_eq!(s.matrix.next_wakeup(s.at(65)), None);
    s.paint(target, 0);
    let revision = s.matrix.revision();
    s.sample(70, None);
    assert!(s.matrix.recovered_since(revision));
    assert!(!s.matrix.recovered_since(s.matrix.revision()));
    assert_eq!(s.matrix.next_wakeup(s.at(70)), None);
    s.matrix.invalidate();
    assert_eq!(s.matrix.next_wakeup(s.at(71)), None);
    s.sample(72, None);
    assert_eq!(s.matrix.next_wakeup(s.at(73)), Some(s.at(73)));
    assert!(s.matrix.ready(s.at(73)));
    assert_eq!(s.matrix.next_wakeup(s.at(73)), None);
}

#[test]
fn repeated_committed_blink_is_throttled_but_target_has_priority() {
    let mut s = Fixture::new(128, 128, Config::default());
    let caret = rect(1, 1, 2, 20);
    for i in 1..=4 {
        let tick = i * 500;
        let delay = if i == 4 { 200 } else { 50 };
        s.paint(caret, if i % 2 == 1 { 255 } else { 0 });
        s.sample(tick, Some(&[caret]));
        assert_eq!(s.matrix.deadline(), Some(s.at(tick + delay)));
        let p = s.plan(tick + delay);
        assert!(s.matrix.commit(&p, s.at(tick + delay)));
    }
    s.matrix.target(Some(caret), Activity::Target);
    s.paint(caret, 255);
    s.sample(2500, Some(&[caret]));
    assert_eq!(s.matrix.deadline(), Some(s.at(2516)));
}

#[test]
fn committed_mosaic_and_net_diffs_match_a_pixel_oracle_during_captures() {
    let mut s = Fixture::new(
        71,
        53,
        Config {
            tile: 8,
            padding: 3,
            fixed_cost: 16,
            ..Config::default()
        },
    );
    let mut receiver = vec![0; 71 * 53 * 4];
    let mut pending = None;
    for n in 1..=180 {
        let tick = n as u64 * 16;
        let x = (n * 47) % 68;
        let y = (n * 7) % 48;
        let area = rect(x, y, 3, 5);
        s.paint(area, (n % 7) as u8);
        s.sample(tick, Some(&[area]));
        if let Some(p) = pending.take() {
            assert!(s.matrix.commit(&p, s.at(tick)));
            for r in p.regions {
                r.context_bounds
                    .copy(&p.pixels, 71 * 4, &mut receiver, 71 * 4);
            }
        }
        assert_eq!(s.matrix.committed.as_ref(), &receiver);
        let exact = receiver
            .as_chunks::<4>()
            .0
            .iter()
            .zip(s.matrix.latest.as_chunks::<4>().0)
            .filter(|(a, b)| a != b)
            .count();
        assert_eq!(
            s.matrix.tiles.iter().map(|t| t.diff.pixels).sum::<usize>(),
            exact
        );
        pending = s.matrix.plan(s.at(tick), false, None);
    }
}

#[test]
fn zero_projection_threshold_still_obeys_each_spatial_gap() {
    for (max_vertical_gap, expected_regions) in [(0, 2), (1, 1)] {
        let mut s = Fixture::new(
            256,
            128,
            Config {
                tile: 16,
                padding: 0,
                min_projection_overlap: 0.,
                max_vertical_gap,
                ..Config::default()
            },
        );
        s.paint(rect(0, 0, 16, 15), 127);
        s.paint(rect(32, 16, 16, 16), 127);
        s.sample(1, None);
        assert_eq!(s.plan(51).regions.len(), expected_regions);
    }
}

#[test]
fn startup_baseline_does_not_reset_a_parked_stream() {
    let mut s = Fixture::new(256, 128, Config::default());
    let target = rect(0, 0, 6, 20);
    s.paint(target, 128);
    s.sample(1, None);
    s.matrix.baseline_before_input();
    assert!(!s.matrix.pending_at(target));
    for n in 1..=5 {
        let tick = n * 75;
        s.matrix.begin_input();
        s.paint(target, if n % 2 == 1 { 255 } else { 128 });
        s.sample(tick, None);
        assert!(s.matrix.pending_at(target));
        assert_eq!(s.matrix.deadline(), Some(s.at(tick + 50)));
        let p = s.plan(tick + 50);
        assert!(s.matrix.commit(&p, s.at(tick + 50)));
    }
    s.paint(target, 96);
    s.sample(460, None);
    let deadline = s.matrix.deadline();
    s.matrix.baseline_before_input();
    assert!(s.matrix.pending_at(target));
    assert_eq!(s.matrix.deadline(), deadline);
}

#[test]
fn session_89_an_earlier_background_tile_cannot_release_a_pending_scroll() {
    let mut s = Fixture::new(512, 128, Config::default());
    let viewport = rect(0, 0, 24, 24);
    s.matrix.begin_input();
    s.matrix.target(Some(viewport), Activity::Scroll);
    s.paint(viewport, 120);
    s.paint(rect(400, 0, 32, 12), 42);
    s.sample(1, None);
    assert!(s.matrix.ready(s.at(51)));
    assert!(!s.matrix.response_ready(s.at(51)));
    assert_eq!(s.matrix.next_wakeup(s.at(51)), Some(s.at(81)));
    assert!(s.matrix.response_ready(s.at(81)));
}

#[test]
fn scroll_waits_for_the_viewport_after_an_early_indicator() {
    let mut s = Fixture::new(512, 128, Config::default());
    let viewport = rect(15, 16, 16, 16);
    s.matrix.begin_input();
    s.matrix.target(Some(viewport), Activity::Scroll);
    s.paint(rect(400, 0, 48, 24), 42);
    // Even changes in the same tile can span an unchanged target.
    s.paint(rect(0, 16, 4, 16), 42);
    s.paint(rect(40, 16, 4, 16), 42);
    s.sample(12, None);
    assert!(s.matrix.response_ready(s.at(100)));
    assert!(!s.matrix.scroll_ready(s.at(100), 100, None));
    s.paint(viewport, 224);
    s.sample(149, None);
    assert!(!s.matrix.scroll_ready(s.at(228), 228, Some(79)));
    // This redraw touched the previously changing tile too. Its capture
    // stability requires a full quiet period, bounded by the burst limit.
    assert_eq!(s.matrix.scroll_deadline(), Some(s.at(299)));
    assert!(!s.matrix.scroll_ready(s.at(298), 298, Some(149)));
    assert!(s.matrix.scroll_ready(s.at(299), 299, Some(150)));
    assert!(s.plan(299).settled);
}

#[test]
fn scroll_does_not_wait_on_a_separate_indicator_or_starve_during_a_burst() {
    let mut s = Fixture::new(512, 128, Config::default());
    let viewport = rect(12, 8, 24, 20);
    s.matrix.begin_input();
    s.matrix.target(Some(viewport), Activity::Scroll);
    s.paint(rect(400, 0, 48, 24), 42);
    s.sample(10, None);
    assert!(!s.matrix.scroll_ready(s.at(100), 100, None));
    s.paint(viewport, 128);
    s.sample(140, None);
    s.paint(rect(400, 0, 48, 24), 20);
    s.sample(210, None);
    assert_eq!(s.matrix.scroll_deadline(), Some(s.at(220)));
    assert!(s.matrix.scroll_ready(s.at(220), 220, Some(80)));

    for ms in (230..=290).step_by(10) {
        s.paint(viewport, (ms - 200) as u8);
        s.sample(ms, None);
        assert_eq!(s.matrix.scroll_deadline(), Some(s.at(290)));
        assert_eq!(s.matrix.scroll_ready(s.at(ms), ms, Some(0)), ms == 290);
    }
    assert!(!s.plan(290).settled);
}

#[test]
fn scroll_does_not_release_half_of_a_late_target() {
    let mut s = Fixture::new(320, 128, Config::default());
    let viewport = rect(52, 8, 24, 20);
    s.matrix.begin_input();
    s.matrix.target(Some(viewport), Activity::Scroll);
    s.paint(rect(52, 8, 12, 20), 45);
    s.sample(220, None);
    s.paint(rect(64, 8, 12, 20), 80);
    s.sample(290, None);
    assert!(s.matrix.response_ready(s.at(300)));
    assert!(!s.matrix.scroll_ready(s.at(300), 300, Some(150)));
    assert!(!s.matrix.scroll_ready(s.at(369), 369, Some(219)));
    s.paint(rect(255, 8, 4, 4), 99);
    s.sample(370, None);
    assert!(s.matrix.scroll_ready(s.at(370), 370, Some(220)));
    assert_eq!(s.plan(370).changed_pixels, viewport.area());
}

#[test]
fn a_previous_scroll_or_reverted_flash_cannot_release_the_next_one() {
    let mut s = Fixture::new(256, 128, Config::default());
    let viewport = rect(8, 8, 16, 16);
    s.paint(viewport, 100);
    s.sample(10, None);
    s.matrix.begin_input();
    s.matrix.target(Some(viewport), Activity::Scroll);
    s.paint(rect(36, 8, 8, 8), 42);
    s.sample(25, None);
    assert!(!s.matrix.scroll_ready(s.at(115), 100, None));
    s.paint(viewport, 220);
    s.sample(125, None);
    s.paint(viewport, 100);
    s.sample(140, None);
    assert!(!s.matrix.scroll_ready(s.at(240), 225, None));
    assert!(s.matrix.scroll_ready(s.at(315), 300, None));
}

#[test]
fn a_scroll_over_a_gutter_uses_a_settled_redraw_or_a_bounded_wait() {
    let mut s = Fixture::new(512, 128, Config::default());
    s.matrix.begin_input();
    s.matrix.target(Some(rect(0, 0, 24, 24)), Activity::Scroll);
    assert!(!s.matrix.scroll_ready(s.at(299), 299, None));
    assert!(s.matrix.scroll_ready(s.at(300), 300, None));
    s.paint(rect(64, 0, 448, 128), 128);
    s.sample(310, None);
    assert!(!s.matrix.scroll_ready(s.at(410), 410, Some(100)));
    assert!(s.matrix.scroll_ready(s.at(460), 460, Some(150)));
    assert!(s.matrix.scroll_ready(s.at(490), 490, Some(10)));
}

#[test]
fn a_late_worker_does_not_merge_the_plan_already_being_encoded() {
    let mut s = Fixture::new(640, 480, Config::default());
    let base = s.matrix.plan(s.at(1), true, None).unwrap();
    assert!(s.matrix.commit(&base, s.at(2)));
    let area = rect(40, 50, 12, 12);
    s.paint(area, 255);
    s.sample(10, Some(&[area]));

    // The consumer and deadline worker can wake in either order.
    let first = s.plan(80);
    assert!(!first.keyframe);
    s.matrix.prepare_regions(s.at(81));
    assert!(s.matrix.prepared_for(None));
    assert!(s.matrix.prepared.as_ref().unwrap().regions.is_none());
    // A dropped encoder may retry. The signature must not consume pixels
    // or prevent a subsequent revision from being prepared.
    drop(first);
    let retry = s.plan(82);
    assert_eq!(retry.changed_pixels, area.area());
    s.paint(area, 80);
    s.sample(90, Some(&[area]));
    s.matrix.prepare_regions(s.at(160));
    assert!(s.matrix.prepared.as_ref().unwrap().regions.is_some());
    assert!(s.matrix.commit(&retry, s.at(161)));
    let latest = s.plan(162);
    assert_eq!(latest.changed_pixels, area.area());
    assert_ne!(latest.revision, retry.revision);
}

#[test]
fn prepared_regions_are_geometry_only_and_expire_on_change_or_commit() {
    let mut s = Fixture::new(640, 480, Config::default());
    let base = s.matrix.plan(s.at(1), true, None).unwrap();
    assert!(s.matrix.commit(&base, s.at(2)));
    s.matrix.prepare_regions(s.at(3));
    assert!(s.matrix.prepared.is_none());
    let a = rect(40, 50, 12, 12);
    let b = rect(450, 240, 10, 8);
    s.paint(a, 255);
    s.sample(10, Some(&[a]));
    s.matrix.prepare_regions(s.at(80));
    assert!(s.matrix.prepared_for(None));
    assert_eq!(Arc::strong_count(&s.matrix.latest), 1);
    assert!(!s.matrix.prepared_for(Some(b)));
    s.paint(b, 255);
    s.sample(100, Some(&[b]));
    assert!(!s.matrix.prepared_for(None));
    s.matrix.prepare_regions(s.at(170));
    let p = s.plan(171);
    assert!(!p.keyframe);
    assert_eq!(p.changed_pixels, 12 * 12 + 10 * 8);
    s.matrix.prepare_regions(s.at(172));
    assert!(s.matrix.prepared.as_ref().unwrap().regions.is_none());
    assert!(s.matrix.commit(&p, s.at(173)));
    assert!(s.matrix.prepared.is_none());
    s.matrix.invalidate();
    assert!(!s.matrix.prepared_for(None));
}
