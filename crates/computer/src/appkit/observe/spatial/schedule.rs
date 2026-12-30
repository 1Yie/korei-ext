//! Monotonic per-location deadlines. Regions are deliberately short-lived
//! and can never reset the clock of a tile they absorb.
use super::Diff;
use std::time::{Duration, Instant};

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Activity {
    #[default]
    Ordinary,
    Target,
    Typing,
    Scroll,
    Panel,
    Streaming,
    Animation,
}

impl Activity {
    pub(super) fn intervals(self) -> [Duration; 3] {
        match self {
            Self::Target => [16, 16, 50],
            Self::Panel => [0, 0, 0],
            Self::Ordinary => [50, 50, 150],
            Self::Typing => [80, 100, 300],
            Self::Streaming => [150, 100, 500],
            Self::Scroll => [50, 80, 150],
            Self::Animation => [500, 200, 1000],
        }
        .map(Duration::from_millis)
    }
}

#[derive(Default)]
pub(super) struct Timing {
    since: Option<Instant>,
    last_change: Option<Instant>,
    last_emit: Option<Instant>,
    burst: u8,
    reversals: u8,
    previous: Diff,
    interval: Duration,
    periodic: u8,
    class: Activity,
}

impl Timing {
    pub(super) fn response(&mut self) {
        self.burst = 0;
        self.reversals = 0;
        self.periodic = 0;
    }

    pub(super) fn change(&mut self, now: Instant, activity: Activity, diff: Diff) {
        let elapsed = self
            .last_change
            .map_or(Duration::MAX, |t| now.duration_since(t));
        self.last_change = Some(now);
        self.burst = if elapsed <= Duration::from_millis(180) {
            self.burst.saturating_add(1)
        } else {
            1
        };
        if elapsed > Duration::from_millis(1200) {
            self.reversals = 0;
        }
        if diff.pixels == 0 {
            self.since = None;
            self.reversals = self.reversals.saturating_add(1);
            return;
        }
        self.since.get_or_insert(now);
        // Blinking carets can be fully committed between phases. Detect
        // regular changes of the same size and strength across commits too.
        let repeating = self.previous.bounds == diff.bounds
            && self.previous.pixels == diff.pixels
            && (self.previous.score - diff.score).abs() < 0.03
            && elapsed <= Duration::from_millis(1200)
            && elapsed.abs_diff(self.interval) <= Duration::from_millis(40);
        self.periodic = if repeating {
            self.periodic.saturating_add(1)
        } else {
            0
        };
        self.previous = diff;
        self.interval = elapsed;
        self.class = match activity {
            Activity::Ordinary if self.reversals >= 2 || self.periodic >= 2 => Activity::Animation,
            Activity::Ordinary if self.burst >= 5 => {
                if diff.pixels * 2 < diff.bounds.area() && diff.score > 0.1 {
                    Activity::Streaming
                } else {
                    Activity::Animation
                }
            }
            other => other,
        };
    }

    // An emission deadline can be reached by urgency or maximum latency.
    // Neither proves motion stopped. Keep the longer quiet check for bursts,
    // reversals and panels, but honor a single response's own stable window.
    pub(super) fn settled(&self, at: Instant, quiet: Duration) -> bool {
        let Some(last) = self.last_change else {
            return true;
        };
        let stable = self.class.intervals()[1];
        let repeated = self.burst > 1 || self.reversals > 0 || self.class == Activity::Panel;
        at.saturating_duration_since(last) >= if repeated { stable.max(quiet) } else { stable }
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        let [interval, stable, limit] = self.class.intervals();
        let settled = self.last_change? + stable;
        let allowed = self
            .last_emit
            .map_or(settled, |last| settled.max(last + interval));
        Some(allowed.min(self.since? + limit))
    }

    pub(super) fn committed(&mut self, now: Instant, pending: bool) {
        self.last_emit = Some(now);
        if pending {
            // A→B→A while B was being encoded becomes B→A on delivery.
            self.since = self.since.or(self.last_change);
        } else {
            self.since = None;
        }
    }
}
