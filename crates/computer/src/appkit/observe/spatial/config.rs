use std::{ops::RangeInclusive, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Config {
    pub(crate) tile: usize,
    pub(crate) max_horizontal_gap: usize,
    pub(crate) max_vertical_gap: usize,
    pub(crate) min_projection_overlap: f32,
    pub(crate) min_density: f32,
    pub(crate) fixed_cost: u64,
    pub(crate) pixel_cost: u64,
    pub(crate) padding: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            tile: 64,
            max_horizontal_gap: 1,
            max_vertical_gap: 1,
            min_projection_overlap: 0.6,
            min_density: 0.2,
            fixed_cost: 8192,
            pixel_cost: 1,
            padding: 24,
        }
    }
}

impl Config {
    /// Read once per surface. Gaps count whole tiles. Padding and tile size
    /// use physical pixels. Cost units are relative and must be consistent.
    pub(crate) fn from_env() -> Self {
        Self::read(|key| std::env::var(key).ok())
    }

    fn read(get: impl Fn(&str) -> Option<String>) -> Self {
        // RangeInclusive also rejects NaN and infinities for the two ratios.
        fn bounded<T: FromStr + PartialOrd>(
            raw: Option<String>,
            range: RangeInclusive<T>,
            fallback: T,
        ) -> T {
            raw.and_then(|s| s.trim().parse().ok())
                .filter(|v| range.contains(v))
                .unwrap_or(fallback)
        }
        let d = Self::default();
        let tile = bounded(get("KOREI_CAPTURE_TILE_PX"), 16..=256, d.tile);
        let max_cost = u64::from(u32::MAX);
        // Bound spatial index fan-out even with a very small tile size.
        Self {
            tile,
            max_horizontal_gap: bounded(
                get("KOREI_CAPTURE_MAX_HORIZONTAL_GAP"),
                0..=8,
                d.max_horizontal_gap,
            ),
            max_vertical_gap: bounded(
                get("KOREI_CAPTURE_MAX_VERTICAL_GAP"),
                0..=8,
                d.max_vertical_gap,
            ),
            min_projection_overlap: bounded(
                get("KOREI_CAPTURE_MIN_PROJECTION_OVERLAP"),
                0.0..=1.0,
                d.min_projection_overlap,
            ),
            min_density: bounded(get("KOREI_CAPTURE_MIN_DENSITY"), 0.0..=1.0, d.min_density),
            padding: bounded(get("KOREI_CAPTURE_PADDING_PX"), 0..=4 * tile, d.padding),
            fixed_cost: bounded(get("KOREI_CAPTURE_FIXED_COST"), 0..=max_cost, d.fixed_cost),
            pixel_cost: bounded(get("KOREI_CAPTURE_PIXEL_COST"), 1..=max_cost, d.pixel_cost),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Rect;
    use super::*;

    #[test]
    fn all_knobs_accept_independent_overrides_in_physical_units() {
        let config = Config::read(|key| {
            Some(
                match key {
                    "KOREI_CAPTURE_TILE_PX" => " 32 ",
                    "KOREI_CAPTURE_MAX_HORIZONTAL_GAP" => "0",
                    "KOREI_CAPTURE_MAX_VERTICAL_GAP" => "3",
                    "KOREI_CAPTURE_MIN_PROJECTION_OVERLAP" => "0.8",
                    "KOREI_CAPTURE_MIN_DENSITY" => "0.35",
                    "KOREI_CAPTURE_PADDING_PX" => "128",
                    "KOREI_CAPTURE_FIXED_COST" => "0",
                    "KOREI_CAPTURE_PIXEL_COST" => "3",
                    _ => return None,
                }
                .to_owned(),
            )
        });
        assert_eq!(
            config,
            Config {
                tile: 32,
                max_horizontal_gap: 0,
                max_vertical_gap: 3,
                min_projection_overlap: 0.8,
                min_density: 0.35,
                padding: 128,
                fixed_cost: 0,
                pixel_cost: 3,
            }
        );
        assert_eq!(
            config.cost(Rect {
                x: 0,
                y: 0,
                width: 10,
                height: 10
            }),
            300
        );
    }

    #[test]
    fn missing_invalid_and_overflowing_fields_fall_back_independently() {
        assert_eq!(Config::read(|_| None), Config::default());
        for invalid in ["", "NaN", "-inf", "inf", "-1", "18446744073709551616"] {
            assert_eq!(Config::read(|_| Some(invalid.into())), Config::default());
        }
        let config = Config::read(|key| {
            Some(
                match key {
                    "KOREI_CAPTURE_TILE_PX" => "16",
                    "KOREI_CAPTURE_MAX_HORIZONTAL_GAP" => "9",
                    "KOREI_CAPTURE_MAX_VERTICAL_GAP" => "18446744073709551615",
                    "KOREI_CAPTURE_MIN_PROJECTION_OVERLAP" => "1.01",
                    "KOREI_CAPTURE_MIN_DENSITY" => "-0.01",
                    "KOREI_CAPTURE_PADDING_PX" => "65",
                    "KOREI_CAPTURE_FIXED_COST" => "4294967296",
                    "KOREI_CAPTURE_PIXEL_COST" => "0",
                    _ => return None,
                }
                .to_owned(),
            )
        });
        assert_eq!(
            config,
            Config {
                tile: 16,
                ..Config::default()
            }
        );
        let overflow = Config {
            pixel_cost: u64::MAX,
            ..config
        };
        assert_eq!(
            overflow.cost(Rect {
                x: 0,
                y: 0,
                width: usize::MAX,
                height: usize::MAX
            }),
            u64::MAX
        );
    }
}
