//! libei regions use compositor coordinates. A screenshot can be in physical
//! or logical pixels. Do not guess when those spaces cannot be reconciled.
use crate::traits::Capture;
use anyhow::{ensure, Result};

#[derive(Clone, Copy)]
pub(crate) struct Region {
    pub origin: [u32; 2],
    pub size: [u32; 2],
    pub scale: f32,
}
impl Region {
    pub(crate) fn contains(self, at: [i32; 2]) -> bool {
        (0..2).all(|i| {
            (at[i] as i64 - i64::from(self.origin[i])) >= 0
                && (at[i] as i64 - i64::from(self.origin[i])) < i64::from(self.size[i])
        })
    }
}

pub(crate) fn target(
    regions: &[Region],
    cap: Option<Capture>,
    point: [i32; 2],
) -> Result<[i32; 2]> {
    let valid = |p| regions.iter().filter(|r| r.contains(p)).count() == 1;
    let Some(cap) = cap else {
        ensure!(valid(point), "point not covered by a unique input region");
        return Ok(point);
    };
    ensure!(
        (0..2).all(|i| point[i] >= 0 && (point[i] as u32) < cap.image[i]),
        "point outside screenshot"
    );
    let first = regions
        .first()
        .ok_or_else(|| anyhow::anyhow!("no input region"))?;
    let mut origin = first.origin;
    let mut end = [0; 2];
    for r in regions {
        ensure!(
            r.scale.is_finite() && r.scale > 0. && r.scale == first.scale,
            "mixed monitor scales; cannot verify input coordinates"
        );
        for i in 0..2 {
            origin[i] = origin[i].min(r.origin[i]);
            end[i] = end[i].max(r.origin[i].saturating_add(r.size[i]));
        }
    }
    let extent = [end[0] - origin[0], end[1] - origin[1]];
    ensure!(
        !extent.contains(&0) && !cap.display.contains(&0),
        "invalid desktop size"
    );
    ensure!(
        extent == cap.display
            || (0..2).all(
                |i| (extent[i] as f64 * f64::from(first.scale) - cap.display[i] as f64).abs()
                    <= 1.0
            ),
        "screenshot and monitor geometry disagree; refusing pointer input"
    );
    let pos = cap.map_to_display(point);
    let mapped = std::array::from_fn(|i| {
        (i64::from(origin[i])
            + i64::from(pos[i]) * i64::from(extent[i]) / i64::from(cap.display[i])) as i32
    });
    ensure!(
        valid(mapped),
        "point lies in a gap or overlap between monitors"
    );
    Ok(mapped)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn honors_offsets_and_scaling_and_rejects_gaps() {
        let a = Region {
            origin: [20, 0],
            size: [100, 100],
            scale: 1.25,
        };
        let b = Region {
            origin: [140, 0],
            ..a
        };
        let cap = Some(Capture {
            display: [275, 125],
            image: [275, 125],
        });
        assert_eq!(target(&[a, b], cap, [200, 50]).unwrap(), [180, 40]);
        assert!(target(&[a, b], cap, [130, 0]).is_err());
        assert!(target(&[a, b], cap, [275, 0]).is_err());
        assert!(target(&[a], cap, [100, 0]).is_err());
        assert!(target(&[a, Region { scale: 2., ..b }], cap, [200, 0]).is_err());
        assert!(target(&[a], None, [0, 0]).is_err());
    }
}
