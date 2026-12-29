//! A session owns a single comparison record. Never retain AX text in this
//! cache. Reuse a local answer only under complete, live event coverage.
use super::*;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::{Duration, Instant};

// AX notifications are advisory even when registration succeeded. Bound
// reuse from the actual read; repeated hits never extend this deadline.
const TREE_REUSE: Duration = Duration::from_secs(2);
type TreeStamp = (u64, u64, u64); // visual revision, AX revision, observer

#[derive(Default)]
pub(super) struct Queries {
    binding: u64,
    query: u64,
    result: u64,
    stamp: Option<(u64, u64, bool)>,
    focused: bool,
    tree: Option<(Instant, TreeStamp)>,
    repetitions: u32,
}

fn digest(value: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    value.hash(&mut h);
    h.finish()
}

impl Queries {
    fn matches(&self, id: u64, query: u64, stamp: Option<(u64, u64, bool)>) -> bool {
        self.binding == id && id != 0 && self.query == query && self.stamp == stamp
    }

    fn reuse(&mut self, id: u64, query: u64, stamp: Option<(u64, u64, bool)>, force: bool) -> bool {
        if !force && self.focused && stamp.is_some_and(|s| s.2) && self.matches(id, query, stamp) {
            self.repetitions = self.repetitions.saturating_add(1);
            true
        } else {
            false
        }
    }

    fn record(&mut self, previous: u64, mut fresh: Self, force: bool) -> bool {
        let duplicate = !force
            && self.matches(previous, fresh.query, fresh.stamp)
            && self.result == fresh.result;
        if duplicate {
            fresh.repetitions = self.repetitions.saturating_add(1);
        }
        *self = fresh;
        duplicate
    }

    fn reusable_tree(
        &self,
        b: &Binding,
        query: u64,
        stamp: Option<TreeStamp>,
        force: bool,
    ) -> bool {
        !force
            && b.id != 0
            && self.binding == b.id
            && self.query == query
            && b.window.id.is_some()
            && !b.truncated
            && !b.elements.is_empty()
            && self
                .tree
                .is_some_and(|(at, observed)| at.elapsed() < TREE_REUSE && stamp == Some(observed))
    }

    fn unchanged_tree(
        &mut self,
        b: &Binding,
        query: u64,
        stamp: Option<TreeStamp>,
        force: bool,
    ) -> Option<UiSnapshot> {
        if !self.reusable_tree(b, query, stamp, force) {
            return None;
        }
        self.repetitions = self.repetitions.saturating_add(1);
        // The repeated=true response carries only the existing snapshot ID.
        Some(UiSnapshot {
            snapshot_id: b.id,
            nodes: vec![],
            truncated: false,
            notes: vec![],
        })
    }
}

impl Native {
    fn stamp(&self, b: &Binding) -> Option<(u64, u64, bool)> {
        self.1.stamp(b.pid, &b.window)
    }

    pub(super) async fn local(
        &self,
        app: &str,
        id: u64,
        at: [i32; 2],
        force: bool,
    ) -> Result<Option<UiNode>> {
        let (pid, window, point) = {
            let slot = self.0.lock().unwrap();
            let b = slot.get(app, id).ok_or_else(stale)?;
            let point = b.point(Location::Pixel(at)).ok_or_else(stale)?;
            (b.pid, b.window.clone(), point)
        };
        let query = digest((app, id, at));
        let window = tokio::task::spawn_blocking(move || {
            crate::appkit::sheet::check_unblocked(pid, window.id)?;
            let windows = crate::appkit::sheet::stack(pid);
            anyhow::ensure!(
                windows.iter().find(|w| w.frame.contains(point)) == Some(&window),
                "stale_target: window changed or point is covered"
            );
            Ok::<_, anyhow::Error>(window)
        })
        .await??;
        let (stamp, mut previous) = {
            // An action can consume the single-use ID while the window is
            // checked. Hold the binding through the cache-hit decision.
            let slot = self.0.lock().unwrap();
            let b = slot.get(app, id).ok_or_else(stale)?;
            let stamp = self.stamp(b);
            let mut cache = self.2.lock().unwrap();
            if cache.reuse(id, query, stamp, force) {
                return Ok(None);
            }
            // A failed or cancelled refresh must not leave the old result
            // eligible for the fast path on the next request.
            (stamp, std::mem::take(&mut *cache))
        };
        let node =
            tokio::task::spawn_blocking(move || crate::appkit::hit::inspect(pid, &window, point))
                .await??;
        let slot = self.0.lock().unwrap();
        let b = slot.get(app, id).ok_or_else(stale)?;
        let after = self.stamp(b);
        let focused = stamp == after
            && node.states.contains(&"focused")
            && b.visual_focus.is_some_and(|f| {
                f.role == node.role && f.bounds.is_some_and(|r| r.contains(point))
            });
        let duplicate = previous.record(
            id,
            Queries {
                binding: id,
                query,
                result: digest(&node),
                stamp: after,
                focused,
                tree: None,
                repetitions: 0,
            },
            force || stamp != after,
        );
        *self.2.lock().unwrap() = previous;
        Ok((!duplicate).then_some(node))
    }

    pub(super) async fn tree_query(
        &self,
        app: &str,
        window: Option<u64>,
        name: Option<&str>,
        role: Option<&str>,
        force: bool,
    ) -> Result<(UiSnapshot, bool)> {
        let query_for = |b: &Binding| digest((app, b.pid, b.window.id, window, name, role));
        let (previous, mut cache, before, candidate) = {
            let slot = self.0.lock().unwrap();
            let previous = slot.tree.as_ref().map_or(0, |b| b.id);
            // A cancelled or failed refresh must not leave a reusable record.
            let cache = std::mem::take(&mut *self.2.lock().unwrap());
            let target = slot
                .tree
                .as_ref()
                .or(slot.image.as_ref())
                .filter(|b| b.name == app && (window.is_none() || window == b.window.id));
            let stamp = target.and_then(|b| self.1.tree_stamp(b.pid, &b.window));
            let candidate = target
                .filter(|b| b.id == previous && cache.reusable_tree(b, query_for(b), stamp, force))
                .map(|b| (b.pid, b.window.clone()));
            (previous, cache, stamp, candidate)
        };
        if let Some((pid, expected)) = candidate {
            let current = tokio::task::spawn_blocking(move || {
                use crate::appkit::{hit, sheet};
                let live = sheet::stack(pid);
                // Implicit window selection follows focus and covering panels.
                let selected = if window.is_some() {
                    live.iter().find(|w| w.id == expected.id)
                } else if hit::focused_window_id(pid) == expected.id {
                    live.first()
                } else {
                    None
                };
                selected.is_some_and(|w| w.id == expected.id && w.frame == expected.frame)
                    && sheet::check_unblocked(pid, expected.id).is_ok()
            })
            .await?;
            if current {
                // Input consumes both bindings. Recheck the token and both
                // revisions after the OS call before returning the original ID.
                let slot = self.0.lock().unwrap();
                if let Some(b) = slot.get(app, previous) {
                    let stamp = self.1.tree_stamp(b.pid, &b.window);
                    if let Some(tree) = cache.unchanged_tree(b, query_for(b), stamp, force) {
                        *self.2.lock().unwrap() = cache;
                        return Ok((tree, true));
                    }
                }
            }
        }
        let tree = self.snapshot_window(app, window).await?;
        let slot = self.0.lock().unwrap();
        let b = slot.get(app, tree.snapshot_id).ok_or_else(stale)?;
        let after = self.1.tree_stamp(b.pid, &b.window);
        let result = digest((&tree.nodes, tree.truncated, &tree.notes));
        let duplicate = cache.record(
            previous,
            Queries {
                binding: b.id,
                query: query_for(b),
                result,
                stamp: after
                    .map(|(visual, ax, _)| (visual, ax, true))
                    .or_else(|| self.stamp(b)),
                tree: after
                    .filter(|_| before == after)
                    .map(|s| (Instant::now(), s)),
                ..Default::default()
            },
            force || before != after,
        );
        *self.2.lock().unwrap() = cache;
        Ok((tree, duplicate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_tree_keeps_the_live_id_only_under_short_uninterrupted_coverage() {
        let (_, mut b) = targeting_tests::fixture(false, false);
        let stamp = (3, 7, 9);
        let at = Instant::now();
        let mut cache = Queries {
            binding: b.id,
            query: 12,
            tree: Some((at, stamp)),
            ..Default::default()
        };
        let tree = cache.unchanged_tree(&b, 12, Some(stamp), false).unwrap();
        assert_eq!(tree.snapshot_id, b.id);
        assert!(tree.nodes.is_empty());
        assert_eq!(cache.repetitions, 1);
        assert_eq!(cache.tree, Some((at, stamp)));
        for (query, current, force) in [
            (13, Some(stamp), false),
            (12, Some(stamp), true),
            (12, None, false),
            (12, Some((4, 7, 9)), false),
            (12, Some((3, 8, 9)), false),
            (12, Some((3, 7, 10)), false),
        ] {
            assert!(cache.unchanged_tree(&b, query, current, force).is_none());
        }
        b.truncated = true;
        assert!(cache.unchanged_tree(&b, 12, Some(stamp), false).is_none());
        b.truncated = false;
        b.id += 1;
        assert!(cache.unchanged_tree(&b, 12, Some(stamp), false).is_none());
        b.id -= 1;
        cache.tree = Some((at - TREE_REUSE, stamp));
        assert!(cache.unchanged_tree(&b, 12, Some(stamp), false).is_none());
        assert_eq!(cache.repetitions, 1);
    }

    #[test]
    fn repeat_requires_matching_arguments_binding_revisions_and_coverage() {
        let mut cache = Queries::default();
        let fresh = || Queries {
            binding: 4,
            query: 8,
            result: 1,
            stamp: Some((7, 9, true)),
            focused: true,
            tree: None,
            repetitions: 0,
        };
        assert!(!cache.record(0, fresh(), false));
        let stamp = fresh().stamp;
        assert!(cache.reuse(4, 8, stamp, false));
        for (id, q, s, force) in [
            (5, 8, stamp, false),
            (4, 7, stamp, false),
            (4, 8, None, false),
            (4, 8, Some((8, 9, true)), false),
            (4, 8, Some((7, 10, true)), false),
            (4, 8, Some((7, 9, false)), false),
            (4, 8, stamp, true),
        ] {
            assert!(!cache.reuse(id, q, s, force));
        }
        assert!(!cache.record(
            4,
            Queries {
                result: 2,
                ..fresh()
            },
            false
        ));
        assert!(!cache.record(4, fresh(), true));
        assert!(cache.record(4, fresh(), false));
        assert!(!cache.record(0, fresh(), false));
        cache.focused = false;
        assert!(!cache.reuse(4, 8, stamp, false));
    }
}
