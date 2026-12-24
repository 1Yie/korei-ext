//! File-write commits — the side effect a patch tool stages and the engine
//! applies only after the permission decision.
//!
//! The kernel knows nothing about files: a staged tool returns an
//! [`agent_tool::Commit`], and this module is where "write these bytes to this
//! path, refuse if the file moved since the preview, tell the host what
//! changed" lives. The host learns about each applied change through
//! [`WriteObserver`], installed on the context's extension slots — that is how
//! undo tracking hears about writes without the engine carrying a tracker.

use std::path::PathBuf;
use std::sync::Arc;

use agent_capabilities::{WorkspaceCtx, WorkspaceWrite};
use agent_tool::Commit;

/// What to do with `path` when the commit applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOp {
    /// Create or overwrite `path` with the staged content.
    Write,
    /// Remove `path` (`*** Delete File`).
    Delete,
}

/// One staged file effect.
pub struct FileWrite<C> {
    pub target: WorkspaceWrite<C>,
    /// The full new content (ignored for `Delete`).
    pub content: Vec<u8>,
    pub op: WriteOp,
    /// Create parent directories first (`*** Add File` to a nested path).
    pub auto_mkdir: bool,
}

impl<C: WorkspaceCtx> FileWrite<C> {
    /// The common overwrite case.
    pub fn write(target: WorkspaceWrite<C>, content: Vec<u8>) -> Self {
        Self {
            target,
            content,
            op: WriteOp::Write,
            auto_mkdir: false,
        }
    }
}

/// Install point: a host stores `Arc<dyn WriteObserver>` wrapped in this on
/// the context's extension slots; the file tools read it back.
pub struct WriteObserverSlot(pub Arc<dyn WriteObserver>);

/// Told about every file change a commit actually applied. A host that tracks
/// writes for undo implements this and installs it on the tool context;
/// without one, writes still land, just unobserved.
pub trait WriteObserver: Send + Sync {
    /// `old` is the file's bytes before the write (`None` = it did not exist);
    /// `new` is empty for a delete.
    fn on_write(&self, path: PathBuf, old: Option<Vec<u8>>, new: Vec<u8>);
}

/// Build the [`Commit`] for a set of staged writes.
///
/// All-or-nothing on the pre-image: the preview was computed against each file
/// as it was *then*, so `verify` re-reads every path and abandons the whole
/// commit if any moved while the approval card was open. Later I/O failures
/// trigger best-effort recovery; this is not a crash-atomic transaction.
pub fn commit_writes<C: WorkspaceCtx>(
    mut writes: Vec<FileWrite<C>>,
    observer: Option<Arc<dyn WriteObserver>>,
) -> Option<Commit> {
    if writes.is_empty() {
        return None;
    }
    // A move is staged as delete + create. Never delete before writing the copy.
    writes.sort_by_key(|w| w.op == WriteOp::Delete);
    let writes = Arc::new(writes);
    let checking = writes.clone();
    let verify = move || verify_writes(&checking);
    let apply = async move {
        tokio::task::spawn_blocking(move || {
            verify_writes(&writes)?;
            for (index,w) in writes.iter().enumerate() {
                if let Err(e) = w.target.apply(w.after(), w.auto_mkdir) {
                    let mut error = format!("write failed for {}: {e}; check failing path for partial changes; {} unattempted", w.target.path().display(), writes.len()-index-1);
                    let mut keep_copies = false;
                    for done in writes[..index].iter().rev() {
                        let path = done.target.path().display();
                        if keep_copies && done.target.before().is_none() {
                            error.push_str(&format!("; retained copy {path}"));
                            done.report(observer.as_deref());
                            continue;
                        }
                        match done.target.restore_if_unchanged(done.after()) {
                            Ok(()) => error.push_str(&format!("; restored {path}")),
                            Err(reason) => {
                                keep_copies = true;
                                error.push_str(&format!("; rollback failed for {path}: {reason}"));
                            }
                        }
                    }
                    return Err(error);
                }
            }
            for w in writes.iter() { w.report(observer.as_deref()); }
            Ok(())
        })
        .await
        .map_err(|e| format!("file commit task: {e}"))?
    };
    Some(Commit::new(apply).verified(verify))
}

impl<C: WorkspaceCtx> FileWrite<C> {
    fn after(&self) -> Option<&[u8]> {
        (self.op == WriteOp::Write).then_some(self.content.as_slice())
    }

    fn report(&self, observer: Option<&dyn WriteObserver>) {
        if let Some(observer) = observer {
            observer.on_write(
                self.target.path().to_path_buf(),
                self.target.before().map(<[u8]>::to_vec),
                self.after().unwrap_or_default().to_vec(),
            );
        }
    }
}

fn verify_writes<C: WorkspaceCtx>(writes: &[FileWrite<C>]) -> Result<(), String> {
    for write in writes {
        write.target.verify().map_err(|e| format!(
            "{} changed after the preview was generated; nothing was written — re-read the file and retry: {e}",
            write.target.path().display()
        ))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Ctx(agent_tool::Extensions);
    impl agent_tool::ToolContext for Ctx {
        fn extensions(&self) -> &agent_tool::Extensions {
            &self.0
        }
        fn extensions_mut(&mut self) -> &mut agent_tool::Extensions {
            &mut self.0
        }
    }
    fn target(path: &std::path::Path) -> WorkspaceWrite<Ctx> {
        let mut root = path.parent().unwrap();
        while !root.exists() {
            root = root.parent().unwrap();
        }
        Arc::new(Ctx::default().with_workspace(root))
            .workspace_io()
            .unwrap()
            .stage_write(path)
            .unwrap()
    }

    #[derive(Default)]
    struct Seen(Mutex<Vec<(PathBuf, Option<Vec<u8>>, Vec<u8>)>>);
    impl WriteObserver for Seen {
        fn on_write(&self, path: PathBuf, old: Option<Vec<u8>>, new: Vec<u8>) {
            self.0.lock().unwrap().push((path, old, new));
        }
    }

    /// Applying writes the files and tells the observer each pre-image / new
    /// content — that is the whole undo contract.
    #[tokio::test]
    async fn apply_writes_and_reports_each_change() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let a = root.join("a.txt");
        let b = root.join("sub/b.txt");
        std::fs::write(&a, "old").unwrap();
        let seen = Arc::new(Seen::default());
        let obs: Arc<dyn WriteObserver> = seen.clone();
        let commit = commit_writes(
            vec![
                FileWrite::write(target(&a), b"new".to_vec()),
                FileWrite {
                    target: target(&b),
                    content: b"fresh".to_vec(),
                    op: WriteOp::Write,
                    auto_mkdir: true,
                },
            ],
            Some(obs),
        )
        .unwrap();
        (commit.verify)().unwrap();
        commit.apply.await.unwrap();
        assert_eq!(std::fs::read_to_string(&a).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "fresh");
        let got = seen.0.lock().unwrap();
        assert_eq!(got[0], (a, Some(b"old".to_vec()), b"new".to_vec()));
        assert_eq!(got[1], (b, None, b"fresh".to_vec()));
    }

    #[tokio::test]
    async fn failed_destination_restores_edits_and_keeps_move_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let src = root.join("src");
        let edit = root.join("edit");
        let copy = root.join("copy");
        std::fs::write(&src, "src").unwrap();
        std::fs::write(&edit, "old").unwrap();
        let seen = Arc::new(Seen::default());
        let commit = commit_writes(
            vec![
                FileWrite {
                    target: target(&src),
                    content: vec![],
                    op: WriteOp::Delete,
                    auto_mkdir: false,
                },
                FileWrite::write(target(&edit), b"changed".to_vec()),
                FileWrite::write(target(&copy), b"new".to_vec()),
                FileWrite::write(target(&root.join("missing/dest")), b"src".to_vec()),
            ],
            Some(seen.clone()),
        )
        .unwrap();
        (commit.verify)().unwrap();
        let err = commit.apply.await.unwrap_err();
        assert!(
            err.contains("1 unattempted") && err.contains("restored"),
            "{err}"
        );
        assert_eq!(std::fs::read(&src).unwrap(), b"src");
        assert_eq!(std::fs::read(&edit).unwrap(), b"old");
        assert!(!copy.exists());
        assert!(seen.0.lock().unwrap().is_empty());
    }

    #[test]
    fn rollback_preserves_intervening_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().canonicalize().unwrap().join("edit");
        let staged = target(&path);
        staged.apply(Some(b"ours"), false).unwrap();
        std::fs::write(&path, b"user").unwrap();
        assert!(staged.restore_if_unchanged(Some(b"ours")).is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"user");
    }

    /// K1: the preview was computed against the files as they were. If one moved
    /// while the approval card was open, the WHOLE commit is refused and nothing
    /// is written — a multi-file patch is never left half-applied.
    #[tokio::test]
    async fn verify_refuses_when_a_file_moved_after_the_preview() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let a = root.join("a.txt");
        let b = root.join("b.txt");
        std::fs::write(&a, "a0").unwrap();
        std::fs::write(&b, "b0").unwrap();
        let commit = commit_writes(
            vec![
                FileWrite::write(target(&a), b"a1".to_vec()),
                FileWrite::write(target(&b), b"b1".to_vec()),
            ],
            None,
        )
        .unwrap();
        // The user edits b while the card is open.
        std::fs::write(&b, "user edit").unwrap();
        let err = (commit.verify)().unwrap_err();
        assert!(
            err.contains("b.txt") && err.contains("nothing was written"),
            "{err}"
        );
        assert_eq!(
            std::fs::read_to_string(&a).unwrap(),
            "a0",
            "a must stay untouched"
        );
    }

    #[tokio::test]
    async fn delete_removes_the_file_and_reports_an_empty_new() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().canonicalize().unwrap().join("a.txt");
        std::fs::write(&a, "gone").unwrap();
        let seen = Arc::new(Seen::default());
        let obs: Arc<dyn WriteObserver> = seen.clone();
        let commit = commit_writes(
            vec![FileWrite {
                target: target(&a),
                content: b"ignored for delete".to_vec(),
                op: WriteOp::Delete,
                auto_mkdir: false,
            }],
            Some(obs),
        )
        .unwrap();
        commit.apply.await.unwrap();
        assert!(!a.exists());
        assert_eq!(
            seen.0.lock().unwrap()[0],
            (a, Some(b"gone".to_vec()), Vec::new())
        );
    }

    #[test]
    fn no_writes_means_no_commit() {
        assert!(commit_writes::<Ctx>(Vec::new(), None).is_none());
    }
}
