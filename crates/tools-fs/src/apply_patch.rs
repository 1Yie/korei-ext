//! `apply_patch` — structured multi-file patch.
//!
//! The patch is the general-purpose file-edit primitive: `*** Add File` /
//! `*** Delete File` / `*** Update File` (with `*** Move to`) compose into
//! one transaction — the model expresses a whole workspace change in a
//! single call, and the engine shows the full diff on the approval card
//! before committing via `PendingWrite`. Deleted lines must match exactly;
//! unchanged context may differ only in trailing spaces or tabs.
//! Grammar (tolerant subset of the codex format):
//!
//! ```text
//! *** Begin Patch
//! *** Add File: path/to/new.rs
//! +line one
//! *** Delete File: path/old.rs
//! *** Update File: path/existing.rs
//! @@ optional context marker text
//!  context line to keep
//! -line to remove
//! +line to add
//! *** End Patch
//! ```

use std::sync::Arc;

use futures::FutureExt;
use serde::Deserialize;
use similar::TextDiff;

use agent_capabilities::WorkspaceCtx;
use agent_tool::{schema_for, Args, ToolError, ToolResult, ToolSpec};

use crate::commit::{commit_writes, FileWrite, WriteObserverSlot, WriteOp};

#[derive(Debug, serde::Serialize, Deserialize, schemars::JsonSchema)]
struct ApplyPatchArgs {
    /// The full patch text, `*** Begin Patch` … `*** End Patch`, containing
    /// one or more `*** Add File` / `*** Delete File` / `*** Update File`
    /// sections.
    patch: String,
}

/// Patches above this are refused — an unbounded arg is a memory footgun
/// the model shouldn't control.
const MAX_PATCH_BYTES: usize = 2 * 1024 * 1024;

fn review_patch(patch: &str, sensitive_path: impl Fn(&str) -> bool) -> agent_tool::Review {
    use agent_tool::CallRisk;
    let mut review = agent_tool::Review::default();
    if patch.len() > MAX_PATCH_BYTES {
        return review;
    }
    let Ok(ops) = parse_patch(patch) else {
        return review;
    };
    let mut destructive = 0;
    let mut sensitive = false;
    let mut bulk = ops.len() >= 10;
    for op in &ops {
        let path = match op {
            FileOp::Delete { path } => {
                destructive += 1;
                path
            }
            FileOp::Update {
                path,
                move_to,
                hunks,
            } => {
                if let Some(dest) = move_to {
                    destructive += 1;
                    sensitive |= sensitive_path(dest);
                }
                if hunks
                    .iter()
                    .flat_map(|h| &h.lines)
                    .filter(|l| l.starts_with('-'))
                    .take(100)
                    .count()
                    >= 100
                {
                    bulk = true;
                }
                path
            }
            FileOp::Add { path, .. } => path,
        };
        sensitive |= sensitive_path(path);
    }
    if sensitive || destructive > 0 || bulk {
        review.risk = if sensitive || destructive > 1 {
            CallRisk::Critical
        } else {
            CallRisk::RequiresApproval
        };
        review.action = Some(
            if sensitive {
                "sensitive_edit"
            } else if destructive > 0 {
                "destructive_edit"
            } else {
                "bulk_edit"
            }
            .into(),
        );
    }
    review
}

pub fn spec<C: WorkspaceCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "apply_patch",
        schema: schema_for::<ApplyPatchArgs>(
            "Apply a structured patch to one or more workspace files.\n\
             Use `*** Update File` with unified hunks for precise contextual\n\
             edits, or `*** Add File` / `*** Delete File` / `*** Move to`\n\
             for structural file changes. Multiple file operations can be\n\
             composed in one patch. Prefer this when the edit is naturally\n\
             expressed as a patch or involves multiple hunks/files.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: true,
        review: Some(Arc::new(|args, ctx: &Arc<C>| {
            review_patch(args["patch"].as_str().unwrap_or_default(), |path| {
                crate::sensitive_target(&**ctx, path)
            })
        })),
        cancel_aware: false,
        exec: std::sync::Arc::new(|args, ctx| exec(args, ctx).boxed()),
    }
}

/// One parsed file operation.
#[derive(Debug)]
enum FileOp {
    Add {
        path: String,
        content: String,
    },
    Delete {
        path: String,
    },
    Update {
        path: String,
        move_to: Option<String>,
        hunks: Vec<Hunk>,
    },
}

/// In-memory per-path state for the patch pipeline — `original` is the
/// disk content at first touch (None = absent), `current` the running
/// result (None = deleted).
struct FileState<C> {
    target: agent_capabilities::WorkspaceWrite<C>,
    original: Option<String>,
    current: Option<String>,
}

/// One `@@` hunk inside an `*** Update File` section: the leading-char
/// lines (` ` context, `-` remove, `+` add). `context` is the `@@ …`
/// locator text — codex uses it to disambiguate a `before` pattern that
/// matches several spots; `eof` marks a `*** End of File` append hunk.
#[derive(Debug)]
struct Hunk {
    context: Option<String>,
    lines: Vec<String>,
    eof: bool,
}

impl Hunk {
    fn new(context: Option<String>) -> Self {
        Self {
            context,
            lines: Vec::new(),
            eof: false,
        }
    }
    fn implicit(line: String) -> Self {
        Self {
            context: None,
            lines: vec![line],
            eof: false,
        }
    }
}

async fn exec<C: WorkspaceCtx>(args: Args, ctx: Arc<C>) -> Result<ToolResult, ToolError> {
    let parsed: ApplyPatchArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::Args(format!("apply_patch args: {e}")))?;
    if parsed.patch.len() > MAX_PATCH_BYTES {
        return Err(ToolError::Args(format!(
            "patch exceeds {MAX_PATCH_BYTES} bytes — split it into smaller patches"
        )));
    }

    let ops = parse_patch(&parsed.patch)?;
    if ops.is_empty() {
        return Err(ToolError::Args(
            "patch contained no file operations — expected `*** Add File:` / \
             `*** Delete File:` / `*** Update File:` sections"
                .into(),
        ));
    }

    // Virtual-fs pipeline: ops run against an in-memory view so repeated
    // ops on one path compose (Update → Update → Move) instead of each
    // reading stale disk content and last-write-wins losing earlier hunks.
    // One staged write is emitted per touched path at the end.
    let io = ctx.workspace_io()?;
    let mut state: std::collections::HashMap<std::path::PathBuf, FileState<C>> =
        std::collections::HashMap::new();
    let mut order: Vec<std::path::PathBuf> = Vec::new();
    let mut summary = String::new();

    for op in &ops {
        match op {
            FileOp::Add { path, content } => {
                let abs = io.resolve(std::path::Path::new(path), true)?;
                let st = load_state(&io, &mut state, &mut order, &abs).await?;
                if st.current.is_some() {
                    return Err(ToolError::Args(format!(
                        "Add File {path}: file already exists — use Update File                          (or Delete File first to recreate)"
                    )));
                }
                let mut content = content.clone();
                if !content.is_empty() && !content.ends_with('\n') {
                    content.push('\n');
                }
                let diff = unified_diff(st.original.as_deref().unwrap_or(""), &content);
                summary.push_str(&format!("added {path}\n\n{diff}\n"));
                st.current = Some(content);
            }
            FileOp::Delete { path } => {
                let abs = io.resolve(std::path::Path::new(path), true)?;
                let st = load_state(&io, &mut state, &mut order, &abs).await?;
                let old = st.current.clone().ok_or_else(|| {
                    ToolError::Failed(format!("Delete File {path}: does not exist"))
                })?;
                summary.push_str(&format!("deleted {path}\n\n{}\n", unified_diff(&old, "")));
                st.current = None;
            }
            FileOp::Update {
                path,
                move_to,
                hunks,
            } => {
                if hunks.is_empty() {
                    return Err(ToolError::Args(format!(
                        "Update File {path}: no `@@` hunks — each update needs                          at least one context/remove/add section"
                    )));
                }
                let abs = io.resolve(std::path::Path::new(path), true)?;
                let old = {
                    let st = load_state(&io, &mut state, &mut order, &abs).await?;
                    st.current.clone().ok_or_else(|| {
                        ToolError::Failed(format!(
                            "Update File {path}: does not exist — use Add File"
                        ))
                    })?
                };
                let new = apply_hunks(path, &old, hunks)?;
                summary.push_str(&format!("updated {path}\n\n{}\n", unified_diff(&old, &new)));
                if let Some(dest) = move_to {
                    let dest_abs = io.resolve(std::path::Path::new(dest), true)?;
                    if dest_abs != abs {
                        {
                            let dst = load_state(&io, &mut state, &mut order, &dest_abs).await?;
                            if dst.current.is_some() {
                                return Err(ToolError::Args(format!(
                                    "Move to {dest}: destination already exists"
                                )));
                            }
                            dst.current = Some(new);
                        }
                        let src_st = state.get_mut(&abs).expect("loaded");
                        src_st.current = None;
                        summary.push_str(&format!("moved {path} → {dest}\n"));
                        continue;
                    }
                }
                state.get_mut(&abs).expect("loaded").current = Some(new);
            }
        }
    }

    // Emit one staged write per touched path, in first-touch order.
    let mut writes: Vec<FileWrite<C>> = Vec::new();
    for abs in order {
        let st = state.remove(&abs).expect("loaded");
        match (&st.original, &st.current) {
            (Some(o), Some(c)) if o != c => writes.push(FileWrite {
                target: st.target,
                content: c.clone().into_bytes(),
                op: WriteOp::Write,
                auto_mkdir: true,
            }),
            (None, Some(c)) => writes.push(FileWrite {
                target: st.target,
                content: c.clone().into_bytes(),
                op: WriteOp::Write,
                auto_mkdir: true,
            }),
            (Some(_), None) => writes.push(FileWrite {
                target: st.target,
                content: Vec::new(),
                op: WriteOp::Delete,
                auto_mkdir: false,
            }),
            _ => {} // unchanged, or never existed and still absent
        }
    }

    Ok(ToolResult {
        content: summary.trim_end().to_string(),
        ui_type: Some("diff"),
        fuzzy: false,
        commit: commit_writes(
            writes,
            ctx.service::<WriteObserverSlot>().map(|s| s.0.clone()),
        ),
        images: Vec::new(),
    })
}

/// Load a path into the virtual fs on first touch (disk → FileState).
async fn load_state<'a, C: WorkspaceCtx>(
    io: &agent_capabilities::WorkspaceIo<C>,
    state: &'a mut std::collections::HashMap<std::path::PathBuf, FileState<C>>,
    order: &mut Vec<std::path::PathBuf>,
    abs: &std::path::Path,
) -> Result<&'a mut FileState<C>, ToolError> {
    if !state.contains_key(abs) {
        // Missing vs unreadable: read_to_string maps binary bytes AND io
        // errors to the same None, which `Add File` then treats as "no
        // file" — silently clobbering an existing binary. Read raw bytes
        // first so existence is honest, then gate on UTF-8.
        let view = io.clone();
        let path = abs.to_path_buf();
        let target = tokio::task::spawn_blocking(move || view.stage_write(&path))
            .await
            .map_err(|e| ToolError::Failed(format!("patch read task: {e}")))??;
        let disk = match target.before() {
            None => None,
            Some(bytes) => Some(String::from_utf8(bytes.to_vec()).map_err(|_| {
                ToolError::Failed(format!(
                    "{}: not UTF-8 text — apply_patch edits text files only",
                    abs.display()
                ))
            })?),
        };
        state.insert(
            abs.to_path_buf(),
            FileState {
                target,
                original: disk.clone(),
                current: disk,
            },
        );
        order.push(abs.to_path_buf());
    }
    Ok(state.get_mut(abs).expect("just inserted"))
}

/// Split the patch envelope into file operations.
fn parse_patch(patch: &str) -> Result<Vec<FileOp>, ToolError> {
    let mut ops = Vec::new();
    let mut lines = patch.lines().peekable();

    // Skip to `*** Begin Patch` (tolerate a bare patch that omits the
    // envelope — the model sometimes drops the wrapper).
    let mut envelope = false;
    while let Some(l) = lines.peek() {
        if l.trim() == "*** Begin Patch" {
            lines.next();
            envelope = true;
            break;
        }
        if l.trim().starts_with("*** Add File:")
            || l.trim().starts_with("*** Delete File:")
            || l.trim().starts_with("*** Update File:")
        {
            break; // bare patch — start parsing here
        }
        lines.next();
    }

    let mut cur_path: Option<String> = None;
    let mut cur_op: Option<&'static str> = None; // "add" | "delete" | "update"
    let mut cur_move: Option<String> = None;
    let mut add_lines: Vec<String> = Vec::new();
    let mut hunks: Vec<Hunk> = Vec::new();
    let mut cur_hunk: Option<Hunk> = None;
    let mut saw_end = false;

    // Flush the in-progress op into `ops`.
    macro_rules! flush {
        () => {
            if let Some(h) = cur_hunk.take() {
                hunks.push(h);
            }
            match cur_op.take() {
                Some("add") => {
                    if let Some(p) = cur_path.take() {
                        ops.push(FileOp::Add {
                            path: p,
                            content: add_lines.join("\n"),
                        });
                    }
                }
                Some("delete") => {
                    if let Some(p) = cur_path.take() {
                        ops.push(FileOp::Delete { path: p });
                    }
                }
                Some("update") => {
                    if let Some(p) = cur_path.take() {
                        ops.push(FileOp::Update {
                            path: p,
                            move_to: cur_move.take(),
                            hunks: std::mem::take(&mut hunks),
                        });
                    }
                }
                _ => {}
            }
            add_lines.clear();
            hunks.clear();
            // cur_move self-clears via take() in the Update arm — and it can
            // only be set under an Update op, so nothing leaks across ops.
        };
    }

    while let Some(raw) = lines.next() {
        // A single space is a blank context line, not disposable whitespace.
        let l = if raw.starts_with("*** ") {
            raw.trim_end()
        } else {
            raw
        };
        if l == "*** End Patch" {
            saw_end = true;
            break;
        }
        if let Some(rest) = l.strip_prefix("*** ") {
            // `*** End of File` marks the CURRENT hunk as an EOF append —
            // it does NOT flush the in-progress file op (no path of its
            // own), unlike Add/Delete/Update which each start a fresh op.
            if rest.starts_with("End of File") {
                if let Some(h) = cur_hunk.as_mut() {
                    h.eof = true;
                } else {
                    cur_hunk = Some(Hunk {
                        context: None,
                        lines: Vec::new(),
                        eof: true,
                    });
                }
                continue;
            }
            if let Some(p) = rest.strip_prefix("Move to:") {
                // `*** Move to:` continues the CURRENT Update op — it is
                // not a new file op, so no flush. Without a preceding
                // `*** Update File:` it is meaningless.
                if cur_op != Some("update") {
                    return Err(ToolError::Args(
                        "`*** Move to:` must follow `*** Update File:`".into(),
                    ));
                }
                if cur_move.is_some() {
                    return Err(ToolError::Args(
                        "duplicate `*** Move to:` in one Update File section".into(),
                    ));
                }
                cur_move = Some(p.trim().to_string());
                continue;
            }
            flush!();
            if let Some(p) = rest.strip_prefix("Add File:") {
                cur_op = Some("add");
                cur_path = Some(p.trim().to_string());
            } else if let Some(p) = rest.strip_prefix("Delete File:") {
                cur_op = Some("delete");
                cur_path = Some(p.trim().to_string());
            } else if let Some(p) = rest.strip_prefix("Update File:") {
                cur_op = Some("update");
                cur_path = Some(p.trim().to_string());
            }
            continue;
        }
        match cur_op {
            Some("add") => {
                // Add lines are `+`-prefixed; a bare line is tolerated too.
                add_lines.push(l.strip_prefix('+').unwrap_or(l).to_string());
            }
            Some("update") => {
                if let Some(marker) = l.strip_prefix("@@") {
                    if let Some(h) = cur_hunk.take() {
                        hunks.push(h);
                    }
                    // A marker scopes matching to a unique line and its following text.
                    let marker = marker.trim();
                    cur_hunk = Some(Hunk::new((!marker.is_empty()).then(|| marker.to_string())));
                } else if l.is_empty() {
                    // Accept a stripped context prefix inside a hunk, not separators.
                    if let Some(h) = cur_hunk.as_mut() {
                        if lines
                            .peek()
                            .is_some_and(|s| !s.starts_with("@@") && !s.starts_with("*** "))
                        {
                            h.lines.push(" ".into());
                        }
                    }
                } else if l.starts_with(' ') || l.starts_with('-') || l.starts_with('+') {
                    if let Some(h) = cur_hunk.as_mut() {
                        h.lines.push(l.to_string());
                    } else {
                        // No `@@` header — start an implicit hunk so a
                        // context-free update still parses.
                        cur_hunk = Some(Hunk::implicit(l.to_string()));
                    }
                }
            }
            _ => {} // delete carries no body; pre-op junk ignored
        }
    }
    flush!();
    // An opened envelope that never closes means the patch was truncated —
    // silently accepting it would apply half a patch.
    if envelope && !saw_end {
        return Err(ToolError::Args(
            "patch truncated — missing `*** End Patch`".into(),
        ));
    }
    Ok(ops)
}

/// Match complete lines. Only unchanged context may differ in trailing spaces;
/// never substitute a guessed deletion or rewrite the original context.
fn apply_hunks(path: &str, old: &str, hunks: &[Hunk]) -> Result<String, ToolError> {
    let mut src = old.to_owned();
    let eol = if old
        .split_inclusive('\n')
        .next()
        .is_some_and(|s| s.ends_with("\r\n"))
    {
        "\r\n"
    } else {
        "\n"
    };
    for (idx, h) in hunks.iter().enumerate() {
        let fail = |msg: String| {
            ToolError::Failed(format!("{path} hunk {}/{}: {msg}", idx + 1, hunks.len()))
        };
        if h.lines.is_empty() {
            return Err(fail("empty hunk".into()));
        }
        let lines: Vec<_> = src.split_inclusive('\n').collect();
        let before: Vec<_> = h.lines.iter().filter(|s| !s.starts_with('+')).collect();
        let mut start = 0;
        if let Some(marker) = &h.context {
            let mut hits = lines.iter().enumerate().filter(|(_, s)| s.trim() == marker);
            let hit = hits
                .next()
                .ok_or_else(|| fail(format!("marker {marker:?} not found; use a complete line")))?;
            if hits.next().is_some() {
                return Err(fail(format!(
                    "marker {marker:?} is ambiguous; use a unique line"
                )));
            }
            start = hit.0;
        }
        if before.is_empty() {
            if h.eof {
                start = lines.len();
            } else if h.context.is_some() {
                start += 1;
            } else {
                return Err(fail("only additions; include context or a marker".into()));
            }
        } else {
            let mut best = (0, start);
            let mut found = None;
            for relaxed in [false, true] {
                let mut count = 0;
                for (i, window) in lines[start..].windows(before.len()).enumerate() {
                    let pos = start + i;
                    if h.eof && pos + before.len() != lines.len() {
                        continue;
                    }
                    let matched = window
                        .iter()
                        .zip(&before)
                        .take_while(|(raw, spec)| {
                            let actual = raw
                                .strip_suffix("\r\n")
                                .or_else(|| raw.strip_suffix('\n'))
                                .unwrap_or(raw);
                            let expected = &spec[1..];
                            actual == expected
                                || (relaxed
                                    && spec.starts_with(' ')
                                    && actual.trim_end_matches([' ', '\t'])
                                        == expected.trim_end_matches([' ', '\t']))
                        })
                        .count();
                    if matched > best.0 {
                        best = (matched, pos);
                    }
                    if matched == before.len() {
                        count += 1;
                        found = Some(pos);
                    }
                }
                if count > 1 {
                    return Err(fail(format!(
                        "matched {count} locations — include a unique context line or marker"
                    )));
                }
                if found.is_some() {
                    break;
                }
            }
            start = found.ok_or_else(|| {
                let line = best.1 + best.0 + 1;
                let hint = if best.0 > 0 {
                    format!("first mismatch near line {line}")
                } else {
                    "check indentation and blank lines".into()
                };
                fail(format!(
                    "context not found — {hint}; expected {:?}; re-read the target",
                    preview(&before[best.0][1..])
                ))
            })?;
        }
        let offset: usize = lines[..start].iter().map(|s| s.len()).sum();
        let mut end = offset;
        let mut replacement = String::new();
        let mut input = lines[start..].iter();
        let mut unterminated = false;
        for op in &h.lines {
            if let Some(text) = op.strip_prefix('+') {
                if unterminated
                    || (end == offset
                        && replacement.is_empty()
                        && offset == src.len()
                        && !src.is_empty()
                        && !src.ends_with('\n'))
                {
                    replacement.push_str(eol);
                }
                replacement.push_str(text);
                replacement.push_str(eol);
                unterminated = false;
            } else {
                let original = input.next().expect("matched input line");
                end += original.len();
                if op.starts_with(' ') {
                    replacement.push_str(original);
                    unterminated = !original.ends_with('\n');
                }
            }
        }
        // Preserve a missing final terminator, except for an explicit blank line.
        let last_output = h.lines.iter().rev().find(|s| !s.starts_with('-'));
        if end == src.len()
            && !src.is_empty()
            && !src.ends_with('\n')
            && last_output.is_some_and(|s| s.starts_with('+') && s.len() > 1)
        {
            replacement.truncate(replacement.len() - eol.len());
        }
        src.replace_range(offset..end, &replacement);
    }
    Ok(src)
}

/// First ~60 chars of a pattern, single-line, for error messages.
fn preview(s: &str) -> String {
    const MAX: usize = 60;
    let one_line = s.replace('\n', "⏎");
    match one_line.char_indices().nth(MAX) {
        Some((i, _)) => format!("{}…", &one_line[..i]),
        None => one_line,
    }
}

fn unified_diff(old: &str, new: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header("a/file", "b/file")
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_review_is_based_on_parsed_operations() {
        use agent_tool::CallRisk::*;
        let risk = |patch| review_patch(patch, crate::sensitive_edit).risk;
        assert_eq!(risk("*** Add File: a\n+*** Delete File: a"), Normal);
        assert_eq!(risk("*** Delete File: src/a"), RequiresApproval);
        assert_eq!(risk("*** Delete File: a\n*** Delete File: b"), Critical);
        assert_eq!(
            risk("*** Update File: a\n*** Move to: b\n@@\n-a\n+b"),
            RequiresApproval
        );
        assert_eq!(risk("*** Add File: .env.local\n+x"), Critical);
        assert_eq!(risk("*** Add File: .husk/config.toml\n+x"), Normal);
        assert_eq!(risk("*** Add File: .husk/.env.local\n+x"), Critical);
        assert_eq!(risk(&"*** Add File: a\n+x\n".repeat(10)), RequiresApproval);
    }

    #[test]
    fn parses_add_delete_update() {
        let patch = "\
*** Begin Patch
*** Add File: src/new.rs
+fn new() {}
*** Delete File: src/old.rs
*** Update File: src/lib.rs
@@
 context
-old_call()
+new_call()
*** End Patch";
        let ops = parse_patch(patch).unwrap();
        assert_eq!(ops.len(), 3);
    }

    fn update(old: &str, body: &str) -> Result<String, ToolError> {
        let ops = parse_patch(&format!("*** Update File: f\n{body}\n*** End Patch"))?;
        let FileOp::Update { hunks, .. } = &ops[0] else {
            unreachable!()
        };
        apply_hunks("f", old, hunks)
    }

    #[test]
    fn release_blank_context_and_trailing_spaces() {
        let old = "  codesign\n\n# tauri-action\n  codesign\n";
        for blank in [" ", ""] {
            let patch = format!("@@\n-  codesign\n+  verify  \n{blank}\n # tauri-action");
            assert_eq!(
                update(old, &patch).unwrap(),
                "  verify  \n\n# tauri-action\n  codesign\n"
            );
        }
    }

    #[test]
    fn whole_lines_and_original_endings() {
        assert_eq!(
            update("x\r\n\r\ny\r\n", "@@\n x\n-\n+z\n+").unwrap(),
            "x\r\nz\r\n\r\ny\r\n"
        );
        assert_eq!(update("x\ny\n", "@@\n-x").unwrap(), "y\n");
        assert_eq!(update("x", "@@ x\n+y").unwrap(), "x\ny");
        assert_eq!(update("a  \nx\n", "@@\n a\n-x\n+y").unwrap(), "a  \ny\n");
        for old in ["xx\n", " x\n", "x  \n", "\tx\n"] {
            assert!(update(old, "@@\n-x\n+y").is_err());
        }
    }

    #[test]
    fn fallback_preserves_context_and_reports_first_mismatch() {
        assert_eq!(
            update("a  \nx\na\nx\n", "@@\n a\n-x\n+y").unwrap(),
            "a  \nx\na\ny\n"
        );
        assert!(update("a  \nx\na\t\nx\n", "@@\n a\n-x\n+y").is_err());
        let err = update("a\n\nx\n", "@@\n a\n-x\n+y")
            .unwrap_err()
            .to_string();
        assert!(err.contains("line 2"), "{err}");
        assert_eq!(
            update("a\r\nb\nc", "@@\n-b\n+B\n@@\n-c\n+C").unwrap(),
            "a\r\nB\r\nC"
        );
        assert_eq!(
            update("x\nx", "@@\n-x\n+y\n*** End of File").unwrap(),
            "x\ny"
        );
    }

    #[test]
    fn ambiguous_markers_never_guess() {
        for old in ["m\nx\nm\nx\n", "m\nx\nx\n", "x\nm\n"] {
            assert!(update(old, "@@ m\n-x\n+y").is_err());
        }
        assert!(update("x\nx\nx\n", "@@\n-x\n-x\n+y").is_err());
    }

    #[test]
    fn update_hunks_patch_source() {
        let old = "fn a() {}\nfn b() {}\n";
        let hunks = vec![Hunk {
            lines: vec![
                " fn a() {}".into(),
                "-fn b() {}".into(),
                "+fn c() {}".into(),
            ],
            context: None,
            eof: false,
        }];
        let new = apply_hunks("src/lib.rs", old, &hunks).unwrap();
        assert!(new.contains("fn c()"));
        assert!(!new.contains("fn b()"));
    }

    #[test]
    fn update_error_names_file_hunk_and_pattern() {
        let old = "fn a() {}\nfn b() {}\n";
        let hunks = vec![
            Hunk {
                lines: vec![" fn a() {}".into()],
                context: None,
                eof: false,
            },
            Hunk {
                lines: vec!["-fn missing() {}".into(), "+fn c() {}".into()],
                context: None,
                eof: false,
            },
        ];
        let err = apply_hunks("src/lib.rs", old, &hunks)
            .unwrap_err()
            .to_string();
        assert!(err.contains("src/lib.rs"), "missing path: {err}");
        assert!(err.contains("hunk 2/2"), "missing hunk index: {err}");
        assert!(
            err.contains("fn missing()"),
            "missing pattern preview: {err}"
        );
    }

    #[test]
    fn ambiguous_hunk_error_names_location() {
        let old = "x\nx\n";
        let hunks = vec![Hunk {
            lines: vec!["-x".into(), "+y".into()],
            context: None,
            eof: false,
        }];
        let err = apply_hunks("f.txt", old, &hunks).unwrap_err().to_string();
        assert!(err.contains("f.txt hunk 1/1"), "missing location: {err}");
        assert!(err.contains("matched 2 locations"), "missing count: {err}");
    }

    #[test]
    fn context_marker_disambiguates_repeated_before() {
        // `before` ("x") appears twice — the `@@ second` marker picks the
        // occurrence at/after the marker instead of erroring.
        let old = "first\nx\nsecond\nx\n";
        let hunks = vec![Hunk {
            context: Some("second".into()),
            lines: vec!["-x".into(), "+y".into()],
            eof: false,
        }];
        let new = apply_hunks("f.txt", old, &hunks).unwrap();
        assert_eq!(new, "first\nx\nsecond\ny\n");
    }

    #[test]
    fn end_of_file_appends() {
        let old = "fn a() {}\n";
        let hunks = vec![Hunk {
            context: None,
            lines: vec!["+fn tail() {}".into()],
            eof: true,
        }];
        let new = apply_hunks("f.rs", old, &hunks).unwrap();
        assert_eq!(new, "fn a() {}\nfn tail() {}\n");
    }

    #[test]
    fn truncated_envelope_is_rejected() {
        let patch = "*** Begin Patch\n*** Add File: a.rs\n+line\n"; // no End Patch
        let err = parse_patch(patch).unwrap_err().to_string();
        assert!(err.contains("End Patch"), "missing marker error: {err}");
        // Bare patches (no envelope) may legitimately end without it.
        let bare = "*** Add File: a.rs\n+line\n";
        assert!(parse_patch(bare).is_ok());
    }

    #[test]
    fn move_to_parses_and_requires_update() {
        let ok =
            "*** Begin Patch\n*** Update File: a.rs\n*** Move to: b.rs\n@@\n-x\n+y\n*** End Patch";
        match parse_patch(ok).unwrap().as_slice() {
            [FileOp::Update {
                move_to: Some(m), ..
            }] => assert_eq!(m, "b.rs"),
            other => panic!("expected update+move, got {} ops", other.len()),
        }
        let bad = "*** Begin Patch\n*** Add File: a.rs\n*** Move to: b.rs\n+x\n*** End Patch";
        assert!(parse_patch(bad).is_err());
    }

    #[test]
    fn insert_only_hunk_anchors_at_context() {
        let old = "fn a() {}\nfn b() {}\n";
        let hunks = vec![Hunk {
            context: Some("fn a() {}".into()),
            lines: vec!["+fn inserted() {}".into()],
            eof: false,
        }];
        let new = apply_hunks("f.rs", old, &hunks).unwrap();
        assert_eq!(new, "fn a() {}\nfn inserted() {}\nfn b() {}\n");

        // Ambiguous marker refuses instead of guessing.
        let dup = "x\nx\n";
        let hunks = vec![Hunk {
            context: Some("x".into()),
            lines: vec!["+y".into()],
            eof: false,
        }];
        assert!(apply_hunks("f.txt", dup, &hunks).is_err());
    }
}
