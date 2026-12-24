//! `fuzzy_patch` — search/replace blocks, never diffs, never rewrites.
//!
//! Match pipeline, ordered, first success wins:
//! 1. Normalize `\r\n`→`\n` for matching only; splice into the original bytes.
//! 2. Exact match: 1 hit applies; >1 errors with guidance; 0 falls through.
//! 3. Per-line whitespace-tolerant match.
//! 4. Last resort: sliding-window similarity ≥0.9, flagged in the result so the
//!    approval card can say "matched approximately".
//! 5. `expected_hash` is checked before any match attempt — stale context is the
//!    top source of corrupted writes.

use std::sync::Arc;

use futures::FutureExt;
use serde::Deserialize;
use similar::TextDiff;
use xxhash_rust::xxh3::xxh3_64;

use agent_capabilities::WorkspaceCtx;
use agent_tool::{schema_for, Args, ToolError, ToolResult, ToolSpec};

const FUZZY_THRESHOLD: f64 = 0.9;
const MIN_SCORE_GAP: f64 = 0.02;
const MAX_WINDOW_WORK: usize = 16_000_000;

#[derive(Debug, serde::Serialize, Deserialize, schemars::JsonSchema)]
struct FuzzyPatchArgs {
    /// Workspace-relative path, or an absolute path inside a read-write
    /// linked workspace.
    path: String,
    /// Exact source text to find. Must match uniquely — add surrounding
    /// context lines if it matches more than once.
    search: String,
    /// Replacement text.
    replace: String,
    /// Optional `content_hash` from `smart_read` — aborts the patch if the
    /// file drifted since it was read.
    expected_hash: Option<String>,
}

/// What a successful patch reports back (per native-tools.md §PatchResult).
#[derive(Debug)]
pub struct PatchResult {
    pub patched_content: String,
    pub unified_diff: String,
    pub matched_fuzzily: bool,
    pub match_line: usize,
}

pub fn spec<C: WorkspaceCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "fuzzy_patch",
        schema: schema_for::<FuzzyPatchArgs>(
            "Make a targeted text replacement in one file. Use for changing \
             a small local section — replacing an existing block with \
             another block when the exact surrounding text is known. \
             `search` must match exactly one location (whitespace/fuzzy \
             fallback exists but exact is preferred). Pass `expected_hash` \
             from smart_read to guard against file drift.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: true,
        review: Some(Arc::new(|args, ctx: &Arc<C>| {
            let mut review = agent_tool::Review::default();
            if crate::sensitive_target(&**ctx, args["path"].as_str().unwrap_or_default()) {
                review.risk = agent_tool::CallRisk::Critical;
                review.action = Some("sensitive_edit".into());
            } else if args["search"]
                .as_str()
                .is_some_and(|s| s.lines().take(100).count() >= 100)
                || args["replace"]
                    .as_str()
                    .is_some_and(|s| s.lines().take(100).count() >= 100)
            {
                review.risk = agent_tool::CallRisk::RequiresApproval;
                review.action = Some("bulk_edit".into());
            }
            review
        })),
        cancel_aware: false,
        exec: std::sync::Arc::new(|args, ctx| exec(args, ctx).boxed()),
    }
}

async fn exec<C: WorkspaceCtx>(args: Args, ctx: Arc<C>) -> Result<ToolResult, ToolError> {
    let parsed: FuzzyPatchArgs = serde_json::from_value(args)
        .map_err(|e| ToolError::Args(format!("fuzzy_patch args: {e}")))?;
    let io = ctx.workspace_io()?;
    tokio::task::spawn_blocking(move || {
        let target = io.stage_write(std::path::Path::new(&parsed.path))?;
        let res = prepare(target.before(), &parsed)?;
        let mut content = format!("patched {} (line {})", parsed.path, res.match_line);
        if res.matched_fuzzily {
            content.push_str(" — matched approximately, review carefully");
        }
        content.push_str("\n\n");
        content.push_str(&res.unified_diff);

        // Only stage the change; the engine commits after approval.
        Ok(ToolResult {
            content,
            ui_type: Some("diff"),
            fuzzy: res.matched_fuzzily,
            commit: crate::commit::commit_writes(
                vec![crate::commit::FileWrite::write(
                    target,
                    res.patched_content.into_bytes(),
                )],
                ctx.service::<crate::commit::WriteObserverSlot>()
                    .map(|s| s.0.clone()),
            ),
            images: Vec::new(),
        })
    })
    .await
    .map_err(|e| ToolError::Failed(format!("patch task: {e}")))?
}

fn prepare(before: Option<&[u8]>, parsed: &FuzzyPatchArgs) -> Result<PatchResult, ToolError> {
    let source =
        std::str::from_utf8(before.ok_or_else(|| ToolError::Failed("file does not exist".into()))?)
            .map_err(|e| ToolError::Failed(format!("file is not UTF-8: {e}")))?;

    // Tier 5 first: drift check precedes any matching work.
    if let Some(expected) = &parsed.expected_hash {
        let actual = format!("{:016x}", xxh3_64(source.as_bytes()));
        if &actual != expected {
            return Err(ToolError::Failed(format!(
                "file drifted — expected hash {expected}, current {actual}. Re-read with smart_read before patching."
            )));
        }
    }

    apply(source, &parsed.search, &parsed.replace)
}

/// Pure match+apply — testable without IO. Returns `Err` with a
/// self-teaching message on ambiguity or no-match.
pub fn apply(source: &str, search: &str, replace: &str) -> Result<PatchResult, ToolError> {
    let norm_src = source.replace("\r\n", "\n");
    let norm_search = search.replace("\r\n", "\n");
    let norm_replace = replace.replace("\r\n", "\n");

    if norm_search.is_empty() {
        return Err(ToolError::Args(
            "empty `search` block — to append, search for the file's tail lines".into(),
        ));
    }

    let (range, fuzzy) = if let Some(start) = norm_src.find(&norm_search) {
        // rfind also catches overlapping hits ("aa" in "aaa").
        if norm_src.rfind(&norm_search) != Some(start) {
            return Err(ambiguous("exact"));
        }
        let line = norm_src[..start].rfind('\n').map_or(0, |i| i + 1);
        let prefix = &norm_src[line..start];
        let end = start + norm_search.len();
        // Don't duplicate indentation when the exact substring begins inside it.
        if prefix.trim().is_empty()
            && !norm_search.trim().is_empty()
            && (end == norm_src.len()
                || norm_src[end..].starts_with('\n')
                || norm_search.contains('\n'))
        {
            (line..end, false)
        } else {
            (start..end, false)
        }
    } else {
        fallback(&norm_src, &norm_search)?
    };
    let actual = &norm_src[range.clone()];
    let replacement = if actual == norm_search {
        norm_replace
    } else {
        reindent(actual, &norm_search, &norm_replace)?
    };
    // A line-based fallback may match an unterminated last line. Don't
    // synthesize the delimiter that was absent from the original match.
    let replacement = if norm_search.ends_with('\n') && !actual.ends_with('\n') {
        replacement.strip_suffix('\n').unwrap_or(&replacement)
    } else {
        &replacement
    };
    let match_line = norm_src[..range.start].matches('\n').count() + 1;
    // Translate normalized offsets only; preserve all bytes outside the edit.
    let raw_offset = |offset: usize| {
        let mut raw = offset;
        for (i, _) in source.match_indices("\r\n") {
            if i >= raw {
                break;
            }
            raw += 1;
        }
        raw
    };
    let start = raw_offset(range.start);
    let end = raw_offset(range.end);
    let mut endings = source[start..]
        .split_inclusive('\n')
        .filter(|s| s.ends_with('\n'));
    let mut crlf = source[..start]
        .rfind('\n')
        .is_some_and(|i| source[..i].ends_with('\r'));
    let mut patched = source[..start].to_owned();
    for part in replacement.split_inclusive('\n') {
        if let Some(body) = part.strip_suffix('\n') {
            if let Some(old) = endings.next() {
                crlf = old.ends_with("\r\n");
            }
            patched.push_str(body);
            patched.push_str(if crlf { "\r\n" } else { "\n" });
        } else {
            patched.push_str(part);
        }
    }
    patched.push_str(&source[end..]);
    let unified_diff = unified_diff(source, &patched);
    Ok(PatchResult {
        patched_content: patched,
        unified_diff,
        matched_fuzzily: fuzzy,
        match_line,
    })
}

fn ambiguous(tier: &str) -> ToolError {
    ToolError::Failed(format!(
        "ambiguous search: matched 2 locations or more ({tier}) — add surrounding context lines"
    ))
}

fn indent(s: &str) -> &str {
    &s[..s.len() - s.trim_start_matches([' ', '\t']).len()]
}

fn reindent(actual: &str, search: &str, replace: &str) -> Result<String, ToolError> {
    let unsafe_indent =
        || ToolError::Failed("ambiguous indentation — use exact source indentation".into());
    let mut pairs = actual
        .lines()
        .zip(search.lines())
        .filter(|(a, b)| !a.trim().is_empty() || !b.trim().is_empty());
    let Some((first, wanted)) = pairs.next() else {
        return Ok(replace.to_owned());
    };
    let (to, from) = (indent(first), indent(wanted));
    // Only shift a whole block when all lines agree on the relative indent.
    for (a, b) in pairs {
        if to == from && indent(a) == indent(b) {
            continue;
        }
        let relative = indent(a).strip_prefix(to);
        if relative.is_none() || relative != indent(b).strip_prefix(from) {
            return Err(unsafe_indent());
        }
    }
    if to == from
        || replace
            .lines()
            .find(|l| !l.trim().is_empty())
            .is_some_and(|l| indent(l) == to)
    {
        return Ok(replace.to_owned());
    }
    let mut result = String::new();
    for line in replace.split_inclusive('\n') {
        if !line.trim().is_empty() {
            let rest = line.strip_prefix(from).ok_or_else(unsafe_indent)?;
            if result.len().saturating_add(to.len()) > MAX_WINDOW_WORK {
                return Err(unsafe_indent());
            }
            result.push_str(to);
            result.push_str(rest);
        } else {
            result.push_str(line);
        }
    }
    Ok(result)
}

fn fallback(src: &str, search: &str) -> Result<(std::ops::Range<usize>, bool), ToolError> {
    let missing = || {
        ToolError::Failed("search block not found — check content against smart_read output".into())
    };
    let budget =
        || ToolError::Failed("matching budget exceeded — use a smaller exact search block".into());
    let needle = search.strip_suffix('\n').unwrap_or(search);
    let w = search.split_inclusive('\n').count();
    let count = src.split_inclusive('\n').count();
    if w > count || needle.trim().is_empty() {
        return Err(missing());
    }
    if count > 500_000 || search.len() > 1_000_000 {
        return Err(budget());
    }
    let mut offsets = vec![0];
    offsets.extend(src.match_indices('\n').map(|(i, _)| i + 1));
    if !src.ends_with('\n') {
        offsets.push(src.len());
    }
    let windows = (0..=count - w).map(|i| {
        let end = offsets[i + w];
        offsets[i]..end - usize::from(src.as_bytes()[end - 1] == b'\n')
    });
    let mut remaining = MAX_WINDOW_WORK;
    let mut unique = None;
    for range in windows.clone() {
        remaining = remaining
            .checked_sub(range.len() + needle.len())
            .ok_or_else(budget)?;
        let block = &src[range.clone()];
        if block
            .split('\n')
            .map(str::trim)
            .eq(needle.split('\n').map(str::trim))
            && unique.replace(range).is_some()
        {
            return Err(ambiguous("whitespace-normalized"));
        }
    }
    // Consume a final delimiter only when requested and actually present.
    let finish = |mut range: std::ops::Range<usize>, fuzzy| {
        if search.ends_with('\n') && range.end < src.len() {
            range.end += 1;
        }
        Ok((range, fuzzy))
    };
    if let Some(range) = unique {
        return finish(range, false);
    }

    // Byte products conservatively bound character edit-distance cells.
    // Never accept an early winner if later windows cannot be checked.
    let mut best = None;
    let (mut top, mut second) = (0.0_f64, 0.0_f64);
    for range in windows {
        let work = range.len().saturating_mul(needle.len());
        remaining = remaining.checked_sub(work).ok_or_else(budget)?;
        let score = strsim::normalized_levenshtein(needle, &src[range.clone()]);
        if score > top {
            second = top;
            top = score;
            best = Some(range);
        } else {
            second = second.max(score);
        }
    }
    if top < FUZZY_THRESHOLD {
        return Err(missing());
    }
    if top - second <= MIN_SCORE_GAP + f64::EPSILON {
        return Err(ambiguous("similar scores"));
    }
    finish(best.ok_or_else(missing)?, true)
}

/// `similar`-generated unified diff for the approval card.
fn unified_diff(old: &str, new: &str) -> String {
    unified_diff_for("file", old, new)
}

pub(crate) fn unified_diff_for(path: &str, old: &str, new: &str) -> String {
    let a = format!("a/{path}");
    let b = format!("b/{path}");
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(&a, &b)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_applies() {
        let src = "fn a() {\n    old();\n}\nfn b() {}\n";
        let r = apply(src, "    old();", "    new();").unwrap();
        assert!(r.patched_content.contains("new();"));
        assert_eq!(r.match_line, 2);
        assert!(!r.matched_fuzzily);
    }

    #[test]
    fn crlf_source_lf_search() {
        let src = "fn a() {\r\n    old();\r\n}\r\n";
        let r = apply(src, "    old();\n}", "    new();\n}").unwrap();
        assert!(r.patched_content.contains("new();"));
    }

    #[test]
    fn ambiguous_teaches_context() {
        let src = "x();\nfoo();\nx();\n";
        let err = apply(src, "x();", "y();").unwrap_err();
        assert!(err.to_string().contains("matched 2 locations"));
        assert!(err.to_string().contains("context"));
    }

    #[test]
    fn whitespace_tier_handles_indent_drift() {
        let src = "fn a() {\n        old();\n}\n";
        // search has different indentation than source
        let r = apply(src, "  old();", "        new();").unwrap();
        assert_eq!(r.patched_content, "fn a() {\n        new();\n}\n");
    }

    #[test]
    fn oversized_window_is_not_found() {
        for src in ["", "a", "a\nb\n"] {
            assert!(apply(src, "a\nb\nc", "x")
                .unwrap_err()
                .to_string()
                .contains("not found"));
        }
    }

    #[test]
    fn rejects_overlapping_and_whitespace_duplicates() {
        assert!(apply("aaa", "aa", "x").is_err());
        assert!(apply(" a\n\ta\n", "   a", "x").is_err());
    }

    #[test]
    fn rejects_ties_and_close_runners_up_in_either_order() {
        let base = "a".repeat(60);
        for (a, b) in [("ab", "ac"), ("ab", "cd"), ("cd", "ab")] {
            let src = format!("{base}{a}\n{base}{b}");
            let err = apply(&src, &format!("{base}aa"), "x").unwrap_err();
            assert!(err.to_string().contains("ambiguous"));
        }
    }

    #[test]
    fn preserves_local_endings_and_relative_indent() {
        let src = "头\n\told  \r\n\t  body\r\n尾";
        let r = apply(src, "old\n  body\n", "new\n  extra\n  body\n").unwrap();
        assert_eq!(
            r.patched_content,
            "头\n\tnew\r\n\t  extra\r\n\t  body\r\n尾"
        );
        assert_eq!(r.match_line, 2);
        assert_eq!(
            apply(src, "尾", "end").unwrap().patched_content,
            "头\n\told  \r\n\t  body\r\nend"
        );
    }

    #[test]
    fn fuzzy_consumes_only_one_terminator() {
        let r = apply("abcdefghijklX\r\nnext", "abcdefghijkly\n", "done\n").unwrap();
        assert!(r.matched_fuzzily);
        assert_eq!(r.patched_content, "done\r\nnext");
        let r = apply("abcdefghijklX", "abcdefghijkly\n", "done\n").unwrap();
        assert_eq!(r.patched_content, "done");
    }

    #[test]
    fn exhausted_budget_refuses_partial_winner_but_not_exact() {
        let first = "a".repeat(100);
        let src = format!("{first}x\n{}", "b".repeat(200_000));
        let err = apply(&src, &format!("{first}y"), "x").unwrap_err();
        assert!(err.to_string().contains("budget"));
        assert!(apply(&src, &first, "x").is_ok());
    }

    #[test]
    fn fuzzy_tier_flags_result() {
        // One char drift inside a large block — similarity >0.9, flagged fuzzy.
        let src = concat!(
            "fn render() {\n",
            "    let x = compute(a, b);\n",
            "    let y = blend(x, z);\n",
            "    let w = clamp(y, 0.0, 1.0);\n",
            "    draw(w);\n",
            "}\n",
        );
        // search has `blendd` instead of `blend` — one char off in ~120.
        let r = apply(
            src,
            "fn render() {\n    let x = compute(a, b);\n    let y = blendd(x, z);\n    let w = clamp(y, 0.0, 1.0);\n    draw(w);\n}",
            "fn render() {\n    let x = compute(a, b);\n    let y = blend(x, z);\n    let w = clamp(y, 0.0, 1.0);\n    draw(w);\n    log(w);\n}",
        )
        .unwrap();
        assert!(r.matched_fuzzily, "expected fuzzy flag, got {r:?}");
        assert!(r.patched_content.contains("log(w)"));
    }

    #[test]
    fn fuzzy_below_threshold_refused() {
        // Whole-block drift → under 0.9 → teaching error, not a bad patch.
        let err = apply(
            "fn render() {\n    let x = compute(a, b);\n    draw(x);\n}\n",
            "completely different\ntext block\nthat matches nothing\nhere\n",
            "x",
        )
        .unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn no_match_is_teaching_error() {
        let err = apply("fn a() {}", "nonexistent block", "x").unwrap_err();
        assert!(err.to_string().contains("not found"));
    }

    #[test]
    fn empty_search_rejected() {
        assert!(apply("abc", "", "x").is_err());
    }
}
