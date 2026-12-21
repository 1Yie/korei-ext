//! Workspace-scoped file tools: read, patch, apply, list, search, outline.
//!
//! Every tool here is generic over [`agent_capabilities::WorkspaceCtx`], so this crate
//! names no kernel type: the kernel depends on it, not the other way round.
//! `fs_read` reaches `outline_ts` for the tree-sitter outline when that feature
//! is on, which is why the two ship together.

pub mod apply_patch;
pub mod commit;
pub mod fs_patch;
pub mod fs_read;
pub mod grep;
pub mod list_dir;
#[cfg(feature = "tree-sitter")]
pub mod outline_ts;
mod walk;

/// Edits to files that can influence later commands or hold credentials
/// need an explicit review, including newly created files.
pub fn is_sensitive_path(path: &str) -> bool {
    path.split(['/', '\\']).any(|part| {
        let lower = part.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            ".git"
                | ".github"
                | ".husky"
                | ".husk"
                | ".agents"
                | ".claude"
                | ".pi"
                | ".cargo"
                | ".ssh"
                | ".npmrc"
                | ".gitconfig"
                | "credentials"
                | "id_rsa"
                | "id_ed25519"
                | "agents.md"
        ) || lower == ".env"
            || lower.starts_with(".env.")
            || lower.ends_with(".pem")
            || lower.ends_with(".key")
    })
}

fn sensitive_edit(path: &str) -> bool {
    is_sensitive_path(path)
}

pub fn is_sensitive_target<C: agent_capabilities::WorkspaceCtx>(ctx: &C, path: &str) -> bool {
    sensitive_edit(path)
        || ctx
            .resolve(path)
            .is_ok_and(|target| sensitive_edit(&target.to_string_lossy()))
}

fn sensitive_target<C: agent_capabilities::WorkspaceCtx>(ctx: &C, path: &str) -> bool {
    is_sensitive_target(ctx, path)
}

/// Risk and diff-preview review for full-file text writes (used by Code Mode's
/// `fs.writeText`), sharing the same sensitive-path and bulk-edit rules as
/// `fuzzy_patch` while keeping the tool's own return payload structured.
pub fn review_write_text<C: agent_capabilities::WorkspaceCtx>(
    ctx: &std::sync::Arc<C>,
    path: &str,
    content: &str,
) -> agent_tool::Review {
    let mut review = agent_tool::Review::default();
    let existing = ctx
        .workspace_io()
        .ok()
        .and_then(|io| io.stage_write(std::path::Path::new(path)).ok())
        .and_then(|staged| {
            staged
                .before()
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
                .map(str::to_owned)
        });
    let old_lines = existing
        .as_deref()
        .map_or(0, |s| s.lines().take(100).count());
    let new_lines = content.lines().take(100).count();
    if is_sensitive_target(&**ctx, path) {
        review.risk = agent_tool::CallRisk::Critical;
        review.action = Some("sensitive_edit".into());
    } else if old_lines >= 100 || new_lines >= 100 {
        review.risk = agent_tool::CallRisk::RequiresApproval;
        review.action = Some("bulk_edit".into());
    }
    let old = existing.as_deref().unwrap_or("");
    let diff = fs_patch::unified_diff_for(path, old, content);
    let mut summary = if existing.is_some() {
        format!("write {path}\n\n{diff}")
    } else {
        format!("create {path}\n\n{diff}")
    };
    const MAX_PREVIEW_BYTES: usize = 8 * 1024;
    if summary.len() > MAX_PREVIEW_BYTES {
        let mut end = MAX_PREVIEW_BYTES;
        while !summary.is_char_boundary(end) {
            end -= 1;
        }
        summary.truncate(end);
        summary.push_str("\n...[diff truncated]");
    }
    review.summary = Some(summary);
    review
}
