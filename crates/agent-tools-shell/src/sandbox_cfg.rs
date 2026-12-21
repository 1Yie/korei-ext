//! Shared audit → sandbox-config derivation.
//!
//! Both `bash` and `smart_test_runner` run a shell command through
//! `ctx.sandbox()`; the mount/network/resource policy must be identical between
//! them (a test run is not a lesser command), so the derivation lives here
//! instead of in either tool.

use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_capabilities::{RootAccess, SandboxCtx, WorkspaceCtx};
use agent_tool::ToolError;

/// The context's linked roots, split by access: `(readable, writable)`.
pub fn linked_mounts<C: WorkspaceCtx>(ctx: &C) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut read = Vec::new();
    let mut write = Vec::new();
    for r in ctx.linked_roots().iter() {
        match r.access {
            RootAccess::Read => read.push(r.path.clone()),
            RootAccess::ReadWrite => write.push(r.path.clone()),
        }
    }
    (read, write)
}

/// Is anything actually containing the command's reach? The `none` backend —
/// what the host installs when the sandbox is off or unavailable — is not.
pub fn is_unconfined<C: SandboxCtx>(ctx: &C) -> bool {
    ctx.sandbox()
        .map(|s| !s.capabilities().filesystem)
        .unwrap_or(true)
}

/// Check both reads and writes before approval and again at execution.
/// A read-only linked root never authorizes an opaque process to write there.
pub fn check_shell_scope<C: WorkspaceCtx + SandboxCtx>(
    ctx: &C,
    command: &str,
) -> Result<(), ToolError> {
    if agent_sandbox::command_policy::analyze(command).completeness
        == agent_sandbox::shell_ast::Completeness::ResourceLimitExceeded
    {
        return Err(ToolError::Failed(
            "refused — command exceeds shell parser resource limits".into(),
        ));
    }
    if !is_unconfined(ctx) {
        return Ok(());
    }
    let root = ctx.root()?;
    let (_, writable) = linked_mounts(ctx);
    let (paths, writes) = agent_sandbox::audit::shell_targets(command, root, &writable);
    let read_only = crate::risk::classify(command) == agent_tool::CallRisk::Readonly;
    for (path, writing) in writes
        .iter()
        .map(|p| (p, true))
        .chain(paths.iter().map(|p| (p, !read_only)))
    {
        if path == Path::new("/dev/null") {
            continue;
        }
        let raw = path
            .to_str()
            .ok_or_else(|| ToolError::Failed("invalid shell path".into()))?;
        let checked = if writing {
            ctx.resolve(raw)
        } else {
            ctx.resolve_read(raw)
        };
        if checked.is_err() {
            return Err(ToolError::Failed(format!("refused — {raw} is outside the granted shell scope. Use the file tools or link that directory with the required access.")));
        }
    }
    // Keep the existing sensitive-path policy in addition to canonical checks.
    if !agent_sandbox::writes_out_of_scope(command, root, &writable).is_empty() {
        return Err(ToolError::Failed(
            "refused — protected shell write outside granted scope".into(),
        ));
    }
    Ok(())
}

/// Compatibility for callers of the former write-only check.
pub use check_shell_scope as refuse_unconfined_write;

/// Audit `command` against the workspace and its linked roots and derive the
/// run's sandbox config — the one path every process tool takes, so a linked
/// workspace is in scope and mounted the same way for `bash`, the test runner,
/// background jobs and office.
pub fn prepare<C: WorkspaceCtx + SandboxCtx>(
    ctx: &C,
    command: &str,
    timeout: Duration,
) -> Result<(agent_sandbox::AuditResult, agent_sandbox::SandboxConfig), ToolError> {
    let parsed = agent_sandbox::shell_ast::parse_result(command);
    if parsed.status.is_limit_exceeded() {
        return Err(ToolError::Failed(
            "refused — command exceeds shell parser resource limits".into(),
        ));
    }
    prepare_parsed(ctx, &parsed, timeout)
}

pub fn prepare_argv<C: WorkspaceCtx + SandboxCtx>(
    ctx: &C,
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<(agent_sandbox::AuditResult, agent_sandbox::SandboxConfig), ToolError> {
    prepare_parsed(
        ctx,
        &agent_sandbox::shell_ast::parse_argv(program, args),
        timeout,
    )
}

fn prepare_parsed<C: WorkspaceCtx + SandboxCtx>(
    ctx: &C,
    parsed: &agent_sandbox::shell_ast::ParseResult,
    timeout: Duration,
) -> Result<(agent_sandbox::AuditResult, agent_sandbox::SandboxConfig), ToolError> {
    let root = ctx.root()?;
    let (read, write) = linked_mounts(ctx);
    let verdict = agent_sandbox::audit::audit_parse_result(parsed, Some(root), &read, &write);
    let mut limits = ctx.sandbox_limits();
    for p in read {
        if !limits.extra_ro_mounts.contains(&p) {
            limits.extra_ro_mounts.push(p);
        }
    }
    for p in write {
        if !limits.extra_rw_mounts.contains(&p) {
            limits.extra_rw_mounts.push(p);
        }
    }
    let cfg = sandbox_config(&verdict, root, timeout, &limits);
    Ok((verdict, cfg))
}

/// Audit verdict → sandbox configuration.
///
/// Policy → SandboxPlan → SandboxConfig: the plan derives network/fs limits
/// from the audit's capabilities (Network/PackageInstall flips `allow_network`;
/// Critical risk forces a Required snapshot), and the L2 backend consumes the config.
/// Split out from the tools' `exec` so the mount policy is assertable without
/// spawning anything.
pub fn sandbox_config(
    verdict: &agent_sandbox::AuditResult,
    workspace_root: &Path,
    timeout: Duration,
    limits: &agent_sandbox::SandboxLimits,
) -> agent_sandbox::SandboxConfig {
    // Canonicalize before the plan: the deny_write set must match the path
    // spelling the backend binds (it canonicalizes too).
    let workspace_root = &workspace_root
        .canonicalize()
        .unwrap_or_else(|_| workspace_root.to_path_buf());
    let plan = agent_sandbox::plan::SandboxPlan::from_audit(
        verdict,
        workspace_root.clone(),
        std::env::temp_dir().join(format!("agent-sandbox-{:x}", std::process::id())),
    );
    // AllowHosts maps to proxied egress (not "allow all"): the host-side
    // proxy enforces the domain list; `allow_network` stays false so the
    // backend still unshares the net and the proxy socket is the only way
    // out. `Allow` keeps full shared network.
    let (allow_network, allowed_domains) = match &plan.network {
        agent_sandbox::plan::NetworkPolicy::Allow => (true, Vec::new()),
        agent_sandbox::plan::NetworkPolicy::AllowHosts(h) => (false, h.clone()),
        agent_sandbox::plan::NetworkPolicy::Deny => (false, Vec::new()),
    };
    let mut cfg = agent_sandbox::SandboxConfig {
        workspace_dir: workspace_root.to_path_buf(),
        allow_network,
        allowed_domains,
        deny_read: plan.filesystem.deny.clone(),
        deny_write: plan.filesystem.deny_write.clone(),
        max_memory_mb: plan.processes.max_memory_mb,
        max_processes: plan.processes.max_processes,
        timeout_secs: timeout.as_secs(),
        snapshot: plan.snapshot,
        environment: plan.environment.clone(),
        ..Default::default()
    };
    // Host-supplied read-only mounts (e.g. the user's skill roots, which live
    // outside the workspace) and user overrides from the settings UI fold in last. — a forced network
    // policy / memory / process cap beats the audit plan's defaults.
    agent_sandbox::apply_limits(&mut cfg, limits);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Read-only mounts are host policy: whatever the host injects must reach
    /// the sandbox verbatim, and the kernel adds none of its own. Skill roots
    /// are read-only on purpose — a skill must not rewrite its instructions.
    #[test]
    fn sandbox_config_mounts_host_injected_roots_read_only() {
        let root = Path::new("/tmp/ws");
        let verdict = agent_sandbox::audit_command_scoped("ls", Some(root));
        let skills = vec![std::path::PathBuf::from("/home/u/.skills")];
        let limits = agent_sandbox::SandboxLimits {
            extra_ro_mounts: skills.clone(),
            ..Default::default()
        };
        let cfg = sandbox_config(&verdict, root, Duration::from_secs(30), &limits);

        assert_eq!(cfg.extra_ro_mounts, skills);
        assert!(
            cfg.extra_rw_mounts.is_empty(),
            "skills must not be writable"
        );
        assert_eq!(cfg.workspace_dir, root);
    }

    /// No host injection means no extra mounts: the kernel does not reach for
    /// `$HOME` on its own.
    #[test]
    fn sandbox_config_without_host_mounts_adds_none() {
        let root = Path::new("/tmp/ws");
        let verdict = agent_sandbox::audit_command_scoped("ls", Some(root));
        let cfg = sandbox_config(
            &verdict,
            root,
            Duration::from_secs(30),
            &agent_sandbox::SandboxLimits::default(),
        );
        assert!(cfg.extra_ro_mounts.is_empty());
    }

    /// Linked roots reach the mounts by access, and a read-write one is in
    /// scope for the audit.
    #[test]
    fn prepare_mounts_linked_roots_by_access() {
        use agent_capabilities::{LinkedRoot, LinkedRoots};
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let [ws, rw] = ["ws", "rw"].map(|n| base.join(n));
        for d in [&ws, &rw] {
            std::fs::create_dir_all(d).unwrap();
        }
        // The read-only link lives outside scrub space: a temp path is
        // reachable by definition, which would make the scope assertion vacuous.
        let ro = std::path::PathBuf::from("/zx/ro");
        std::fs::create_dir_all(rw.join(".git/hooks")).unwrap();
        let roots = std::sync::Arc::new(LinkedRoots::default());
        roots.set(vec![
            LinkedRoot {
                path: rw.clone(),
                access: RootAccess::ReadWrite,
            },
            LinkedRoot {
                path: ro.clone(),
                access: RootAccess::Read,
            },
        ]);
        let mut ctx =
            crate::TestCtx::with_sandbox(&ws, std::sync::Arc::new(agent_sandbox::NoneBackend));
        ctx.install_linked_roots(roots);
        let cmd = format!("echo x > {}/a.txt", rw.display());
        let (verdict, cfg) = prepare(&ctx, &cmd, Duration::from_secs(5)).unwrap();
        assert_ne!(verdict.level, agent_sandbox::AuditLevel::ScopeViolation);
        assert_eq!(cfg.extra_rw_mounts, [rw.clone()]);
        assert_eq!(cfg.extra_ro_mounts, [ro.clone()]);
        assert!(cfg.deny_write.contains(&rw.join(".git/hooks")));
        let cmd = format!("echo x > {}/a.txt", ro.display());
        let (verdict, _) = prepare(&ctx, &cmd, Duration::from_secs(5)).unwrap();
        assert_eq!(verdict.level, agent_sandbox::AuditLevel::ScopeViolation);
    }

    fn unconfined_ctx(ws: &std::path::Path) -> crate::TestCtx {
        crate::TestCtx::with_sandbox(ws, std::sync::Arc::new(agent_sandbox::NoneBackend))
    }

    /// The complaint this rule exists for: with no sandbox, `bash` used to be
    /// able to edit another workspace silently. It now refuses — the same
    /// answer the file tools give — and names the workspace it would have
    /// reached, so the model can ask for a link instead of guessing.
    #[test]
    fn an_unconfined_shell_refuses_writes_outside_the_granted_roots() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().canonicalize().unwrap();
        std::fs::write(ws.join("f.rs"), "x\n").unwrap();
        let other = std::path::PathBuf::from("/zx/other");
        let ctx = unconfined_ctx(&ws);
        let other_file = other.join("f.rs");
        // A write the audit recognized is refused outright: with nothing to
        // contain it, running it would edit another workspace silently.
        for cmd in [
            format!("echo pwned > {}", other_file.display()),
            format!("cd {} && rm f.rs", other.display()),
            format!("sed -i s/x/y/ {}", other_file.display()),
            format!("cp {0} {0}.bak", other_file.display()),
        ] {
            let err = refuse_unconfined_write(&ctx, &cmd)
                .expect_err(&format!("must refuse: {cmd}"))
                .to_string();
            assert!(err.contains("refused"), "{cmd}: {err}");
            assert!(err.contains(&*other.display().to_string()), "{cmd}: {err}");
            assert!(err.contains("link"), "{cmd}: {err}");
        }
        for cmd in [
            format!("cat {}", other_file.display()),
            format!("grep -n x {}", other_file.display()),
            format!("cd {} && ls", other.display()),
            format!("patch -p0 < {}", other_file.display()),
        ] {
            assert!(check_shell_scope(&ctx, &cmd).is_err(), "{cmd}");
        }
        for cmd in [
            "cargo test --offline",
            "echo hi > notes.txt",
            "cat f.rs",
            "/bin/cat f.rs",
            "ls 2>/dev/null",
        ] {
            assert!(check_shell_scope(&ctx, cmd).is_ok(), "{cmd}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn relative_symlinks_and_temp_siblings_require_a_grant() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let ws = root.join("ws");
        std::fs::create_dir(&ws).unwrap();
        std::fs::write(root.join("sample"), "test").unwrap();
        std::os::unix::fs::symlink(root.join("sample"), ws.join("alias")).unwrap();
        let ctx = unconfined_ctx(&ws);
        for cmd in [
            "cat alias",
            "/bin/cat /bin/cat",
            "cat ../sample",
            "echo hi > alias",
            "cat ./../sample",
        ] {
            assert!(check_shell_scope(&ctx, cmd).is_err(), "{cmd}");
        }
    }

    /// A linked read-write root is inside the boundary again — the grant is
    /// what makes cross-repository work possible without a sandbox.
    #[test]
    fn a_linked_root_lifts_the_refusal_for_writes() {
        use agent_capabilities::{LinkedRoot, LinkedRoots, RootAccess};
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(&ws).unwrap();
        let kernel = std::path::PathBuf::from("/zx/kernel");
        let roots = std::sync::Arc::new(LinkedRoots::default());
        roots.set(vec![LinkedRoot {
            path: kernel.clone(),
            access: RootAccess::ReadWrite,
        }]);
        let mut ctx = unconfined_ctx(&ws);
        ctx.install_linked_roots(roots);
        let cmd = format!("echo hi > {}/lib.rs", kernel.display());
        assert!(refuse_unconfined_write(&ctx, &cmd).is_ok(), "{cmd}");

        // A read-only link still refuses the write, but reads it.
        let roots = std::sync::Arc::new(LinkedRoots::default());
        roots.set(vec![LinkedRoot {
            path: kernel.clone(),
            access: RootAccess::Read,
        }]);
        let mut ctx = unconfined_ctx(&ws);
        ctx.install_linked_roots(roots);
        assert!(check_shell_scope(&ctx, &cmd).is_err());
        assert!(check_shell_scope(&ctx, "cat /zx/kernel/lib.rs").is_ok());
    }

    #[test]
    fn prepare_allows_unleased_high_risk_commands_and_keeps_critical_refused() {
        use agent_sandbox::{SandboxBackend, SnapshotMode};

        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().canonicalize().unwrap();
        let ctx = unconfined_ctx(&ws);
        let backend = agent_sandbox::NoneBackend;

        for cmd in [
            "python3 -c 'print(1)'",
            "npm install react",
            "curl https://example.com",
            "git push origin main",
        ] {
            let (verdict, cfg) = prepare(&ctx, cmd, Duration::from_secs(5)).unwrap();
            assert_eq!(
                verdict.risk,
                agent_sandbox::capability::RiskLevel::High,
                "{cmd}"
            );
            assert_eq!(cfg.snapshot, SnapshotMode::Off, "{cmd}");
            backend
                .validate_config(&cfg)
                .unwrap_or_else(|e| panic!("unleased High-risk `{cmd}` must validate: {e}"));
        }

        let critical_verdict = agent_sandbox::audit_command_scoped("rm -rf /", Some(&ws));
        let critical_cfg = sandbox_config(
            &critical_verdict,
            &ws,
            Duration::from_secs(5),
            &agent_sandbox::SandboxLimits::default(),
        );
        assert_eq!(critical_cfg.snapshot, SnapshotMode::Required);
        let err = backend
            .validate_config(&critical_cfg)
            .expect_err("Critical command without SnapshotLease must refuse before execution")
            .to_string();
        assert!(err.contains("requires a live SnapshotLease"), "{err}");
    }
}
