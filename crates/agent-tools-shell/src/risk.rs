//! Shell-specific assessment of a command before the permission gate runs.

use std::sync::Arc;

use agent_capabilities::{SandboxCtx, WorkspaceCtx};
use agent_sandbox::command_policy::{analyze, analyze_argv, Analysis, Effect};
use agent_tool::{Args, CallRisk, Review};

pub fn review<C: WorkspaceCtx + SandboxCtx>(args: &Args, ctx: &Arc<C>) -> Review {
    let Some(command) = args.get("command").and_then(|v| v.as_str()) else {
        return Review::default();
    };
    let analysis = analyze(command);
    let risk = contextual_risk(command, &**ctx, &analysis);
    let persistent = args.get("persistent").and_then(|v| v.as_bool()) == Some(true);
    Review {
        risk: if persistent && risk == CallRisk::Readonly {
            CallRisk::Normal
        } else {
            risk
        },
        action: analysis.action,
        // A command the run would refuse anyway must not raise a card first:
        // clicking 允许 on it changes nothing, and the refusal is the answer.
        deny: crate::sandbox_cfg::refuse_unconfined_write(&**ctx, command)
            .err()
            .map(|e| e.to_string()),
        ..Default::default()
    }
}

/// [`classify`], plus the two facts only the context knows: whether anything
/// contains the command, and which places it names.
///
/// With the sandbox off nothing stops a write outside the workspace, so a
/// command that reaches outside it and every read-write linked workspace asks
/// first — the same boundary the file tools hold. Two signals, because the
/// audit understands verbs and a shell does not have to use the ones it knows:
/// a *write the extractor recognized* (`rm`, `>`, `cp`), or *any path the line
/// names* at all. The second is what catches `sed -i`, `tee`, `patch`,
/// `git checkout` in another tree, or a program the audit never heard of —
/// the case where "we could not prove the target is in scope" and "it writes
/// elsewhere" are the same answer.
pub fn classify_in<C: WorkspaceCtx + SandboxCtx>(command: &str, ctx: &C) -> CallRisk {
    contextual_risk(command, ctx, &analyze(command))
}

/// Native process calls already have typed arguments and a private workspace.
pub fn review_argv(program: &str, args: &[String]) -> Review {
    let analysis = analyze_argv(program, args);
    Review {
        risk: call_risk(analysis.effect),
        action: analysis.action,
        ..Default::default()
    }
}

fn contextual_risk<C: WorkspaceCtx + SandboxCtx>(
    command: &str,
    ctx: &C,
    analysis: &Analysis,
) -> CallRisk {
    let risk = call_risk(analysis.effect);
    // An explicitly destructive call already asks. A read-only line changes
    // nothing wherever it points, so where it reads is not a question.
    if risk != CallRisk::Normal || !crate::sandbox_cfg::is_unconfined(ctx) {
        return risk;
    }
    // Nor is a line that only reads and stages into scrub space: `2>/dev/null`
    // and a `/tmp` scratch file leave nothing to grant.
    if analysis.reads_and_scratch {
        return risk;
    }
    let Ok(root) = ctx.root() else {
        return risk;
    };
    let (_, writable) = crate::sandbox_cfg::linked_mounts(ctx);
    // Scrub space (`/tmp`, `/dev/null`) is never a reach worth a card — see
    // `agent_sandbox::is_scratch` for what counts.
    let granted = |p: &std::path::Path| {
        p.starts_with(root)
            || writable.iter().any(|r| p.starts_with(r))
            || agent_sandbox::is_scratch(p)
    };
    if !agent_sandbox::writes_out_of_scope(command, root, &writable).is_empty() {
        return CallRisk::RequiresApproval;
    }
    // Both lists come back resolved against the directory `cd` established, so
    // `../sibling` landing in a linked root reads as in scope instead of as an
    // outside path.
    if agent_sandbox::paths_named(command, Some(root))
        .iter()
        .any(|p| !granted(p))
    {
        return CallRisk::RequiresApproval;
    }
    risk
}

fn call_risk(effect: Effect) -> CallRisk {
    match effect {
        Effect::Read => CallRisk::Readonly,
        Effect::Other => CallRisk::Normal,
        Effect::Destructive => CallRisk::RequiresApproval,
        Effect::Critical => CallRisk::Critical,
    }
}

pub fn classify(command: &str) -> CallRisk {
    call_risk(analyze(command).effect)
}

pub fn batch_readonly(command: &str) -> bool {
    analyze(command).batchable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_checks_parameters_and_rejects_shell_syntax() {
        for command in [
            "rg --pretty needle src",
            "rg 'hello world' src",
            "rg -n -e -delete src",
            "rg 'a|b' src",
            "git diff --stat HEAD",
            "git diff --stat -- 'read me.md'",
            "echo 'git reset --hard'",
            "git log -8 --oneline",
            "git log --oneline -12",
            "git log -n 20 --stat",
            "git log --graph -n3",
            "git log --max-count=15 --oneline -- src/main.rs",
            "git diff --name-status --cached",
            "git branch --show-current",
            "git status --short -- src",
            "rg -n needle src",
            "pwd",
        ] {
            assert!(batch_readonly(command), "{command}");
        }
        for command in [
            "rg --pre=helper needle",
            "rg 'unterminated",
            "git log -n",
            "git log -n -8",
            "git log -8x",
            "git log --max-count=",
            "git log -8 --output=report",
            "git diff --output report",
            "git branch new",
            "git branch -- new",
            "git -c x=y status",
            "pwd && pwd",
            "pwd; pwd",
            "pwd | head",
            "pwd\nrm file",
            "pwd &",
            "cat < file",
            "pwd >&2",
            "pwd > report",
            "echo $(pwd)",
            "rg --pre helper needle",
            "find . -delete",
            "tree -o report",
            "rg $FLAGS needle",
            "find . -ex''ec",
            "cargo test",
        ] {
            assert!(!batch_readonly(command), "{command}");
        }
    }

    #[test]
    fn destructive_command_no_false_positives() {
        assert_eq!(classify("rm -rf /"), CallRisk::Critical);
        for command in [
            "git add .",
            "git add src/main.rs",
            "cargo test --format json",
            "npm run format",
            "echo middle",
            "cat address.txt",
        ] {
            assert_ne!(classify(command), CallRisk::RequiresApproval, "{command}");
        }
        for command in [
            "rm file.txt",
            "rm -rf node_modules",
            "/bin/rm -f test",
            "sudo rm -rf /",
            "kill -9 1234",
            "pkill firefox",
            "git reset --hard",
            "git clean -f",
            "echo hi && rm -rf bad",
        ] {
            assert_eq!(classify(command), CallRisk::RequiresApproval, "{command}");
        }
    }

    #[test]
    fn readonly_commands_cannot_hide_writes_or_chained_commands() {
        for command in [
            "ls -la",
            "git status",
            "tree -L 2 src",
            "git branch --show-current",
            "git diff --cached --stat",
            "git log -5 --oneline",
            "cat file.txt",
            " pwd ",
        ] {
            assert_eq!(classify(command), CallRisk::Readonly, "{command}");
        }
        for command in [
            "",
            "git branch feature",
            "git branch -D old",
            "git diff --output=report",
            "git diff -- src\ntouch report",
            "git log --output report",
            "env cargo build",
            "hostname renamed",
            "date -s tomorrow",
            "tree -o report src",
            "tree -ao report src",
            "rg --pre helper needle",
            "cargo test",
            "mkdir demo",
            "cat a > b.txt",
            "ls | sh",
            "echo $(touch a)",
            "echo `touch a`",
            "ls; touch a",
        ] {
            assert_eq!(classify(command), CallRisk::Normal, "{command}");
        }
        assert_eq!(classify("ls && rm -rf x"), CallRisk::RequiresApproval);
    }

    /// Without a sandbox, a write outside every granted root asks; a write
    /// inside the workspace, a read-write linked root or scrub space does not,
    /// and a line that only reads never asks at all.
    ///
    /// The paths are lexical on purpose — the audit compares places, it never
    /// touches the filesystem — and they sit outside `/tmp` so the scrub-space
    /// allowance cannot make the assertions pass by accident.
    #[test]
    fn unsandboxed_writes_outside_the_granted_roots_ask() {
        use agent_capabilities::{LinkedRoot, LinkedRoots, RootAccess};
        let (ws, rw, other) = (
            std::path::PathBuf::from("/zx/ws"),
            std::path::PathBuf::from("/zx/rw"),
            std::path::PathBuf::from("/zx/other"),
        );
        let roots = Arc::new(LinkedRoots::default());
        roots.set(vec![LinkedRoot {
            path: rw.clone(),
            access: RootAccess::ReadWrite,
        }]);
        let mut ctx = crate::TestCtx::with_sandbox(&ws, Arc::new(agent_sandbox::NoneBackend));
        ctx.install_linked_roots(roots);
        let at = |p: &std::path::Path| format!("echo x > {}/a", p.display());
        assert_eq!(classify_in(&at(&ws), &ctx), CallRisk::Normal);
        assert_eq!(classify_in(&at(&rw), &ctx), CallRisk::Normal);
        assert_eq!(classify_in(&at(&other), &ctx), CallRisk::RequiresApproval);
        // Reading anywhere is ordinary shell work, chain or not.
        for read in [
            format!("cat {}/a", other.display()),
            format!("cd {} && grep -rn foo .", other.display()),
            format!("ls {} 2>&1 | head -3", other.display()),
        ] {
            assert_eq!(classify_in(&read, &ctx), CallRisk::Readonly, "{read}");
        }
        // Silencing a stream is not a write of its own: the line reads outside
        // and writes only to `/dev/null`, so nothing here is a reach to grant.
        assert_eq!(
            classify_in(
                &format!(
                    "grep -rn foo {}/src 2>/dev/null | head -20",
                    other.display()
                ),
                &ctx
            ),
            CallRisk::Normal
        );
        // A write that stays in the workspace or in scrub space asks nothing —
        // the shape of "save a copy before touching the file".
        for write in [
            "cp Cargo.lock /tmp/Cargo.lock.bak".to_string(),
            "cargo build 2>&1 | tee /tmp/build.log".to_string(),
            format!("cp Cargo.lock {}/backup", ws.display()),
        ] {
            assert_eq!(classify_in(&write, &ctx), CallRisk::Normal, "{write}");
        }
        // A write verb pointed at a place no grant reaches still asks.
        assert_eq!(
            classify_in(&format!("cp a.txt {}/b.txt", other.display()), &ctx),
            CallRisk::RequiresApproval
        );
        assert_eq!(
            classify_in(&format!("tar xf a.tgz -C {}", other.display()), &ctx),
            CallRisk::RequiresApproval
        );
    }

    /// A real sandbox enforces the boundary itself — no extra question.
    #[test]
    fn a_confining_sandbox_adds_no_question() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = crate::TestCtx::with_sandbox(dir.path(), Arc::new(Confining));
        assert_eq!(
            classify_in("echo x > /tmp/elsewhere/a", &ctx),
            CallRisk::Normal
        );
    }

    struct Confining;

    #[async_trait::async_trait]
    impl agent_sandbox::SandboxBackend for Confining {
        fn id(&self) -> &'static str {
            "bwrap"
        }
        fn tier(&self) -> agent_sandbox::SandboxTier {
            agent_sandbox::SandboxTier::L2
        }
        async fn run_command(
            &self,
            _: &str,
            _: &[&str],
            _: &agent_sandbox::SandboxConfig,
        ) -> anyhow::Result<agent_sandbox::CommandOutput> {
            unreachable!("review never runs the command")
        }
    }
}
