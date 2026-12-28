//! Shell-specific assessment of a command before the permission gate runs.

use std::sync::Arc;

use agent_capabilities::{SandboxCtx, WorkspaceCtx};
use agent_sandbox::command_policy::{analyze, analyze_argv, Analysis, Effect};
use agent_sandbox::shell_ast::Completeness;
use agent_tool::{Args, CallRisk, Review};

pub fn review<C: WorkspaceCtx + SandboxCtx>(args: &Args, ctx: &Arc<C>) -> Review {
    let Some(command) = args.get("command").and_then(|v| v.as_str()) else {
        return Review::default();
    };
    let analysis = analyze(command);
    let risk = contextual_risk(command, &**ctx, &analysis);
    let persistent = args.get("persistent").and_then(|v| v.as_bool()) == Some(true);
    let limit_deny = (analysis.completeness == Completeness::ResourceLimitExceeded)
        .then(|| "refused — command exceeds shell parser resource limits".to_string());
    Review {
        risk: if persistent && risk != CallRisk::Critical {
            CallRisk::RequiresApproval
        } else {
            risk
        },
        action: analysis.action,
        // A command the run would refuse anyway must not raise a card first:
        // clicking 允许 on it changes nothing, and the refusal is the answer.
        deny: limit_deny.or_else(|| {
            crate::sandbox_cfg::check_shell_scope(&**ctx, command)
                .err()
                .map(|e| e.to_string())
        }),
        ..Default::default()
    }
}

/// Scope denial is independent of the approval verdict (see review).
pub fn classify_in<C: WorkspaceCtx + SandboxCtx>(command: &str, ctx: &C) -> CallRisk {
    contextual_risk(command, ctx, &analyze(command))
}

/// Native process calls already have typed arguments and a private workspace.
pub fn review_argv(program: &str, args: &[String]) -> Review {
    let analysis = analyze_argv(program, args);
    let argv = std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .collect::<Vec<_>>();
    Review {
        risk: match call_risk(analysis.effect) {
            CallRisk::Normal if !local_build(&argv) => CallRisk::RequiresApproval,
            risk => risk,
        },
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
    if risk != CallRisk::Normal {
        return risk;
    }
    // Only a bounded set of literal local builds is eligible for unattended
    // execution. A process can run project scripts, so check real isolation.
    let confined = ctx.sandbox().is_ok_and(|backend| {
        let caps = backend.capabilities();
        caps.filesystem && caps.network
    });
    if confined
        && analysis.action.is_some()
        && local_build(&command.split_whitespace().collect::<Vec<_>>())
    {
        return CallRisk::Normal;
    }
    CallRisk::RequiresApproval
}

fn local_build(argv: &[&str]) -> bool {
    matches!(
        argv,
        ["cargo", "build" | "check" | "test" | "fmt" | "clippy"]
            | ["cargo", "build" | "check" | "test" | "clippy", "--offline"]
            | ["npm" | "pnpm" | "bun", "test"]
            | [
                "npm" | "pnpm" | "bun",
                "run",
                "build" | "test" | "lint" | "typecheck"
            ]
    )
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
    fn native_process_requires_a_known_build_or_read() {
        assert_eq!(
            review_argv("cargo", &["test".into()]).risk,
            CallRisk::Normal
        );
        assert_eq!(
            review_argv("npm", &["publish".into()]).risk,
            CallRisk::RequiresApproval
        );
        assert_eq!(
            review_argv("cargo", &["test --offline".into()]).risk,
            CallRisk::RequiresApproval
        );
    }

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
            "git status --short && git branch --show-current",
            "git status --short && git branch --show-current && git log -5 --oneline",
            "pwd && pwd",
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
            "cd src && git status",
            "git status && git branch new",
            "git status && git log --output=report",
            "git status && pwd > report",
            "git status && pwd &",
            "git status &&",
            "git status || pwd",
            "(git status && pwd)",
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

    #[test]
    fn approval_and_scope_are_independent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let ctx = Arc::new(crate::TestCtx::with_sandbox(
            &root,
            Arc::new(agent_sandbox::NoneBackend),
        ));
        let assess = |cmd| review(&serde_json::json!({"command":cmd}), &ctx);
        assert!(assess("cat ../outside").deny.is_some());
        assert!(assess("cat local").deny.is_none());
        assert_eq!(assess("cat local").risk, CallRisk::Readonly);
        for cmd in [
            "cargo test",
            "other-task",
            "git push",
            "npm publish",
            "echo test > file",
        ] {
            assert_eq!(assess(cmd).risk, CallRisk::RequiresApproval, "{cmd}");
        }
        let confined = crate::TestCtx::with_sandbox(&root, Arc::new(Confining));
        assert_eq!(classify_in("cargo test", &confined), CallRisk::Normal);
        for cmd in [
            "cargo test && other-task",
            "unknown",
            "git push",
            "npm publish",
        ] {
            assert_eq!(classify_in(cmd, &confined), CallRisk::RequiresApproval);
        }
        // Resource limit exhaustion is explicitly denied up front.
        let deep = format!("{}{}{}", "$(".repeat(40), "pwd", ")".repeat(40));
        let denied = assess(&deep);
        assert!(denied.deny.is_some(), "deep nesting must be denied");
        assert_eq!(denied.risk, CallRisk::RequiresApproval);
    }

    struct Confining;

    #[async_trait::async_trait]
    impl agent_sandbox::SandboxBackend for Confining {
        fn id(&self) -> &'static str {
            "bwrap"
        }
        fn capabilities(&self) -> agent_sandbox::SandboxCapabilities {
            agent_sandbox::SandboxCapabilities {
                filesystem: true,
                network: true,
                ..Default::default()
            }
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
