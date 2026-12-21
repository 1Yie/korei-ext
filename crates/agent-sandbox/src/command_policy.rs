//! Shared command effects for shell approval, batch admission and sandbox audit.
mod rules;
use crate::capability::{extract, risk_of, Capability, RiskLevel};
use crate::shell_ast::{self, Command, Node};
use rules::RULES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Read,
    Other,
    Destructive,
    Critical,
}

pub struct Analysis {
    pub effect: Effect,
    pub action: Option<String>,
    pub batchable: bool,
    pub reads_and_scratch: bool,
}

pub fn analyze(input: &str) -> Analysis {
    let (tree, syntax) = shell_ast::parsed(input);
    analyze_tree(tree, syntax)
}

pub fn analyze_argv(program: &str, args: &[String]) -> Analysis {
    analyze_tree(
        shell_ast::from_argv(program, args),
        shell_ast::Syntax::default(),
    )
}

fn analyze_tree(tree: Node, syntax: shell_ast::Syntax) -> Analysis {
    let capabilities = extract(&tree);
    let destructive = capabilities.iter().any(|cap| {
        matches!(
            cap,
            Capability::DestructiveVcs { .. }
                | Capability::DeleteFile { .. }
                | Capability::RenameFile { .. }
                | Capability::ProcessControl
                | Capability::DeviceAccess { .. }
        )
    }) || any_command(&tree, &destructive_program);
    let literal = !syntax.dynamic;
    let action = match &tree {
        Node::Simple(cmd) if literal => {
            let name = cmd.program.rsplit('/').next().unwrap_or_default();
            let verb = cmd.args.first().filter(|verb| {
                RULES.subcommands.contains(name)
                    && !verb.starts_with('-')
                    && verb.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
            Some(verb.map_or_else(|| name.to_owned(), |v| format!("{name}.{v}")))
        }
        _ => None,
    };
    let observes = capabilities.iter().all(|c| {
        matches!(
            c,
            Capability::ReadFile { .. } | Capability::Execute { .. } | Capability::Runtime { .. }
        )
    });
    let effect = if risk_of(&capabilities) == RiskLevel::Critical {
        Effect::Critical
    } else if destructive {
        Effect::Destructive
    } else if literal && observes && segment(&tree, false) {
        Effect::Read
    } else {
        Effect::Other
    };
    Analysis {
        effect,
        action,
        batchable: effect == Effect::Read && !syntax.redirect && batchable_node(&tree),
        reads_and_scratch: literal && effect == Effect::Other && segment(&tree, true),
    }
}

fn batchable_node(node: &Node) -> bool {
    match node {
        Node::And(a, b) => batchable_node(a) && batchable_node(b),
        Node::Simple(c) => {
            c.redirects.is_empty()
                && RULES.batch(c.program.rsplit('/').next().unwrap_or_default(), &c.args)
        }
        _ => false,
    }
}

fn any_command(node: &Node, check: &impl Fn(&Command) -> bool) -> bool {
    match node {
        Node::And(a, b) | Node::Or(a, b) | Node::Seq(a, b) => {
            any_command(a, check) || any_command(b, check)
        }
        Node::Pipe(nodes) => nodes.iter().any(|n| any_command(n, check)),
        Node::Subshell(n) => any_command(n, check),
        Node::Simple(c) => check(c) || c.substitutions.iter().any(|n| any_command(n, check)),
    }
}

fn destructive_program(c: &Command) -> bool {
    let mut program = c.program.as_str();
    let mut args = c.args.iter().map(String::as_str);
    loop {
        let name = program.rsplit('/').next().unwrap_or(program);
        match name {
            _ if RULES.wrappers.contains(name) => {
                let Some(inner) = args.find(|a| !a.starts_with('-') && !a.contains('=')) else {
                    return false;
                };
                program = inner;
            }
            "git" if program != c.program => return destructive_git(args).is_some(),
            _ => return RULES.destructive.contains(name),
        }
    }
}

pub(crate) fn output_paths(program: &str, args: &[String], emit: impl FnMut(&str)) {
    RULES.outputs(program, args, emit);
}

pub(crate) fn destructive_git<'a>(args: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    RULES.vcs.destructive(args)
}

fn segment(node: &Node, allow_scratch_writes: bool) -> bool {
    match node {
        Node::And(a, b) | Node::Or(a, b) | Node::Seq(a, b) => {
            segment(a, allow_scratch_writes) && segment(b, allow_scratch_writes)
        }
        Node::Pipe(cmds) => cmds.iter().all(|c| segment(c, allow_scratch_writes)),
        Node::Subshell(inner) => segment(inner, allow_scratch_writes),
        Node::Simple(cmd) => simple_reads(cmd, allow_scratch_writes),
    }
}
fn simple_reads(cmd: &Command, allow_scratch_writes: bool) -> bool {
    let writes_anywhere = cmd.redirects.iter().any(|r| {
        r.write
            && !(allow_scratch_writes && crate::audit::is_scratch(std::path::Path::new(&r.target)))
    });
    if writes_anywhere {
        return false;
    }
    if cmd.has_substitution {
        return false;
    }
    let prog = cmd.program.as_str();
    if prog.contains('/')
        && !["/bin/", "/usr/bin/"].iter().any(|base| {
            prog.strip_prefix(base)
                .is_some_and(|tail| !tail.contains('/'))
        })
    {
        return false;
    }
    let prog = prog.rsplit('/').next().unwrap_or(prog);
    if prog.is_empty() {
        return false;
    }
    RULES.reads(prog, &cmd.args)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_arguments_and_shell_literals_share_effects() {
        let args = ["diff", "--stat", "HEAD", "--", "a | b.md"].map(String::from);
        let argv = analyze_argv("git", &args);
        let shell = analyze("git diff --stat HEAD -- 'a | b.md'");
        assert_eq!(argv.effect, Effect::Read);
        assert_eq!(shell.effect, argv.effect);
        assert_eq!(shell.action.as_deref(), Some("git.diff"));
        assert!(!analyze("git diff | head").batchable);
        assert_eq!(
            analyze_argv("git", &["reset".into(), "--hard".into()]).effect,
            Effect::Destructive
        );
    }
}

#[test]
fn typed_query_policy_applies_to_shell_and_process_calls() {
    for (line, expected) in [
        ("git log -8 --oneline", true),
        (
            "git log --since=2025-01-01 --author 'Ada Lovelace' -n 8 --oneline",
            true,
        ),
        ("git diff -U10 --stat HEAD -- 'src/app main.rs'", true),
        ("git log --max-count=bad", false),
        ("git log --author", false),
        ("git log --unknown", false),
        ("git log --output=report", false),
        ("git log --since=2025-01-01 --output report", false),
        ("rg -inC3 'hello world' src", true),
        ("rg --pretty --pre=filter needle", false),
        ("find src -type f -name '*.rs'", true),
        ("find src -delete", false),
        ("file -bC src", false),
        ("tree -L text", false),
    ] {
        let Node::Simple(cmd) = shell_ast::parse(line) else {
            panic!("{line}")
        };
        for analysis in [analyze(line), analyze_argv(&cmd.program, &cmd.args)] {
            assert_eq!(analysis.batchable, expected, "{line}");
            assert_eq!(analysis.effect == Effect::Read, expected, "{line}");
        }
    }
}

#[test]
fn batchable_allows_readonly_and_chains_without_other_shell_syntax() {
    for line in [
        "git status --short && git branch --show-current",
        "git status --short && git branch --show-current && git log -5 --oneline",
        "git status && git diff --stat -- 'a && b.md'",
    ] {
        let analysis = analyze(line);
        assert_eq!(analysis.effect, Effect::Read, "{line}");
        assert!(analysis.batchable, "{line}");
    }
    let cd_chain = analyze("cd src && git status");
    assert_eq!(cd_chain.effect, Effect::Read);
    assert!(!cd_chain.batchable);
    for line in [
        "git status && git branch new",
        "git status && git log --output=report",
        "git status && pwd > report",
        "git status && pwd &",
        "git status &&",
        "&& git status",
        "git status &&& pwd",
        "git status; pwd",
        "git status || pwd",
        "git status && git diff | head",
        "(git status && pwd)",
    ] {
        assert!(!analyze(line).batchable, "{line}");
    }
}
