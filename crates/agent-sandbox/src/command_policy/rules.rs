//! Only this compiled-in policy can grant read access. Never load command
//! permissions from the repository being inspected or from model output.
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

const SOURCE: &str = include_str!("rules.toml");
pub(super) static RULES: LazyLock<Rules> =
    LazyLock::new(|| Rules::parse(SOURCE).expect("invalid bundled command policy"));

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rules {
    readers: HashSet<String>,
    pub destructive: HashSet<String>,
    pub wrappers: HashSet<String>,
    query: HashMap<String, Query>,
    #[serde(skip)]
    pub subcommands: HashSet<String>,
    pub vcs: Vcs,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vcs {
    global_values: HashSet<String>,
    danger: HashMap<String, Danger>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Danger {
    flags: HashSet<String>,
    label: String,
}

impl Vcs {
    pub fn destructive<'a>(&self, mut args: impl Iterator<Item = &'a str>) -> Option<&str> {
        let mut verb = args.next()?;
        while verb.starts_with('-') {
            if self.global_values.contains(verb) {
                args.next()?;
            }
            verb = args.next()?;
        }
        let rule = self.danger.get(verb)?;
        for arg in args {
            let option = arg.split_once('=').map_or(arg, |(key, _)| key);
            if rule.flags.contains(option)
                || short_group(arg).is_some_and(|group| {
                    rule.flags
                        .iter()
                        .any(|f| f.len() == 2 && group.contains(&f[1..]))
                })
            {
                return Some(&rule.label);
            }
            if arg == "--" {
                break;
            }
        }
        None
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operands {
    #[default]
    None,
    Path,
    Revision,
}

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Value {
    Integer,
    Text,
    Pattern,
    Date,
    Output,
}

fn unsigned(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

impl Value {
    fn accepts(self, s: &str) -> bool {
        if s.is_empty() || s.contains(['\n', '\r', '\0']) {
            return false;
        }
        match self {
            Self::Integer => unsigned(s),
            Self::Text => !s.starts_with('-'),
            Self::Pattern => s != "--",
            // Git accepts absolute timestamps and relative dates. It validates
            // the calendar semantics. Here we only require a literal date operand.
            Self::Date => {
                !s.starts_with('-')
                    && s.chars()
                        .all(|c| c.is_alphanumeric() || " :./-+@".contains(c))
            }
            Self::Output => false,
        }
    }
}

fn enabled() -> bool {
    true
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    #[serde(default)]
    flags: HashSet<String>,
    #[serde(default)]
    values: HashMap<String, Value>,
    #[serde(default)]
    operands: Operands,
    #[serde(default)]
    separator: bool,
    #[serde(default)]
    clusters: bool,
    #[serde(default)]
    numeric_shorthand: bool,
    #[serde(default = "enabled")]
    batch: bool,
}

fn short_group(arg: &str) -> Option<&str> {
    arg.strip_prefix('-')
        .filter(|s| !s.starts_with('-') && !s.is_empty() && s.is_ascii())
}

impl Query {
    // Both audit and approval use this scanner. Keep looking for output
    // paths after invalid arguments, without granting read-only status.
    fn scan(&self, args: &[String], mut output: impl FnMut(&str)) -> bool {
        let mut args = args.iter().map(String::as_str);
        let mut valid = true;
        while let Some(arg) = args.next() {
            if self.separator && arg == "--" {
                break;
            }
            if self.flags.contains(arg) {
                continue;
            }
            if !arg.starts_with('-') {
                valid &= match self.operands {
                    Operands::None => false,
                    Operands::Path => !arg.is_empty(),
                    Operands::Revision => {
                        !arg.is_empty()
                            && arg
                                .chars()
                                .all(|c| c.is_alphanumeric() || "_-./~^".contains(c))
                    }
                };
                continue;
            }
            if self.numeric_shorthand && arg.strip_prefix('-').is_some_and(unsigned) {
                continue;
            }
            let option = self.option(arg);
            match option {
                Ok(None) => {}
                Err(()) => valid = false,
                Ok(Some((kind, attached))) => {
                    let Some(value) = attached.or_else(|| args.next()) else {
                        return false;
                    };
                    if kind == Value::Output {
                        output(value);
                    }
                    valid &= kind.accepts(value);
                }
            }
        }
        valid
    }

    // A cluster of short flags ends at its first value-taking option.
    fn option<'a>(&self, arg: &'a str) -> Result<Option<(Value, Option<&'a str>)>, ()> {
        if let Some(kind) = self.values.get(arg) {
            return Ok(Some((*kind, None)));
        }
        if arg.starts_with("--") {
            let (name, value) = arg.split_once('=').ok_or(())?;
            return Ok(Some((*self.values.get(name).ok_or(())?, Some(value))));
        }
        let group = arg.strip_prefix('-').filter(|s| !s.is_empty()).ok_or(())?;
        for (index, ch) in group.char_indices() {
            if !ch.is_ascii() {
                return Err(());
            }
            let key = [b'-', ch as u8];
            let key = std::str::from_utf8(&key).map_err(|_| ())?;
            if let Some(kind) = self.values.get(key) {
                let tail = &group[index + 1..];
                return Ok(Some((*kind, (!tail.is_empty()).then_some(tail))));
            }
            if !self.clusters || !self.flags.contains(key) {
                return Err(());
            }
        }
        Ok(None)
    }
}

impl Rules {
    fn parse(source: &str) -> Result<Self, String> {
        let mut policy: Self = toml::from_str(source).map_err(|e| e.to_string())?;
        for (name, q) in &policy.query {
            let program = name.split(' ').next().unwrap_or_default();
            if name != program {
                policy.subcommands.insert(program.into());
            }
            if name.trim() != name
                || program.is_empty()
                || name.split(' ').count() > 2
                || policy.readers.contains(program)
                || policy.destructive.contains(program)
                || (name != program && policy.query.contains_key(program))
            {
                return Err(format!("ambiguous query: {name}"));
            }
            if q.values.keys().any(|k| q.flags.contains(k))
                || q.flags
                    .iter()
                    .chain(q.values.keys())
                    .any(|key| !key.starts_with('-') || key == "--" || key == "-")
            {
                return Err(format!("invalid options for {name}"));
            }
        }
        if !policy.readers.is_disjoint(&policy.destructive)
            || !policy.readers.is_disjoint(&policy.wrappers)
        {
            return Err("a reader cannot be a wrapper or destructive program".into());
        }
        Ok(policy)
    }

    fn lookup<'a>(&self, prog: &str, args: &'a [String]) -> Option<(&Query, &'a [String])> {
        if let Some(rule) = self.query.get(prog) {
            return Some((rule, args));
        }
        let (sub, rest) = args.split_first()?;
        self.query
            .get(&format!("{prog} {sub}"))
            .map(|rule| (rule, rest))
    }

    pub fn reads(&self, prog: &str, args: &[String]) -> bool {
        self.readers.contains(prog)
            || self
                .lookup(prog, args)
                .is_some_and(|(q, rest)| q.scan(rest, |_| {}))
    }

    pub fn batch(&self, prog: &str, args: &[String]) -> bool {
        self.readers.contains(prog) || self.lookup(prog, args).is_some_and(|(q, _)| q.batch)
    }

    pub fn outputs(&self, prog: &str, args: &[String], emit: impl FnMut(&str)) {
        if let Some((q, rest)) = self.lookup(prog, args) {
            if q.values.values().any(|v| *v == Value::Output) {
                q.scan(rest, emit);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_options_only_require_data() {
        let args = ["log", "--example-limit=32"].map(String::from);
        assert!(!RULES.reads("git", &args));
        let source = SOURCE.replace(
            "[query.\"git log\".values]",
            "[query.\"git log\".values]\n\"--example-limit\" = \"integer\"",
        );
        let configured = Rules::parse(&source).unwrap();
        assert!(configured.reads("git", &args));
        assert!(!configured.reads("git", &["log", "--example-limit=abc"].map(String::from)));
    }

    #[test]
    fn rejects_conflicting_or_misspelled_rules() {
        for extra in [
            "[query.example]\nvalues = { '-n' = 'intger' }",
            "[query.example]\nflags = ['-n']\nvalues = { '-n' = 'integer' }",
            "[query.example]\nflgas = ['-n']",
            "[query.cat]",
        ] {
            assert!(Rules::parse(&format!("{SOURCE}\n{extra}")).is_err());
        }
    }

    #[test]
    fn output_arguments_are_never_read_only() {
        let args = ["log", "--unknown", "--output=release notes"].map(String::from);
        let mut paths = vec![];
        RULES.outputs("git", &args, |p| paths.push(p.to_owned()));
        assert_eq!(paths, ["release notes"]);
        assert!(!RULES.reads("git", &args));
        assert!(!RULES.reads("tree", &["-ao".into(), "report".into()]));
        assert!(RULES.reads("git", &["diff", "--", "--output=notes"].map(String::from)));
    }
}
