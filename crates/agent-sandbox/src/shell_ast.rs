//! Shell AST — a bounded, fail-closed parser for command structure: lists,
//! typed pipelines, redirections with file descriptors, here-documents,
//! environment assignments, command/process substitutions, subshells, and
//! background jobs. Safety decisions belong to the capability extractor and
//! policy layers, never to the parser — but parsing uncertainty is always
//! surfaced explicitly via [`ParseResult::status`] so callers never confuse an
//! incomplete, unsupported, invalid, or truncated parse with a complete one.

use std::collections::VecDeque;

/// Shared resource envelope across the entire parse, including all recursive
/// command/process substitutions and here-document bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLimits {
    pub max_input_bytes: usize,
    pub max_tokens: usize,
    pub max_ast_nodes: usize,
    pub max_lex_depth: usize,
    pub max_parse_depth: usize,
    pub max_substitutions: usize,
    pub max_heredoc_bytes: usize,
    pub max_redirects: usize,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024,
            max_tokens: 4_096,
            max_ast_nodes: 2_048,
            max_lex_depth: 32,
            max_parse_depth: 32,
            max_substitutions: 128,
            max_heredoc_bytes: 64 * 1024,
            max_redirects: 128,
        }
    }
}

/// Overall parsing completeness — ordered from cleanest to most severe so
/// nested/recursive parses monotonically propagate uncertainty upward.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completeness {
    Complete,
    Partial,
    Unsupported,
    Invalid,
    ResourceLimitExceeded,
}

impl Completeness {
    fn rank(self) -> u8 {
        match self {
            Self::Complete => 0,
            Self::Partial => 1,
            Self::Unsupported => 2,
            Self::Invalid => 3,
            Self::ResourceLimitExceeded => 4,
        }
    }

    pub fn worst(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Structural features observed anywhere in the parsed input (including nested
/// substitutions).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyntaxFeatures {
    pub dynamic: bool,
    pub redirect: bool,
    pub heredoc: bool,
    pub background: bool,
    pub pipe_stderr: bool,
    pub substitution: bool,
    pub process_substitution: bool,
    pub env_assignment: bool,
    pub unsupported_syntax: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosticKind {
    UnsupportedSyntax,
    MalformedSyntax,
    UnterminatedQuote,
    UnterminatedSubstitution,
    UnterminatedHereDoc,
    AmbiguousRedirect,
    ResourceLimitExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub kind: DiagnosticKind,
    pub offset: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseStatus {
    pub completeness: Completeness,
    pub features: SyntaxFeatures,
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseStatus {
    pub fn complete() -> Self {
        Self {
            completeness: Completeness::Complete,
            features: SyntaxFeatures::default(),
            diagnostics: Vec::new(),
        }
    }

    pub fn is_complete(&self) -> bool {
        self.completeness == Completeness::Complete
    }

    pub fn is_limit_exceeded(&self) -> bool {
        self.completeness == Completeness::ResourceLimitExceeded
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParseResult {
    pub ast: Node,
    pub status: ParseStatus,
}

/// List operator joining consecutive pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListOp {
    /// `&&`
    And,
    /// `||`
    Or,
    /// `;` or newline
    Seq,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ListStep {
    pub op: ListOp,
    pub node: Node,
}

/// Pipeline edge operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeKind {
    /// `|` — stdout only.
    Stdout,
    /// `|&` — stdout and stderr.
    StdoutAndStderr,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PipeStage {
    pub kind: PipeKind,
    pub node: Node,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Pipeline {
    pub first: Box<Node>,
    pub stages: Vec<PipeStage>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedKind {
    CompoundKeyword,
    BraceGroup,
    FunctionDefinition,
    PrefixKeyword,
}

/// A parsed command line. Lists and pipelines use flat `Vec` storage so long
/// chains never create deep recursive trees that could overflow the stack.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    /// `first (op step)*` — flat list joined by `&&`/`||`/`;`.
    List {
        first: Box<Node>,
        rest: Vec<ListStep>,
    },
    /// `a &` — background execution (does not propagate cwd to later commands).
    Background(Box<Node>),
    /// `cmd1 | cmd2` / `cmd1 |& cmd2` — typed pipeline.
    Pipe(Pipeline),
    /// One simple command with assignments + args + redirections + here-docs + substitutions.
    Simple(Command),
    /// `( … )` — a subshell wrapping a node.
    Subshell(Box<Node>),
    /// Redirections, here-documents, and/or substitutions attached to a compound node.
    Redirect {
        node: Box<Node>,
        redirects: Vec<Redirect>,
        heredocs: Vec<HereDoc>,
        substitutions: Vec<Node>,
    },
    /// Explicitly unsupported syntax preserved as a diagnostic boundary while
    /// still exposing any recognizable inner command to capability extraction.
    Unsupported {
        kind: UnsupportedKind,
        raw: String,
        inner: Option<Box<Node>>,
    },
}

/// A leading `NAME=VALUE` environment assignment on a simple command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assignment {
    pub name: String,
    pub value: String,
    pub dynamic: bool,
}

/// A single command invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    /// Leading `NAME=VALUE` assignments stripped before selecting `program`.
    pub assignments: Vec<Assignment>,
    /// The program name (first non-assignment word), e.g. `rm`, `npm`, `sudo`.
    pub program: String,
    /// Bare arguments (quotes decoded, substitutions kept as text).
    pub args: Vec<String>,
    /// Typed redirections applied (`>`, `>>`, `<`, `2>&1`, `&>`, `<<`, `<<<`…).
    pub redirects: Vec<Redirect>,
    /// Parsed here-documents attached to this command, in source order.
    pub heredocs: Vec<HereDoc>,
    /// True when any `$( )`, backtick, or `<( )`/`>( )` substitution appeared.
    pub has_substitution: bool,
    /// Nested substitutions — the inner command texts, parsed recursively.
    pub substitutions: Vec<Node>,
}

/// Metadata and extracted substitutions for one here-document (`<<` / `<<-`).
#[derive(Debug, Clone, PartialEq)]
pub struct HereDoc {
    pub delimiter: String,
    pub quoted: bool,
    pub strip_tabs: bool,
    pub body_bytes: usize,
    pub terminated: bool,
    pub substitutions: Vec<Node>,
}

/// Typed redirection operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectKind {
    Read,
    Write,
    Append,
    ReadWrite,
    Clobber,
    WriteAll,
    AppendAll,
    DuplicateInput,
    DuplicateOutput,
    CloseFd,
    HereDoc,
    HereString,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedirectTarget {
    Path(String),
    Fd(u32),
    Close,
    HereDoc {
        delimiter: String,
        quoted: bool,
        strip_tabs: bool,
    },
    HereString(String),
}

/// A typed redirection with optional explicit source file descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redirect {
    pub source_fd: Option<u32>,
    pub kind: RedirectKind,
    pub target: RedirectTarget,
}

impl Redirect {
    /// True when this redirection writes or creates a filesystem target.
    pub fn writes_file(&self) -> bool {
        matches!(
            self.kind,
            RedirectKind::Write
                | RedirectKind::Append
                | RedirectKind::ReadWrite
                | RedirectKind::Clobber
                | RedirectKind::WriteAll
                | RedirectKind::AppendAll
        )
    }

    pub fn is_append(&self) -> bool {
        matches!(self.kind, RedirectKind::Append | RedirectKind::AppendAll)
    }

    pub fn path(&self) -> Option<&str> {
        match &self.target {
            RedirectTarget::Path(p) => Some(p.as_str()),
            _ => None,
        }
    }
}

/// A process API already split the argument vector. Never reinterpret data
/// such as quotes or pipes in a process argument as shell syntax.
pub fn from_argv(program: &str, args: &[String]) -> Node {
    Node::Simple(Command {
        assignments: vec![],
        program: program.into(),
        args: args.to_vec(),
        redirects: vec![],
        heredocs: vec![],
        has_substitution: false,
        substitutions: vec![],
    })
}

/// Build a complete [`ParseResult`] for a pre-split argument vector.
pub fn parse_argv(program: &str, args: &[String]) -> ParseResult {
    ParseResult {
        ast: from_argv(program, args),
        status: ParseStatus::complete(),
    }
}

/// Parse shell text with default resource limits, returning both the AST and
/// completeness/diagnostic metadata.
pub fn parse_result(input: &str) -> ParseResult {
    parse_with_limits(input, ParseLimits::default())
}

/// Parse shell text under an explicit [`ParseLimits`] budget.
pub fn parse_with_limits(input: &str, limits: ParseLimits) -> ParseResult {
    let mut state = ParseState::new(limits);
    let ast = parse_inner(input, 0, 0, &mut state);
    ParseResult {
        ast,
        status: state.status,
    }
}

/// Compatibility helper that drops [`ParseStatus`]. Do NOT use for
/// security-sensitive authorization or scope checks — call [`parse_result`].
#[deprecated(note = "discards ParseStatus; use parse_result for security-sensitive callers")]
pub fn parse(input: &str) -> Node {
    parse_result(input).ast
}

fn empty_simple() -> Node {
    Node::Simple(Command {
        assignments: vec![],
        program: String::new(),
        args: vec![],
        redirects: vec![],
        heredocs: vec![],
        has_substitution: false,
        substitutions: vec![],
    })
}

// ---- shared budget & diagnostics -----------------------------------------

struct ParseState {
    limits: ParseLimits,
    status: ParseStatus,
    tokens: usize,
    ast_nodes: usize,
    substitutions: usize,
    heredoc_bytes: usize,
    redirects: usize,
    aborted: bool,
}

impl ParseState {
    fn new(limits: ParseLimits) -> Self {
        Self {
            limits,
            status: ParseStatus::complete(),
            tokens: 0,
            ast_nodes: 0,
            substitutions: 0,
            heredoc_bytes: 0,
            redirects: 0,
            aborted: false,
        }
    }

    fn mark(&mut self, completeness: Completeness) {
        self.status.completeness = self.status.completeness.worst(completeness);
    }

    fn diagnostic(&mut self, kind: DiagnosticKind, offset: usize, message: impl Into<String>) {
        if self.status.diagnostics.len() < 64 {
            self.status.diagnostics.push(Diagnostic {
                kind,
                offset,
                message: message.into(),
            });
        }
    }

    fn unsupported(&mut self, offset: usize, message: impl Into<String>) {
        self.status.features.unsupported_syntax = true;
        self.mark(Completeness::Unsupported);
        self.diagnostic(DiagnosticKind::UnsupportedSyntax, offset, message);
    }

    fn invalid(&mut self, kind: DiagnosticKind, offset: usize, message: impl Into<String>) {
        self.mark(Completeness::Invalid);
        self.diagnostic(kind, offset, message);
    }

    fn limit_exceeded(&mut self, offset: usize, message: impl Into<String>) {
        self.aborted = true;
        self.status.features.dynamic = true;
        self.mark(Completeness::ResourceLimitExceeded);
        self.diagnostic(DiagnosticKind::ResourceLimitExceeded, offset, message);
    }

    fn charge_token(&mut self, offset: usize) -> bool {
        self.tokens += 1;
        if self.tokens > self.limits.max_tokens {
            self.limit_exceeded(offset, "token count exceeds max_tokens");
            return false;
        }
        true
    }

    fn charge_ast_node(&mut self, offset: usize) -> bool {
        self.ast_nodes += 1;
        if self.ast_nodes > self.limits.max_ast_nodes {
            self.limit_exceeded(offset, "AST node count exceeds max_ast_nodes");
            return false;
        }
        true
    }

    fn charge_substitution(&mut self, offset: usize) -> bool {
        self.substitutions += 1;
        if self.substitutions > self.limits.max_substitutions {
            self.limit_exceeded(offset, "substitution count exceeds max_substitutions");
            return false;
        }
        true
    }

    fn charge_redirect(&mut self, offset: usize) -> bool {
        self.redirects += 1;
        if self.redirects > self.limits.max_redirects {
            self.limit_exceeded(offset, "redirection count exceeds max_redirects");
            return false;
        }
        true
    }

    fn charge_heredoc_bytes(&mut self, bytes: usize, offset: usize) -> bool {
        self.heredoc_bytes = self.heredoc_bytes.saturating_add(bytes);
        if self.heredoc_bytes > self.limits.max_heredoc_bytes {
            self.limit_exceeded(offset, "here-document size exceeds max_heredoc_bytes");
            return false;
        }
        true
    }
}

fn parse_inner(input: &str, depth: usize, base_offset: usize, state: &mut ParseState) -> Node {
    if state.aborted {
        return empty_simple();
    }
    if depth == 0 && input.len() > state.limits.max_input_bytes {
        state.limit_exceeded(base_offset, "input length exceeds max_input_bytes");
        return empty_simple();
    }
    if depth >= state.limits.max_parse_depth {
        state.limit_exceeded(base_offset, "parse recursion depth exceeds max_parse_depth");
        return empty_simple();
    }
    let (tokens, mut heredocs) = tokenize(input, base_offset, state);
    if state.aborted {
        return empty_simple();
    }
    let mut p = Parser {
        toks: &tokens,
        heredocs: &mut heredocs,
        pos: 0,
        depth,
        state,
    };
    let mut node = p.parse_list();
    // Structural recovery for trailing unexpected tokens (such as a stray `)`),
    // never collapsing remaining commands into an opaque single word.
    let mut extra_steps = Vec::new();
    while !p.state.aborted && p.pos < p.toks.len() {
        let offset = p.current_offset();
        p.state.invalid(
            DiagnosticKind::MalformedSyntax,
            offset,
            "unexpected trailing token",
        );
        let before = p.pos;
        match p.peek_kind() {
            Some(TokenKind::RParen) => {
                p.pos += 1;
                continue;
            }
            Some(
                TokenKind::And
                | TokenKind::Or
                | TokenKind::Semi
                | TokenKind::Amp
                | TokenKind::Pipe
                | TokenKind::PipeStderr,
            ) => {
                p.pos += 1;
            }
            _ => {}
        }
        let next = p.parse_list();
        if p.pos == before {
            p.pos += 1;
        } else {
            extra_steps.push(ListStep {
                op: ListOp::Seq,
                node: next,
            });
        }
    }
    if !extra_steps.is_empty() && !p.state.aborted {
        node = append_list_steps(node, extra_steps, p.state);
    }
    // Any unattached here-docs (e.g. from malformed syntax) still propagate
    // their substitutions so nothing is silently dropped.
    if !p.state.aborted && !p.heredocs.is_empty() {
        let orphan_heredocs: Vec<HereDoc> = p
            .heredocs
            .drain(..)
            .map(|raw| finalize_heredoc(raw, depth + 1, p.state))
            .collect();
        let orphan_subs: Vec<Node> = orphan_heredocs
            .iter()
            .flat_map(|hd| hd.substitutions.clone())
            .collect();
        if p.state.charge_ast_node(base_offset) {
            node = Node::Redirect {
                node: Box::new(node),
                redirects: vec![],
                heredocs: orphan_heredocs,
                substitutions: orphan_subs,
            };
        }
    }
    node
}

fn append_list_steps(node: Node, mut extra: Vec<ListStep>, state: &mut ParseState) -> Node {
    match node {
        Node::List { first, mut rest } => {
            rest.append(&mut extra);
            Node::List { first, rest }
        }
        other => {
            if !state.charge_ast_node(0) {
                return other;
            }
            Node::List {
                first: Box::new(other),
                rest: extra,
            }
        }
    }
}

// ---- tokenizer -----------------------------------------------------------

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    offset: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawRedirectOp {
    Read,
    Write,
    Append,
    ReadWrite,
    Clobber,
    WriteAll,
    AppendAll,
    HereDoc { strip_tabs: bool },
    HereString,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FdDupTarget {
    Fd(u32),
    Close,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Word(String),
    And,
    Or,
    Semi,
    Amp,
    Pipe,
    PipeStderr,
    LParen,
    RParen,
    RedirectOp {
        source_fd: Option<u32>,
        op: RawRedirectOp,
    },
    FdDup {
        source_fd: Option<u32>,
        input: bool,
        target: FdDupTarget,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexCtx {
    Single,
    AnsiC,
    Double,
    Backtick,
    ParenSubst,
    ParenGroup,
}

struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    quoted: bool,
    offset: usize,
}

struct RawHereDoc {
    delimiter: String,
    quoted: bool,
    strip_tabs: bool,
    body_bytes: usize,
    terminated: bool,
    raw_subs: Vec<(String, usize)>,
}

fn push_ctx(stack: &mut Vec<LexCtx>, ctx: LexCtx, offset: usize, state: &mut ParseState) -> bool {
    if stack.len() >= state.limits.max_lex_depth {
        state.limit_exceeded(offset, "lexical nesting depth exceeds max_lex_depth");
        return false;
    }
    stack.push(ctx);
    true
}

fn comment_starts_here(prefix: &str) -> bool {
    prefix.is_empty() || prefix.ends_with([' ', '\t', '\n', '(', ';', '|', '&'])
}

enum FdDupScan {
    Dup(FdDupTarget),
    UnsupportedMove,
    Overflow,
    NotADup,
}

/// Inspect the characters immediately following `>&` or `<&`. Only classify as
/// descriptor duplication/close when the operand ends at a shell word boundary.
fn consume_fd_dup(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) -> FdDupScan {
    let mut look = chars.clone();
    let mut digits = String::new();
    let mut is_close = false;
    let mut has_trailing_dash = false;
    match look.peek().map(|&(_, c)| c) {
        Some('-') => {
            look.next();
            is_close = true;
        }
        Some(c) if c.is_ascii_digit() => {
            while let Some(&(_, d)) = look.peek() {
                if d.is_ascii_digit() {
                    digits.push(d);
                    look.next();
                } else {
                    break;
                }
            }
            if look.peek().is_some_and(|&(_, ch)| ch == '-') {
                has_trailing_dash = true;
                look.next();
            }
        }
        _ => return FdDupScan::NotADup,
    }
    let at_boundary = matches!(
        look.peek().map(|&(_, c)| c),
        None | Some(' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '(' | ')' | '<' | '>')
    );
    if !at_boundary {
        return FdDupScan::NotADup;
    }
    let consume_count = if is_close {
        1
    } else {
        digits.len() + usize::from(has_trailing_dash)
    };
    for _ in 0..consume_count {
        chars.next();
    }
    if is_close {
        FdDupScan::Dup(FdDupTarget::Close)
    } else if has_trailing_dash {
        FdDupScan::UnsupportedMove
    } else {
        match digits.parse::<u32>() {
            Ok(fd) => FdDupScan::Dup(FdDupTarget::Fd(fd)),
            Err(_) => FdDupScan::Overflow,
        }
    }
}

fn drain_heredocs(
    chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>,
    base_offset: usize,
    pending: &mut Vec<PendingHeredoc>,
    heredocs: &mut VecDeque<RawHereDoc>,
    state: &mut ParseState,
) {
    for hd in pending.drain(..) {
        if state.aborted {
            break;
        }
        let mut body = String::new();
        let mut body_bytes = 0usize;
        let mut terminated = false;
        let body_start = chars.peek().map_or(hd.offset, |&(i, _)| base_offset + i);
        while chars.peek().is_some() {
            let mut line = String::new();
            let line_offset = chars.peek().map_or(body_start, |&(i, _)| base_offset + i);
            let mut saw_newline = false;
            while let Some((_, ch)) = chars.next() {
                if ch == '\n' {
                    saw_newline = true;
                    break;
                }
                line.push(ch);
            }
            let trimmed = line.strip_suffix('\r').unwrap_or(&line);
            let candidate = if hd.strip_tabs {
                trimmed.trim_start_matches('\t')
            } else {
                trimmed
            };
            if candidate == hd.delimiter {
                terminated = true;
                break;
            }
            let line_bytes = line.len() + usize::from(saw_newline);
            if !state.charge_heredoc_bytes(line_bytes, line_offset) {
                return;
            }
            body_bytes += line_bytes;
            if !hd.quoted {
                body.push_str(&line);
                if saw_newline {
                    body.push('\n');
                }
            }
        }
        if !terminated {
            state.invalid(
                DiagnosticKind::UnterminatedHereDoc,
                hd.offset,
                format!("unterminated here-document `{}`", hd.delimiter),
            );
        }
        let raw_subs = if !hd.quoted && !body.is_empty() {
            extract_heredoc_substitutions(&body, body_start, state)
        } else {
            vec![]
        };
        if state.aborted {
            return;
        }
        heredocs.push_back(RawHereDoc {
            delimiter: hd.delimiter,
            quoted: hd.quoted,
            strip_tabs: hd.strip_tabs,
            body_bytes,
            terminated,
            raw_subs,
        });
    }
}

fn parse_fd_prefix(cur: &mut String, offset: usize, state: &mut ParseState) -> Option<u32> {
    if cur.is_empty() || !cur.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let raw = std::mem::take(cur);
    match raw.parse::<u32>() {
        Ok(fd) => Some(fd),
        Err(_) => {
            state.unsupported(
                offset,
                format!("file descriptor prefix `{raw}` out of range"),
            );
            None
        }
    }
}

fn tokenize(
    input: &str,
    base_offset: usize,
    state: &mut ParseState,
) -> (Vec<Token>, VecDeque<RawHereDoc>) {
    let mut out = Vec::new();
    let mut heredocs = VecDeque::new();
    let mut cur = String::new();
    let mut cur_start: Option<usize> = None;
    let mut chars = input.char_indices().peekable();
    let mut stack: Vec<LexCtx> = Vec::new();
    let mut expect_heredoc_delim: Option<(bool, usize)> = None;
    let mut pending_heredocs: Vec<PendingHeredoc> = Vec::new();

    let flush_word = |cur: &mut String,
                      cur_start: &mut Option<usize>,
                      out: &mut Vec<Token>,
                      expect_heredoc_delim: &mut Option<(bool, usize)>,
                      pending_heredocs: &mut Vec<PendingHeredoc>,
                      state: &mut ParseState|
     -> bool {
        if cur.is_empty() {
            *cur_start = None;
            return true;
        }
        let offset = cur_start.take().unwrap_or(base_offset);
        if !state.charge_token(offset) {
            return false;
        }
        let word = std::mem::take(cur);
        if let Some((strip_tabs, hd_offset)) = expect_heredoc_delim.take() {
            pending_heredocs.push(PendingHeredoc {
                delimiter: literal(&word),
                strip_tabs,
                quoted: word.contains(['\'', '"', '\\']),
                offset: hd_offset,
            });
        }
        out.push(Token {
            kind: TokenKind::Word(word),
            offset,
        });
        true
    };

    let push_op =
        |kind: TokenKind, offset: usize, out: &mut Vec<Token>, state: &mut ParseState| -> bool {
            if !state.charge_token(offset) {
                return false;
            }
            out.push(Token { kind, offset });
            true
        };

    while let Some((idx, c)) = chars.next() {
        if state.aborted {
            break;
        }
        let offset = base_offset + idx;
        if c == '\0' {
            state.status.features.dynamic = true;
            state.invalid(
                DiagnosticKind::MalformedSyntax,
                offset,
                "NUL byte in command",
            );
        }
        match stack.last().copied() {
            Some(LexCtx::Single) => {
                cur.push(c);
                if c == '\'' {
                    stack.pop();
                }
            }
            Some(LexCtx::AnsiC) => {
                cur.push(c);
                if c == '\\' {
                    if let Some((_, next)) = chars.next() {
                        cur.push(next);
                    } else {
                        state.status.features.dynamic = true;
                        state.invalid(
                            DiagnosticKind::UnterminatedQuote,
                            offset,
                            "dangling escape in ANSI-C quote",
                        );
                    }
                } else if c == '\'' {
                    stack.pop();
                }
            }
            Some(LexCtx::Double) => {
                if c == '\\' {
                    cur.push(c);
                    if let Some((_, next)) = chars.next() {
                        if next == '\n' {
                            state.status.features.dynamic = true;
                        }
                        cur.push(next);
                    } else {
                        state.status.features.dynamic = true;
                        state.invalid(
                            DiagnosticKind::UnterminatedQuote,
                            offset,
                            "dangling escape in double quote",
                        );
                    }
                } else if c == '"' {
                    cur.push(c);
                    stack.pop();
                } else if c == '$' && chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                    state.status.features.dynamic = true;
                    state.status.features.substitution = true;
                    chars.next();
                    cur.push('$');
                    cur.push('(');
                    if chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                        state.unsupported(offset, "arithmetic expansion `$((...))` is unsupported");
                    }
                    if !push_ctx(&mut stack, LexCtx::ParenSubst, offset, state) {
                        break;
                    }
                } else if c == '`' {
                    state.status.features.dynamic = true;
                    state.status.features.substitution = true;
                    cur.push(c);
                    if !push_ctx(&mut stack, LexCtx::Backtick, offset, state) {
                        break;
                    }
                } else {
                    if c == '$' {
                        state.status.features.dynamic = true;
                    }
                    cur.push(c);
                }
            }
            Some(LexCtx::Backtick) => {
                cur.push(c);
                if c == '\\' {
                    if let Some((_, next)) = chars.next() {
                        cur.push(next);
                    } else {
                        state.status.features.dynamic = true;
                        state.invalid(
                            DiagnosticKind::UnterminatedSubstitution,
                            offset,
                            "dangling escape in backtick substitution",
                        );
                    }
                } else if c == '`' {
                    stack.pop();
                }
            }
            Some(LexCtx::ParenSubst | LexCtx::ParenGroup) => {
                if c == '\\' {
                    cur.push(c);
                    if let Some((_, next)) = chars.next() {
                        cur.push(next);
                    } else {
                        state.status.features.dynamic = true;
                    }
                } else if c == '\'' {
                    cur.push(c);
                    if !push_ctx(&mut stack, LexCtx::Single, offset, state) {
                        break;
                    }
                } else if c == '"' {
                    cur.push(c);
                    if !push_ctx(&mut stack, LexCtx::Double, offset, state) {
                        break;
                    }
                } else if c == '$' && chars.peek().is_some_and(|&(_, ch)| ch == '\'') {
                    chars.next();
                    cur.push('$');
                    cur.push('\'');
                    if !push_ctx(&mut stack, LexCtx::AnsiC, offset, state) {
                        break;
                    }
                } else if c == '$' && chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                    chars.next();
                    cur.push('$');
                    cur.push('(');
                    if chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                        state.unsupported(offset, "arithmetic expansion `$((...))` is unsupported");
                    }
                    if !push_ctx(&mut stack, LexCtx::ParenSubst, offset, state) {
                        break;
                    }
                } else if c == '`' {
                    cur.push(c);
                    if !push_ctx(&mut stack, LexCtx::Backtick, offset, state) {
                        break;
                    }
                } else if c == '#' && comment_starts_here(&cur) {
                    while let Some(&(_, next)) = chars.peek() {
                        if next == '\n' {
                            break;
                        }
                        chars.next();
                    }
                } else if c == '(' {
                    cur.push(c);
                    if !push_ctx(&mut stack, LexCtx::ParenGroup, offset, state) {
                        break;
                    }
                } else if c == ')' {
                    cur.push(c);
                    stack.pop();
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '\\' {
                    cur_start.get_or_insert(offset);
                    cur.push(c);
                    if let Some((_, next)) = chars.next() {
                        if next == '\n' {
                            state.status.features.dynamic = true;
                        }
                        cur.push(next);
                    } else {
                        state.status.features.dynamic = true;
                        state.invalid(
                            DiagnosticKind::MalformedSyntax,
                            offset,
                            "dangling trailing backslash",
                        );
                    }
                    continue;
                }
                if matches!(c, '$' | '\x60') {
                    state.status.features.dynamic = true;
                }
                if matches!(c, '*' | '?' | '[' | '{' | '}' | '~' | '#' | '!' | '\r')
                    || c.is_whitespace() && !matches!(c, ' ' | '\t')
                {
                    state.status.features.dynamic = true;
                }
                if c == '#' && cur.is_empty() {
                    while let Some(&(_, next)) = chars.peek() {
                        if next == '\n' {
                            break;
                        }
                        chars.next();
                    }
                    continue;
                }
                if c == '\n' {
                    if !flush_word(
                        &mut cur,
                        &mut cur_start,
                        &mut out,
                        &mut expect_heredoc_delim,
                        &mut pending_heredocs,
                        state,
                    ) {
                        break;
                    }
                    expect_heredoc_delim = None;
                    if !push_op(TokenKind::Semi, offset, &mut out, state) {
                        break;
                    }
                    if !pending_heredocs.is_empty() {
                        drain_heredocs(
                            &mut chars,
                            base_offset,
                            &mut pending_heredocs,
                            &mut heredocs,
                            state,
                        );
                    }
                    continue;
                }
                match c {
                    '\'' => {
                        cur_start.get_or_insert(offset);
                        cur.push(c);
                        if !push_ctx(&mut stack, LexCtx::Single, offset, state) {
                            break;
                        }
                    }
                    '"' => {
                        cur_start.get_or_insert(offset);
                        cur.push(c);
                        if !push_ctx(&mut stack, LexCtx::Double, offset, state) {
                            break;
                        }
                    }
                    '$' if chars.peek().is_some_and(|&(_, ch)| ch == '\'') => {
                        cur_start.get_or_insert(offset);
                        chars.next();
                        cur.push('$');
                        cur.push('\'');
                        if !push_ctx(&mut stack, LexCtx::AnsiC, offset, state) {
                            break;
                        }
                    }
                    '$' if chars.peek().is_some_and(|&(_, ch)| ch == '(') => {
                        cur_start.get_or_insert(offset);
                        state.status.features.substitution = true;
                        chars.next();
                        cur.push('$');
                        cur.push('(');
                        if chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                            state.unsupported(
                                offset,
                                "arithmetic expansion `$((...))` is unsupported",
                            );
                        }
                        if !push_ctx(&mut stack, LexCtx::ParenSubst, offset, state) {
                            break;
                        }
                    }
                    '`' => {
                        cur_start.get_or_insert(offset);
                        state.status.features.substitution = true;
                        cur.push(c);
                        if !push_ctx(&mut stack, LexCtx::Backtick, offset, state) {
                            break;
                        }
                    }
                    c if c.is_whitespace() => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                    }
                    '|' => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        let kind = if chars.peek().is_some_and(|&(_, ch)| ch == '|') {
                            chars.next();
                            TokenKind::Or
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '&') {
                            chars.next();
                            state.status.features.pipe_stderr = true;
                            TokenKind::PipeStderr
                        } else {
                            TokenKind::Pipe
                        };
                        if !push_op(kind, offset, &mut out, state) {
                            break;
                        }
                    }
                    '&' => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        let kind = if chars.peek().is_some_and(|&(_, ch)| ch == '&') {
                            chars.next();
                            TokenKind::And
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '>') {
                            chars.next();
                            state.status.features.redirect = true;
                            let op = if chars.peek().is_some_and(|&(_, ch)| ch == '>') {
                                chars.next();
                                RawRedirectOp::AppendAll
                            } else {
                                RawRedirectOp::WriteAll
                            };
                            TokenKind::RedirectOp {
                                source_fd: None,
                                op,
                            }
                        } else {
                            state.status.features.background = true;
                            TokenKind::Amp
                        };
                        if !push_op(kind, offset, &mut out, state) {
                            break;
                        }
                    }
                    ';' => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        if !push_op(TokenKind::Semi, offset, &mut out, state) {
                            break;
                        }
                    }
                    '>' => {
                        if chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                            state.status.features.dynamic = true;
                            state.status.features.substitution = true;
                            state.status.features.process_substitution = true;
                            state.unsupported(
                                offset,
                                "process substitution `>(...)` is unsupported",
                            );
                            chars.next();
                            if !flush_word(
                                &mut cur,
                                &mut cur_start,
                                &mut out,
                                &mut expect_heredoc_delim,
                                &mut pending_heredocs,
                                state,
                            ) {
                                break;
                            }
                            cur_start = Some(offset);
                            cur.push('>');
                            cur.push('(');
                            if !push_ctx(&mut stack, LexCtx::ParenSubst, offset, state) {
                                break;
                            }
                            continue;
                        }
                        state.status.features.redirect = true;
                        let source_fd = parse_fd_prefix(&mut cur, offset, state);
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        let kind = if chars.peek().is_some_and(|&(_, ch)| ch == '>') {
                            chars.next();
                            TokenKind::RedirectOp {
                                source_fd,
                                op: RawRedirectOp::Append,
                            }
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '|') {
                            chars.next();
                            TokenKind::RedirectOp {
                                source_fd,
                                op: RawRedirectOp::Clobber,
                            }
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '&') {
                            chars.next();
                            match consume_fd_dup(&mut chars) {
                                FdDupScan::Dup(target) => TokenKind::FdDup {
                                    source_fd,
                                    input: false,
                                    target,
                                },
                                FdDupScan::UnsupportedMove => {
                                    state.diagnostic(
                                        DiagnosticKind::AmbiguousRedirect,
                                        offset,
                                        "bash move-fd redirection `>&N-` is unsupported",
                                    );
                                    state.unsupported(offset, "unsupported move-fd redirection");
                                    TokenKind::FdDup {
                                        source_fd,
                                        input: false,
                                        target: FdDupTarget::Close,
                                    }
                                }
                                FdDupScan::Overflow => {
                                    state.diagnostic(
                                        DiagnosticKind::AmbiguousRedirect,
                                        offset,
                                        "target file descriptor out of range",
                                    );
                                    state.unsupported(offset, "file descriptor out of range");
                                    TokenKind::RedirectOp {
                                        source_fd,
                                        op: RawRedirectOp::Write,
                                    }
                                }
                                FdDupScan::NotADup => {
                                    if source_fd.is_some() {
                                        state.diagnostic(
                                            DiagnosticKind::AmbiguousRedirect,
                                            offset,
                                            "ambiguous fd-prefixed `>&` redirection",
                                        );
                                        state
                                            .unsupported(offset, "ambiguous `N>&word` redirection");
                                    }
                                    TokenKind::RedirectOp {
                                        source_fd,
                                        op: if source_fd.is_none() {
                                            RawRedirectOp::WriteAll
                                        } else {
                                            RawRedirectOp::Write
                                        },
                                    }
                                }
                            }
                        } else {
                            TokenKind::RedirectOp {
                                source_fd,
                                op: RawRedirectOp::Write,
                            }
                        };
                        if !push_op(kind, offset, &mut out, state) {
                            break;
                        }
                    }
                    '<' => {
                        if chars.peek().is_some_and(|&(_, ch)| ch == '(') {
                            state.status.features.dynamic = true;
                            state.status.features.substitution = true;
                            state.status.features.process_substitution = true;
                            state.unsupported(
                                offset,
                                "process substitution `<(...)` is unsupported",
                            );
                            chars.next();
                            if !flush_word(
                                &mut cur,
                                &mut cur_start,
                                &mut out,
                                &mut expect_heredoc_delim,
                                &mut pending_heredocs,
                                state,
                            ) {
                                break;
                            }
                            cur_start = Some(offset);
                            cur.push('<');
                            cur.push('(');
                            if !push_ctx(&mut stack, LexCtx::ParenSubst, offset, state) {
                                break;
                            }
                            continue;
                        }
                        state.status.features.redirect = true;
                        let source_fd = parse_fd_prefix(&mut cur, offset, state);
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        let kind = if chars.peek().is_some_and(|&(_, ch)| ch == '>') {
                            chars.next();
                            TokenKind::RedirectOp {
                                source_fd,
                                op: RawRedirectOp::ReadWrite,
                            }
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '<') {
                            chars.next();
                            state.status.features.dynamic = true;
                            if chars.peek().is_some_and(|&(_, ch)| ch == '<') {
                                chars.next();
                                TokenKind::RedirectOp {
                                    source_fd,
                                    op: RawRedirectOp::HereString,
                                }
                            } else {
                                let strip_tabs = chars.peek().is_some_and(|&(_, ch)| ch == '-');
                                if strip_tabs {
                                    chars.next();
                                }
                                state.status.features.heredoc = true;
                                expect_heredoc_delim = Some((strip_tabs, offset));
                                TokenKind::RedirectOp {
                                    source_fd,
                                    op: RawRedirectOp::HereDoc { strip_tabs },
                                }
                            }
                        } else if chars.peek().is_some_and(|&(_, ch)| ch == '&') {
                            chars.next();
                            match consume_fd_dup(&mut chars) {
                                FdDupScan::Dup(target) => TokenKind::FdDup {
                                    source_fd,
                                    input: true,
                                    target,
                                },
                                FdDupScan::UnsupportedMove => {
                                    state.diagnostic(
                                        DiagnosticKind::AmbiguousRedirect,
                                        offset,
                                        "bash move-fd redirection `<&N-` is unsupported",
                                    );
                                    state.unsupported(offset, "unsupported move-fd redirection");
                                    TokenKind::FdDup {
                                        source_fd,
                                        input: true,
                                        target: FdDupTarget::Close,
                                    }
                                }
                                FdDupScan::Overflow | FdDupScan::NotADup => {
                                    state.status.features.dynamic = true;
                                    state.diagnostic(
                                        DiagnosticKind::AmbiguousRedirect,
                                        offset,
                                        "ambiguous `<&` input descriptor redirection",
                                    );
                                    state.unsupported(offset, "ambiguous `<&` redirection");
                                    TokenKind::RedirectOp {
                                        source_fd,
                                        op: RawRedirectOp::Read,
                                    }
                                }
                            }
                        } else {
                            TokenKind::RedirectOp {
                                source_fd,
                                op: RawRedirectOp::Read,
                            }
                        };
                        if !push_op(kind, offset, &mut out, state) {
                            break;
                        }
                    }
                    '(' => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        if !push_op(TokenKind::LParen, offset, &mut out, state) {
                            break;
                        }
                    }
                    ')' => {
                        if !flush_word(
                            &mut cur,
                            &mut cur_start,
                            &mut out,
                            &mut expect_heredoc_delim,
                            &mut pending_heredocs,
                            state,
                        ) {
                            break;
                        }
                        expect_heredoc_delim = None;
                        if !push_op(TokenKind::RParen, offset, &mut out, state) {
                            break;
                        }
                    }
                    _ => {
                        cur_start.get_or_insert(offset);
                        cur.push(c);
                    }
                }
            }
        }
    }

    if !state.aborted {
        if let Some(unclosed) = stack.last().copied() {
            state.status.features.dynamic = true;
            let (kind, msg) = match unclosed {
                LexCtx::Single | LexCtx::AnsiC | LexCtx::Double => {
                    (DiagnosticKind::UnterminatedQuote, "unterminated quote")
                }
                LexCtx::Backtick | LexCtx::ParenSubst | LexCtx::ParenGroup => (
                    DiagnosticKind::UnterminatedSubstitution,
                    "unterminated command substitution",
                ),
            };
            state.invalid(kind, base_offset + input.len(), msg);
        }
        let _ = flush_word(
            &mut cur,
            &mut cur_start,
            &mut out,
            &mut expect_heredoc_delim,
            &mut pending_heredocs,
            state,
        );
        for hd in pending_heredocs.drain(..) {
            state.invalid(
                DiagnosticKind::UnterminatedHereDoc,
                hd.offset,
                format!("unterminated here-document `{}`", hd.delimiter),
            );
            heredocs.push_back(RawHereDoc {
                delimiter: hd.delimiter,
                quoted: hd.quoted,
                strip_tabs: hd.strip_tabs,
                body_bytes: 0,
                terminated: false,
                raw_subs: vec![],
            });
        }
    }
    (out, heredocs)
}

// ---- parser --------------------------------------------------------------

fn literal(raw: &str) -> String {
    let mut quote = None;
    let mut ansi_c = false;
    let mut chars = raw.chars().peekable();
    let mut word = String::new();
    while let Some(c) = chars.next() {
        if ansi_c {
            if c == '\'' {
                ansi_c = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    word.push(match next {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '\'' => '\'',
                        '"' => '"',
                        other => other,
                    });
                }
            } else {
                word.push(c);
            }
        } else if Some(c) == quote {
            quote = None;
        } else if quote.is_none() && c == '$' && chars.peek() == Some(&'\'') {
            chars.next();
            ansi_c = true;
        } else if quote.is_none() && matches!(c, '\'' | '"') {
            quote = Some(c);
        } else if c == '\\'
            && quote != Some('\'')
            && (quote.is_none() || matches!(chars.peek(), Some('"' | '\\' | '$' | '\x60')))
        {
            word.push(chars.next().unwrap_or('\\'));
        } else {
            word.push(c);
        }
    }
    word
}

fn is_valid_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn parse_env_assignment(raw: &str) -> Option<Assignment> {
    let (name, raw_val) = raw.split_once('=')?;
    if !is_valid_identifier(name) {
        return None;
    }
    let dynamic = word_has_dynamic_syntax(raw_val);
    Some(Assignment {
        name: name.to_string(),
        value: literal(raw_val),
        dynamic,
    })
}

fn word_has_dynamic_syntax(raw: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
            }
            Some('"') => {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    quote = None;
                } else if matches!(c, '$' | '`') {
                    return true;
                }
            }
            _ => {
                if c == '\\' {
                    chars.next();
                } else if matches!(c, '\'' | '"') {
                    quote = Some(c);
                } else if matches!(c, '$' | '`' | '*' | '?' | '[' | '~') {
                    return true;
                }
            }
        }
    }
    false
}

fn classify_unsupported_keyword(raw: &str) -> Option<UnsupportedKind> {
    match raw {
        "!" | "time" | "coproc" => Some(UnsupportedKind::PrefixKeyword),
        "{" | "}" => Some(UnsupportedKind::BraceGroup),
        "function" => Some(UnsupportedKind::FunctionDefinition),
        "if" | "then" | "elif" | "else" | "fi" | "for" | "while" | "until" | "do" | "done"
        | "case" | "esac" | "select" | "[[" | "]]" => Some(UnsupportedKind::CompoundKeyword),
        _ => None,
    }
}

fn keyword_executes_rest(raw: &str) -> bool {
    matches!(
        raw,
        "!" | "time" | "coproc" | "{" | "if" | "then" | "elif" | "else" | "while" | "until" | "do"
    )
}

fn finalize_heredoc(raw: RawHereDoc, depth: usize, state: &mut ParseState) -> HereDoc {
    let mut substitutions = Vec::new();
    for (sub_text, sub_offset) in raw.raw_subs {
        if state.aborted || !state.charge_substitution(sub_offset) {
            break;
        }
        substitutions.push(parse_inner(&sub_text, depth, sub_offset, state));
    }
    HereDoc {
        delimiter: raw.delimiter,
        quoted: raw.quoted,
        strip_tabs: raw.strip_tabs,
        body_bytes: raw.body_bytes,
        terminated: raw.terminated,
        substitutions,
    }
}

fn is_empty_node(node: &Node) -> bool {
    matches!(
        node,
        Node::Simple(c)
            if c.assignments.is_empty()
                && c.program.is_empty()
                && c.args.is_empty()
                && c.redirects.is_empty()
                && c.heredocs.is_empty()
                && !c.has_substitution
    )
}

struct Parser<'a> {
    toks: &'a [Token],
    heredocs: &'a mut VecDeque<RawHereDoc>,
    pos: usize,
    depth: usize,
    state: &'a mut ParseState,
}

impl<'a> Parser<'a> {
    fn peek_kind(&self) -> Option<&TokenKind> {
        self.toks.get(self.pos).map(|t| &t.kind)
    }

    fn current_offset(&self) -> usize {
        self.toks
            .get(self.pos)
            .or_else(|| self.toks.last())
            .map_or(0, |t| t.offset)
    }

    fn next_token(&mut self) -> Option<&'a Token> {
        let t = self.toks.get(self.pos)?;
        self.pos += 1;
        Some(t)
    }

    /// list := pipeline (('&&'|'||'|';'|'&') pipeline)*
    fn parse_list(&mut self) -> Node {
        if self.state.aborted {
            return empty_simple();
        }
        let mut first = self.parse_pipeline();
        let mut rest: Vec<ListStep> = Vec::new();
        while !self.state.aborted {
            let Some(op_kind) = self.peek_kind().cloned() else {
                break;
            };
            let op_offset = self.current_offset();
            match op_kind {
                TokenKind::And | TokenKind::Or => {
                    if rest.is_empty() && is_empty_node(&first) {
                        self.state.invalid(
                            DiagnosticKind::MalformedSyntax,
                            op_offset,
                            "missing command before logical list operator",
                        );
                    }
                    self.pos += 1;
                    let op = if op_kind == TokenKind::And {
                        ListOp::And
                    } else {
                        ListOp::Or
                    };
                    if matches!(
                        self.peek_kind(),
                        None | Some(
                            TokenKind::RParen
                                | TokenKind::And
                                | TokenKind::Or
                                | TokenKind::Semi
                                | TokenKind::Amp
                                | TokenKind::Pipe
                                | TokenKind::PipeStderr
                        )
                    ) {
                        self.state.invalid(
                            DiagnosticKind::MalformedSyntax,
                            op_offset,
                            "missing command after logical list operator",
                        );
                        rest.push(ListStep {
                            op,
                            node: empty_simple(),
                        });
                        continue;
                    }
                    let right = self.parse_pipeline();
                    rest.push(ListStep { op, node: right });
                }
                TokenKind::Semi => {
                    self.pos += 1;
                    if matches!(self.peek_kind(), None | Some(TokenKind::RParen)) {
                        // Preserve the presence of `;` so `pwd;` never degrades
                        // into a bare `Node::Simple`.
                        rest.push(ListStep {
                            op: ListOp::Seq,
                            node: empty_simple(),
                        });
                        break;
                    }
                    if matches!(self.peek_kind(), Some(TokenKind::Semi)) {
                        // `;;` (case terminator) or empty statement.
                        self.state.unsupported(op_offset, "empty or `;;` statement");
                        continue;
                    }
                    let right = self.parse_pipeline();
                    rest.push(ListStep {
                        op: ListOp::Seq,
                        node: right,
                    });
                }
                TokenKind::Amp => {
                    if rest.is_empty() && is_empty_node(&first) {
                        self.state.invalid(
                            DiagnosticKind::MalformedSyntax,
                            op_offset,
                            "missing command before `&`",
                        );
                    }
                    self.pos += 1;
                    if !self.state.charge_ast_node(op_offset) {
                        return empty_simple();
                    }
                    if rest.is_empty() {
                        first = Node::Background(Box::new(first));
                    } else {
                        let combined = Node::List {
                            first: Box::new(first),
                            rest: std::mem::take(&mut rest),
                        };
                        first = Node::Background(Box::new(combined));
                    }
                    if matches!(self.peek_kind(), None | Some(TokenKind::RParen)) {
                        break;
                    }
                    let right = self.parse_pipeline();
                    rest.push(ListStep {
                        op: ListOp::Seq,
                        node: right,
                    });
                }
                _ => break,
            }
        }
        if rest.is_empty() {
            first
        } else {
            if !self.state.charge_ast_node(self.current_offset()) {
                return empty_simple();
            }
            Node::List {
                first: Box::new(first),
                rest,
            }
        }
    }

    /// pipeline := command (('|'|'|&') command)*
    fn parse_pipeline(&mut self) -> Node {
        if self.state.aborted {
            return empty_simple();
        }
        let first = self.parse_command();
        let mut stages: Vec<PipeStage> = Vec::new();
        while !self.state.aborted {
            let kind = match self.peek_kind() {
                Some(TokenKind::Pipe) => PipeKind::Stdout,
                Some(TokenKind::PipeStderr) => PipeKind::StdoutAndStderr,
                _ => break,
            };
            let op_offset = self.current_offset();
            if stages.is_empty() && is_empty_node(&first) {
                self.state.invalid(
                    DiagnosticKind::MalformedSyntax,
                    op_offset,
                    "missing command before pipeline operator",
                );
            }
            self.pos += 1;
            if matches!(
                self.peek_kind(),
                None | Some(
                    TokenKind::RParen
                        | TokenKind::And
                        | TokenKind::Or
                        | TokenKind::Semi
                        | TokenKind::Amp
                        | TokenKind::Pipe
                        | TokenKind::PipeStderr
                )
            ) {
                self.state.invalid(
                    DiagnosticKind::MalformedSyntax,
                    op_offset,
                    "missing command after pipeline operator",
                );
                stages.push(PipeStage {
                    kind,
                    node: empty_simple(),
                });
                continue;
            }
            let node = self.parse_command();
            stages.push(PipeStage { kind, node });
        }
        if stages.is_empty() {
            first
        } else {
            if !self.state.charge_ast_node(self.current_offset()) {
                return empty_simple();
            }
            Node::Pipe(Pipeline {
                first: Box::new(first),
                stages,
            })
        }
    }

    fn parse_one_redirect(
        &mut self,
        redirects: &mut Vec<Redirect>,
        heredocs: &mut Vec<HereDoc>,
        raw_targets: &mut Vec<(String, usize)>,
    ) {
        let Some(tok) = self.next_token() else {
            return;
        };
        let offset = tok.offset;
        if !self.state.charge_redirect(offset) {
            return;
        }
        match tok.kind {
            TokenKind::FdDup {
                source_fd,
                input,
                target,
            } => {
                let (kind, target) = match target {
                    FdDupTarget::Close => (RedirectKind::CloseFd, RedirectTarget::Close),
                    FdDupTarget::Fd(fd) => (
                        if input {
                            RedirectKind::DuplicateInput
                        } else {
                            RedirectKind::DuplicateOutput
                        },
                        RedirectTarget::Fd(fd),
                    ),
                };
                redirects.push(Redirect {
                    source_fd,
                    kind,
                    target,
                });
            }
            TokenKind::RedirectOp { source_fd, op } => {
                let (raw_target, target_offset) = match self.peek_kind() {
                    Some(TokenKind::Word(_)) => {
                        let wt = self.next_token().unwrap();
                        let TokenKind::Word(w) = &wt.kind else {
                            unreachable!()
                        };
                        (w.clone(), wt.offset)
                    }
                    _ => {
                        self.state.status.features.dynamic = true;
                        self.state.invalid(
                            DiagnosticKind::MalformedSyntax,
                            offset,
                            "missing redirection target",
                        );
                        (String::new(), offset)
                    }
                };
                match op {
                    RawRedirectOp::HereDoc { strip_tabs } => {
                        let quoted = raw_target.contains(['\'', '"', '\\']);
                        let delimiter = literal(&raw_target);
                        redirects.push(Redirect {
                            source_fd,
                            kind: RedirectKind::HereDoc,
                            target: RedirectTarget::HereDoc {
                                delimiter: delimiter.clone(),
                                quoted,
                                strip_tabs,
                            },
                        });
                        if let Some(raw_hd) = self.heredocs.pop_front() {
                            heredocs.push(finalize_heredoc(raw_hd, self.depth + 1, self.state));
                        } else {
                            self.state.invalid(
                                DiagnosticKind::UnterminatedHereDoc,
                                offset,
                                format!("missing body for here-document `{delimiter}`"),
                            );
                            heredocs.push(HereDoc {
                                delimiter,
                                quoted,
                                strip_tabs,
                                body_bytes: 0,
                                terminated: false,
                                substitutions: vec![],
                            });
                        }
                    }
                    RawRedirectOp::HereString => {
                        raw_targets.push((raw_target.clone(), target_offset));
                        redirects.push(Redirect {
                            source_fd,
                            kind: RedirectKind::HereString,
                            target: RedirectTarget::HereString(literal(&raw_target)),
                        });
                    }
                    other => {
                        raw_targets.push((raw_target.clone(), target_offset));
                        let kind = match other {
                            RawRedirectOp::Read => RedirectKind::Read,
                            RawRedirectOp::Write => RedirectKind::Write,
                            RawRedirectOp::Append => RedirectKind::Append,
                            RawRedirectOp::ReadWrite => RedirectKind::ReadWrite,
                            RawRedirectOp::Clobber => RedirectKind::Clobber,
                            RawRedirectOp::WriteAll => RedirectKind::WriteAll,
                            RawRedirectOp::AppendAll => RedirectKind::AppendAll,
                            RawRedirectOp::HereDoc { .. } | RawRedirectOp::HereString => {
                                unreachable!()
                            }
                        };
                        redirects.push(Redirect {
                            source_fd,
                            kind,
                            target: RedirectTarget::Path(literal(&raw_target)),
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn parse_trailing_redirects(&mut self) -> (Vec<Redirect>, Vec<HereDoc>, Vec<Node>) {
        let mut redirects = Vec::new();
        let mut heredocs = Vec::new();
        let mut raw_targets = Vec::new();
        while !self.state.aborted
            && matches!(
                self.peek_kind(),
                Some(TokenKind::RedirectOp { .. } | TokenKind::FdDup { .. })
            )
        {
            self.parse_one_redirect(&mut redirects, &mut heredocs, &mut raw_targets);
        }
        let mut substitutions = Vec::new();
        for (raw, off) in raw_targets {
            for (inner, sub_off) in extract_substitutions(&raw, off, self.state) {
                if self.state.aborted || !self.state.charge_substitution(sub_off) {
                    break;
                }
                substitutions.push(parse_inner(&inner, self.depth + 1, sub_off, self.state));
            }
        }
        for hd in &heredocs {
            substitutions.extend(hd.substitutions.clone());
        }
        (redirects, heredocs, substitutions)
    }

    /// command := word (word | redirect)* | '(' list ')' redirect*
    fn parse_command(&mut self) -> Node {
        if self.state.aborted {
            return empty_simple();
        }
        let start_offset = self.current_offset();
        if matches!(self.peek_kind(), Some(TokenKind::LParen)) {
            self.pos += 1;
            if self.depth + 1 >= self.state.limits.max_parse_depth {
                self.state
                    .limit_exceeded(start_offset, "subshell nesting exceeds max_parse_depth");
                return empty_simple();
            }
            if !self.state.charge_ast_node(start_offset) {
                return empty_simple();
            }
            // Detect Bash arithmetic command `(( ... ))` as unsupported.
            if matches!(self.peek_kind(), Some(TokenKind::LParen)) {
                self.state
                    .unsupported(start_offset, "arithmetic command `((...))` is unsupported");
            }
            self.depth += 1;
            let inner = self.parse_list();
            self.depth -= 1;
            if matches!(self.peek_kind(), Some(TokenKind::RParen)) {
                self.pos += 1;
            } else if !self.state.aborted {
                self.state.status.features.dynamic = true;
                self.state.invalid(
                    DiagnosticKind::MalformedSyntax,
                    self.current_offset(),
                    "unclosed subshell `(`",
                );
            }
            let subshell = Node::Subshell(Box::new(inner));
            let (redirects, heredocs, substitutions) = self.parse_trailing_redirects();
            if redirects.is_empty() && heredocs.is_empty() && substitutions.is_empty() {
                return subshell;
            }
            if !self.state.charge_ast_node(start_offset) {
                return empty_simple();
            }
            return Node::Redirect {
                node: Box::new(subshell),
                redirects,
                heredocs,
                substitutions,
            };
        }

        let mut words: Vec<(String, usize)> = Vec::new();
        let mut raw_redirect_targets: Vec<(String, usize)> = Vec::new();
        let mut redirects: Vec<Redirect> = Vec::new();
        let mut heredocs: Vec<HereDoc> = Vec::new();

        while !self.state.aborted {
            match self.peek_kind() {
                None
                | Some(
                    TokenKind::Pipe
                    | TokenKind::PipeStderr
                    | TokenKind::And
                    | TokenKind::Or
                    | TokenKind::Semi
                    | TokenKind::Amp
                    | TokenKind::RParen,
                ) => break,
                Some(TokenKind::RedirectOp { .. } | TokenKind::FdDup { .. }) => {
                    self.parse_one_redirect(
                        &mut redirects,
                        &mut heredocs,
                        &mut raw_redirect_targets,
                    );
                }
                Some(TokenKind::LParen) => {
                    // POSIX function definition `name() { ... }`.
                    if words.len() == 1
                        && is_valid_identifier(&words[0].0)
                        && self
                            .toks
                            .get(self.pos + 1)
                            .is_some_and(|t| t.kind == TokenKind::RParen)
                    {
                        self.state.unsupported(
                            start_offset,
                            format!("function definition `{}()` is unsupported", words[0].0),
                        );
                        self.pos += 2; // consume `(` `)`
                        let body = self.parse_command();
                        if !self.state.charge_ast_node(start_offset) {
                            return empty_simple();
                        }
                        return Node::Unsupported {
                            kind: UnsupportedKind::FunctionDefinition,
                            raw: format!("{}()", words[0].0),
                            inner: Some(Box::new(body)),
                        };
                    }
                    let off = self.current_offset();
                    self.state.invalid(
                        DiagnosticKind::MalformedSyntax,
                        off,
                        "unexpected `(` inside command",
                    );
                    self.pos += 1;
                }
                Some(TokenKind::Word(_)) => {
                    let wt = self.next_token().unwrap();
                    let TokenKind::Word(w) = &wt.kind else {
                        unreachable!()
                    };
                    words.push((w.clone(), wt.offset));
                }
            }
        }

        if self.state.aborted || !self.state.charge_ast_node(start_offset) {
            return empty_simple();
        }

        // Extract substitutions from EVERY word and redirect target before
        // stripping keywords or assignments.
        let mut subs = Vec::new();
        let mut has_sub = false;
        for (w, off) in words.iter().chain(raw_redirect_targets.iter()) {
            for (inner, sub_off) in extract_substitutions(w, *off, self.state) {
                has_sub = true;
                if self.state.aborted || !self.state.charge_substitution(sub_off) {
                    break;
                }
                subs.push(parse_inner(&inner, self.depth + 1, sub_off, self.state));
            }
        }
        for hd in &heredocs {
            if !hd.substitutions.is_empty() {
                has_sub = true;
            }
        }

        // Detect and unwrap unsupported compound/prefix keywords without losing
        // any executable command or substitution inside them.
        let mut unsupported_prefix: Option<(UnsupportedKind, String)> = None;
        let mut idx = 0usize;
        while idx < words.len() {
            let (ref raw, off) = words[idx];
            if let Some(kind) = classify_unsupported_keyword(raw) {
                self.state
                    .unsupported(off, format!("shell syntax `{raw}` is not fully modeled"));
                if unsupported_prefix.is_none() {
                    unsupported_prefix = Some((kind, raw.clone()));
                }
                if keyword_executes_rest(raw) && idx + 1 < words.len() {
                    idx += 1;
                    continue;
                }
                // Non-executing header (`for x in ...`, `case x in`) or standalone
                // closing keyword (`fi`, `done`, `}`): keep redirects/heredocs/subs
                // attached via an inner Simple when any exist, otherwise None.
                let inner = if !redirects.is_empty() || !heredocs.is_empty() || !subs.is_empty() {
                    if !self.state.charge_ast_node(off) {
                        return empty_simple();
                    }
                    Some(Box::new(Node::Simple(Command {
                        assignments: vec![],
                        program: String::new(),
                        args: vec![],
                        redirects,
                        heredocs,
                        has_substitution: has_sub,
                        substitutions: subs,
                    })))
                } else {
                    None
                };
                return Node::Unsupported {
                    kind,
                    raw: words[idx..]
                        .iter()
                        .map(|(w, _)| w.as_str())
                        .collect::<Vec<_>>()
                        .join(" "),
                    inner,
                };
            }
            break;
        }

        // Extract leading environment assignments (`FOO=1 BAR=2 cmd ...`).
        let mut assignments = Vec::new();
        while idx < words.len() {
            if let Some(assign) = parse_env_assignment(&words[idx].0) {
                self.state.status.features.env_assignment = true;
                self.state.status.features.dynamic = true;
                assignments.push(assign);
                idx += 1;
            } else {
                break;
            }
        }

        let decoded: Vec<String> = words[idx..].iter().map(|(w, _)| literal(w)).collect();
        let program = decoded.first().cloned().unwrap_or_default();
        let cmd = Node::Simple(Command {
            assignments,
            program,
            args: decoded.into_iter().skip(1).collect(),
            redirects,
            heredocs,
            has_substitution: has_sub,
            substitutions: subs,
        });

        if let Some((kind, raw)) = unsupported_prefix {
            if !self.state.charge_ast_node(start_offset) {
                return empty_simple();
            }
            Node::Unsupported {
                kind,
                raw,
                inner: Some(Box::new(cmd)),
            }
        } else {
            cmd
        }
    }
}

// ---- substitution scanners -----------------------------------------------

/// Scan the balanced body of `$( … )`, `<( … )`, or `>( … )` starting right
/// after `(`, enforcing `max_lex_depth` fail-closed.
fn scan_paren_subst(
    s: &str,
    start: usize,
    base_offset: usize,
    state: &mut ParseState,
) -> Option<(String, usize)> {
    let mut stack = vec![LexCtx::ParenSubst];
    let mut iter = s[start..].char_indices().peekable();
    while let Some((idx, c)) = iter.next() {
        let abs = start + idx;
        let off = base_offset + abs;
        match stack.last().copied() {
            Some(LexCtx::Single) => {
                if c == '\'' {
                    stack.pop();
                }
            }
            Some(LexCtx::AnsiC) => {
                if c == '\\' {
                    iter.next();
                } else if c == '\'' {
                    stack.pop();
                }
            }
            Some(LexCtx::Double) => {
                if c == '\\' {
                    iter.next();
                } else if c == '"' {
                    stack.pop();
                } else if c == '$' && iter.peek().is_some_and(|&(_, ch)| ch == '(') {
                    iter.next();
                    if !push_ctx(&mut stack, LexCtx::ParenSubst, off, state) {
                        return None;
                    }
                } else if c == '`' && !push_ctx(&mut stack, LexCtx::Backtick, off, state) {
                    return None;
                }
            }
            Some(LexCtx::Backtick) => {
                if c == '\\' {
                    iter.next();
                } else if c == '`' {
                    stack.pop();
                }
            }
            Some(LexCtx::ParenSubst | LexCtx::ParenGroup) => {
                if c == '\\' {
                    iter.next();
                } else if c == '\'' {
                    if !push_ctx(&mut stack, LexCtx::Single, off, state) {
                        return None;
                    }
                } else if c == '"' {
                    if !push_ctx(&mut stack, LexCtx::Double, off, state) {
                        return None;
                    }
                } else if c == '$' && iter.peek().is_some_and(|&(_, ch)| ch == '\'') {
                    iter.next();
                    if !push_ctx(&mut stack, LexCtx::AnsiC, off, state) {
                        return None;
                    }
                } else if c == '$' && iter.peek().is_some_and(|&(_, ch)| ch == '(') {
                    iter.next();
                    if !push_ctx(&mut stack, LexCtx::ParenSubst, off, state) {
                        return None;
                    }
                } else if c == '`' {
                    if !push_ctx(&mut stack, LexCtx::Backtick, off, state) {
                        return None;
                    }
                } else if c == '#' && comment_starts_here(&s[start..abs]) {
                    while let Some(&(_, next)) = iter.peek() {
                        if next == '\n' {
                            break;
                        }
                        iter.next();
                    }
                } else if c == '(' {
                    if !push_ctx(&mut stack, LexCtx::ParenGroup, off, state) {
                        return None;
                    }
                } else if c == ')' {
                    stack.pop();
                    if stack.is_empty() {
                        return Some((s[start..abs].to_string(), abs + 1));
                    }
                }
            }
            None => break,
        }
    }
    state.invalid(
        DiagnosticKind::UnterminatedSubstitution,
        base_offset + start,
        "unterminated parenthesized substitution",
    );
    Some((s[start..].to_string(), s.len()))
}

fn scan_backtick(
    s: &str,
    start: usize,
    base_offset: usize,
    in_double_quotes: bool,
    state: &mut ParseState,
) -> Option<(String, usize)> {
    let mut inner = String::new();
    let mut iter = s[start..].char_indices().peekable();
    while let Some((idx, c)) = iter.next() {
        if c == '\\' {
            if let Some((_, next)) = iter.next() {
                if matches!(next, '$' | '`' | '\\') || (in_double_quotes && next == '"') {
                    inner.push(next);
                } else {
                    inner.push('\\');
                    inner.push(next);
                }
            } else {
                inner.push('\\');
            }
        } else if c == '`' {
            return Some((inner, start + idx + 1));
        } else {
            inner.push(c);
        }
    }
    state.invalid(
        DiagnosticKind::UnterminatedSubstitution,
        base_offset + start,
        "unterminated backtick substitution",
    );
    None
}

fn extract_substitutions(
    word: &str,
    base_offset: usize,
    state: &mut ParseState,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut quote: Option<LexCtx> = None;
    let mut pos = 0usize;
    while pos < word.len() && !state.aborted {
        let mut iter = word[pos..].char_indices();
        let Some((_, c)) = iter.next() else { break };
        let next_pos = pos + c.len_utf8();
        let next_char = iter.next().map(|(_, ch)| ch);
        match quote {
            Some(LexCtx::Single) => {
                if c == '\'' {
                    quote = None;
                }
                pos = next_pos;
            }
            Some(LexCtx::AnsiC) => {
                if c == '\\' {
                    pos = next_char.map_or(next_pos, |ch| next_pos + ch.len_utf8());
                } else {
                    if c == '\'' {
                        quote = None;
                    }
                    pos = next_pos;
                }
            }
            Some(LexCtx::Double) | None => {
                let in_double = quote == Some(LexCtx::Double);
                if c == '\\' {
                    pos = next_char.map_or(next_pos, |ch| next_pos + ch.len_utf8());
                } else if in_double && c == '"' {
                    quote = None;
                    pos = next_pos;
                } else if !in_double && c == '$' && next_char == Some('\'') {
                    quote = Some(LexCtx::AnsiC);
                    pos = next_pos + 1;
                } else if !in_double && c == '\'' {
                    quote = Some(LexCtx::Single);
                    pos = next_pos;
                } else if !in_double && c == '"' {
                    quote = Some(LexCtx::Double);
                    pos = next_pos;
                } else if (c == '$' || (!in_double && matches!(c, '<' | '>')))
                    && next_char == Some('(')
                {
                    let inner_start = next_pos + 1;
                    let Some((inner, after)) =
                        scan_paren_subst(word, inner_start, base_offset, state)
                    else {
                        break;
                    };
                    out.push((inner, base_offset + inner_start));
                    pos = after;
                } else if c == '`' {
                    if let Some((inner, after)) =
                        scan_backtick(word, next_pos, base_offset, in_double, state)
                    {
                        out.push((inner, base_offset + next_pos));
                        pos = after;
                    } else {
                        pos = next_pos;
                    }
                } else {
                    pos = next_pos;
                }
            }
            _ => pos = next_pos,
        }
    }
    out
}

fn extract_heredoc_substitutions(
    body: &str,
    base_offset: usize,
    state: &mut ParseState,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() && !state.aborted {
        let mut iter = body[pos..].char_indices();
        let Some((_, c)) = iter.next() else { break };
        let next_pos = pos + c.len_utf8();
        let next_char = iter.next().map(|(_, ch)| ch);
        if c == '\\' {
            pos = next_char.map_or(next_pos, |ch| next_pos + ch.len_utf8());
        } else if c == '$' && next_char == Some('(') {
            let inner_start = next_pos + 1;
            let Some((inner, after)) = scan_paren_subst(body, inner_start, base_offset, state)
            else {
                break;
            };
            out.push((inner, base_offset + inner_start));
            pos = after;
        } else if c == '`' {
            if let Some((inner, after)) = scan_backtick(body, next_pos, base_offset, false, state) {
                out.push((inner, base_offset + next_pos));
                pos = after;
            } else {
                pos = next_pos;
            }
        } else {
            pos = next_pos;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first_simple(n: &Node) -> &Command {
        match n {
            Node::Simple(c) => c,
            Node::Pipe(p) => first_simple(&p.first),
            Node::List { first, .. } => first_simple(first),
            Node::Background(s) | Node::Subshell(s) | Node::Redirect { node: s, .. } => {
                first_simple(s)
            }
            Node::Unsupported { inner: Some(s), .. } => first_simple(s),
            Node::Unsupported { inner: None, .. } => panic!("unsupported node with no inner"),
        }
    }

    #[test]
    fn parses_and_pipeline() {
        let res = parse_result("npm install react && npm run build | tee log.txt");
        assert_eq!(res.status.completeness, Completeness::Complete);
        match &res.ast {
            Node::List { first, rest } => {
                assert_eq!(first_simple(first).program, "npm");
                assert_eq!(rest.len(), 1);
                assert_eq!(rest[0].op, ListOp::And);
                match &rest[0].node {
                    Node::Pipe(p) => {
                        assert_eq!(first_simple(&p.first).program, "npm");
                        assert_eq!(p.stages.len(), 1);
                        assert_eq!(p.stages[0].kind, PipeKind::Stdout);
                        assert_eq!(first_simple(&p.stages[0].node).program, "tee");
                        assert!(first_simple(&p.stages[0].node).redirects.is_empty());
                    }
                    other => panic!("expected pipe, got {other:?}"),
                }
            }
            other => panic!("expected List, got {other:?}"),
        }
    }

    #[test]
    fn parses_typed_redirections_and_descriptors() {
        let cases = [
            (
                "cmd >file",
                None,
                RedirectKind::Write,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd >>file",
                None,
                RedirectKind::Append,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd <file",
                None,
                RedirectKind::Read,
                RedirectTarget::Path("file".into()),
                false,
            ),
            (
                "cmd <>file",
                None,
                RedirectKind::ReadWrite,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd 2>file",
                Some(2),
                RedirectKind::Write,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd 2>&1",
                Some(2),
                RedirectKind::DuplicateOutput,
                RedirectTarget::Fd(1),
                false,
            ),
            (
                "cmd 1>&2",
                Some(1),
                RedirectKind::DuplicateOutput,
                RedirectTarget::Fd(2),
                false,
            ),
            (
                "cmd 2>&-",
                Some(2),
                RedirectKind::CloseFd,
                RedirectTarget::Close,
                false,
            ),
            (
                "cmd &>file",
                None,
                RedirectKind::WriteAll,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd &>>file",
                None,
                RedirectKind::AppendAll,
                RedirectTarget::Path("file".into()),
                true,
            ),
            (
                "cmd >|file",
                None,
                RedirectKind::Clobber,
                RedirectTarget::Path("file".into()),
                true,
            ),
        ];
        for (line, fd, kind, target, writes) in cases {
            let res = parse_result(line);
            assert_eq!(res.status.completeness, Completeness::Complete, "{line}");
            assert!(res.status.features.redirect, "{line}");
            let c = first_simple(&res.ast);
            assert_eq!(c.program, "cmd", "{line}");
            assert!(c.args.is_empty(), "{line}: {:?}", c.args);
            assert_eq!(c.redirects.len(), 1, "{line}");
            assert_eq!(c.redirects[0].source_fd, fd, "{line}");
            assert_eq!(c.redirects[0].kind, kind, "{line}");
            assert_eq!(c.redirects[0].target, target, "{line}");
            assert_eq!(c.redirects[0].writes_file(), writes, "{line}");
        }
    }

    #[test]
    fn fd_dup_requires_word_boundary_and_flushes_adjacent_words() {
        let res = parse_result("echo hi >&0out.txt");
        let c = first_simple(&res.ast);
        assert_eq!(c.program, "echo");
        assert_eq!(c.args, ["hi"]);
        assert_eq!(c.redirects.len(), 1);
        assert_eq!(c.redirects[0].kind, RedirectKind::WriteAll);
        assert!(c.redirects[0].writes_file());
        assert_eq!(c.redirects[0].path(), Some("0out.txt"));

        let adj = parse_result("echo hi>&2");
        let c = first_simple(&adj.ast);
        assert_eq!(c.args, ["hi"]);
        assert_eq!(c.redirects.len(), 1);
        assert_eq!(c.redirects[0].kind, RedirectKind::DuplicateOutput);
        assert_eq!(c.redirects[0].target, RedirectTarget::Fd(2));
        assert!(!c.redirects[0].writes_file());
    }

    #[test]
    fn pipe_stderr_is_typed_and_distinct_from_filesystem_redirect() {
        let plain = parse_result("cmd1 | cmd2");
        assert!(!plain.status.features.redirect);
        assert!(!plain.status.features.pipe_stderr);
        let Node::Pipe(p) = &plain.ast else {
            panic!("expected Pipe")
        };
        assert_eq!(p.stages[0].kind, PipeKind::Stdout);

        let stderr = parse_result("cmd1 |& cmd2");
        assert!(!stderr.status.features.redirect);
        assert!(stderr.status.features.pipe_stderr);
        let Node::Pipe(p) = &stderr.ast else {
            panic!("expected Pipe")
        };
        assert_eq!(p.stages[0].kind, PipeKind::StdoutAndStderr);
    }

    #[test]
    fn heredoc_metadata_order_termination_and_herestring_distinction() {
        let quoted = parse_result("cat <<'EOF'\nit's ok\nEOF\nrm -rf /");
        assert_eq!(quoted.status.completeness, Completeness::Complete);
        let Node::List { first, rest } = &quoted.ast else {
            panic!("expected List")
        };
        let cat = first_simple(first);
        assert_eq!(cat.heredocs.len(), 1);
        assert_eq!(cat.heredocs[0].delimiter, "EOF");
        assert!(cat.heredocs[0].quoted);
        assert!(!cat.heredocs[0].strip_tabs);
        assert!(cat.heredocs[0].terminated);
        assert!(cat.heredocs[0].substitutions.is_empty());
        assert_eq!(first_simple(&rest[0].node).program, "rm");

        let tab_stripped = parse_result("cat <<-END\n\thello\n\t\tEND\n");
        let cat = first_simple(&tab_stripped.ast);
        assert_eq!(cat.heredocs.len(), 1);
        assert!(cat.heredocs[0].strip_tabs);
        assert!(cat.heredocs[0].terminated);

        let multi = parse_result("cmd <<A <<B\nfirst\nA\nsecond\nB");
        let cmd = first_simple(&multi.ast);
        assert_eq!(cmd.heredocs.len(), 2);
        assert_eq!(cmd.heredocs[0].delimiter, "A");
        assert_eq!(cmd.heredocs[1].delimiter, "B");
        assert!(cmd.heredocs.iter().all(|h| h.terminated));

        let missing = parse_result("cat <<EOF\nno terminator");
        assert_eq!(missing.status.completeness, Completeness::Invalid);
        assert!(!first_simple(&missing.ast).heredocs[0].terminated);

        let hs = parse_result("cat <<< \"hello $(pwd)\"");
        let c = first_simple(&hs.ast);
        assert!(c.heredocs.is_empty());
        assert_eq!(c.redirects[0].kind, RedirectKind::HereString);
        assert!(c.has_substitution);
    }

    #[test]
    fn subshell_redirects_and_substitutions_are_preserved() {
        let res = parse_result("(echo hi) > /etc/passwd && rm -rf /");
        assert_eq!(res.status.completeness, Completeness::Complete);
        let Node::List { first, rest } = &res.ast else {
            panic!("expected List")
        };
        match first.as_ref() {
            Node::Redirect {
                node, redirects, ..
            } => {
                assert!(matches!(node.as_ref(), Node::Subshell(_)));
                assert_eq!(redirects[0].path(), Some("/etc/passwd"));
                assert!(redirects[0].writes_file());
            }
            other => panic!("expected Redirect, got {other:?}"),
        }
        assert_eq!(first_simple(&rest[0].node).program, "rm");
    }

    #[test]
    fn assignments_are_structured_and_not_confused_with_program() {
        let res = parse_result("FOO=1 BAR=baz rm -rf /");
        assert!(res.status.features.env_assignment);
        assert!(res.status.features.dynamic);
        let c = first_simple(&res.ast);
        assert_eq!(c.program, "rm");
        assert_eq!(c.args, ["-rf", "/"]);
        assert_eq!(c.assignments.len(), 2);
        assert_eq!(c.assignments[0].name, "FOO");
        assert_eq!(c.assignments[0].value, "1");
        assert_eq!(c.assignments[1].name, "BAR");
        assert_eq!(c.assignments[1].value, "baz");
    }

    #[test]
    fn lex_depth_and_shared_parse_budget_fail_closed() {
        let deep_quotes = format!("{}{}{}", "$(".repeat(40), "pwd", ")".repeat(40));
        let res = parse_result(&deep_quotes);
        assert_eq!(res.status.completeness, Completeness::ResourceLimitExceeded);

        // Long `;` chain must not stack overflow and must enforce max_tokens / max_ast_nodes.
        let long_chain = vec!["pwd"; 3_000].join("; ");
        let res = parse_result(&long_chain);
        assert_eq!(res.status.completeness, Completeness::ResourceLimitExceeded);

        // Custom small budget enforces shared limits across nested substitutions.
        let limits = ParseLimits {
            max_substitutions: 2,
            ..ParseLimits::default()
        };
        let res = parse_with_limits("echo $(a) $(b) $(c)", limits);
        assert_eq!(res.status.completeness, Completeness::ResourceLimitExceeded);

        // Large here-doc body hits max_heredoc_bytes.
        let hd_limits = ParseLimits {
            max_heredoc_bytes: 16,
            ..ParseLimits::default()
        };
        let res = parse_with_limits("cat <<EOF\n01234567890123456789\nEOF", hd_limits);
        assert_eq!(res.status.completeness, Completeness::ResourceLimitExceeded);

        // Oversized input hits max_input_bytes.
        let huge = "a".repeat(70 * 1024);
        let res = parse_result(&huge);
        assert_eq!(res.status.completeness, Completeness::ResourceLimitExceeded);
    }

    #[test]
    fn malformed_redirect_does_not_swallow_following_operator() {
        let res = parse_result("cat < | echo hi");
        assert_eq!(res.status.completeness, Completeness::Invalid);
        assert!(res.status.features.dynamic);
        match &res.ast {
            Node::Pipe(p) => {
                assert_eq!(first_simple(&p.first).redirects[0].path(), Some(""));
                assert_eq!(first_simple(&p.stages[0].node).program, "echo");
            }
            other => panic!("expected Pipe, got {other:?}"),
        }
    }

    #[test]
    fn deterministic_mutation_fuzz_smoke_never_panics_or_returns_complete_on_limits() {
        // Pure-stable deterministic PRNG (xorshift64*) exercising arbitrary
        // combinations of shell operators, quotes, substitutions, heredocs,
        // descriptors, and UTF-8.
        let alphabet: &[&str] = &[
            " ", "\t", "\n", "a", "rm", "-rf", "/", ";", "&&", "||", "&", "|", "|&", "(", ")",
            "$(", "`", "'", "\"", "$'", "\\", ">", ">>", "<", "<>", ">|", "&>", "&>>", "2>&1",
            "2>&-", ">&0x", "<<EOF\n", "\nEOF\n", "<<-E\n", "<<<", "<(", ">(", "#", "FOO=", "if ",
            "then ", "fi", "{ ", " }", "中", "\0",
        ];
        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next_u64 = || {
            seed ^= seed >> 12;
            seed ^= seed << 25;
            seed ^= seed >> 27;
            seed.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let limits = ParseLimits {
            max_input_bytes: 2048,
            max_tokens: 256,
            max_ast_nodes: 256,
            max_lex_depth: 12,
            max_parse_depth: 12,
            max_substitutions: 24,
            max_heredoc_bytes: 512,
            max_redirects: 24,
        };
        for _ in 0..2_000 {
            let parts = (next_u64() % 48) as usize;
            let mut input = String::new();
            for _ in 0..parts {
                let tok = alphabet[(next_u64() as usize) % alphabet.len()];
                input.push_str(tok);
            }
            let r1 = parse_with_limits(&input, limits);
            let r2 = parse_with_limits(&input, limits);
            assert_eq!(r1, r2, "parser must be deterministic for {input:?}");
            if input.len() > limits.max_input_bytes {
                assert_eq!(r1.status.completeness, Completeness::ResourceLimitExceeded);
            }
        }
    }
}
