//! `office_*` — office-document tools, thin wrappers over `officecli`.
//!
//! Registered only into the `office` agent-mode registry (see `Engine::new`),
//! not the shared `with_builtins` set — they would just be noise in the
//! programming modes. Each spec runs `officecli <cmd> --json` through the same
//! `ctx.sandbox()` pipeline as `bash`,
//! so the permission gate, audit tier and sandbox policy all apply unchanged.
//!
//! `officecli` speaks OpenXML directly: `get`/`query` read, `set`/`add`/
//! `remove`/`move`/`batch`/`merge`/`import` mutate, `open`/`close`/`save` manage
//! the resident process that keeps a document warm across calls, `view`
//! renders a preview, `validate` checks the OpenXML schema, `help` exposes the
//! element property schema, `load_skill` prints a format-specific ruleset,
//! `raw`/`raw-set` is the L3 escape hatch for edits no L2 verb can express.
//! `office_exec` passes a verbatim argv as the last-resort fallback so every
//! officecli verb is reachable without the `bash` tool. All file paths are
//! `ctx.resolve`d before they reach the CLI, so a document can never escape
//! the workspace.

use std::sync::Arc;
use std::time::Duration;

use futures::FutureExt;
use serde::Deserialize;

use agent_capabilities::{PathScope, RootAccess, SandboxCtx, WorkspaceCtx};
use agent_tool::{schema_for, ToolError, ToolResult, ToolSpec};
use agent_tools_shell::sandbox_cfg::{prepare, prepare_argv};

const MAX_OUTPUT_CHARS: usize = 20 * 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);

/// A host-supplied executable, shared with child tool contexts. The host
/// chooses the installation directory. Never accept this path from tool args.
pub struct OfficeCli(String);

impl OfficeCli {
    pub fn from_path(path: &std::path::Path) -> Option<Self> {
        if !path.is_absolute() {
            return None;
        }
        let metadata = path.symlink_metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o111 == 0 {
                return None;
            }
        }
        Some(Self(path.to_str()?.to_owned()))
    }
}

/// Whether the external `officecli` binary is discoverable on `PATH` or in the
/// standard user/Homebrew bin directories that GUI launches omit from `PATH`
/// (matching `agent_sandbox::env_sanitize::rebuild_path`).
pub fn is_available() -> bool {
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    #[cfg(target_os = "macos")]
    {
        dirs.push(std::path::PathBuf::from("/opt/homebrew/bin"));
        dirs.push(std::path::PathBuf::from("/usr/local/bin"));
    }
    if let Some(home) = dirs::home_dir() {
        dirs.push(home.join(".local/bin"));
        dirs.push(home.join(".cargo/bin"));
    }
    #[cfg(windows)]
    let exts: Vec<String> = std::env::var("PATHEXT")
        .unwrap_or_else(|_| ".EXE;.CMD;.BAT;.COM".into())
        .split(';')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();
    for dir in dirs {
        #[cfg(windows)]
        {
            for ext in &exts {
                let candidate = dir.join(format!("officecli{ext}"));
                if candidate.is_file() {
                    return true;
                }
            }
        }
        #[cfg(not(windows))]
        {
            use std::os::unix::fs::PermissionsExt;
            let candidate = dir.join("officecli");
            if candidate
                .metadata()
                .is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
            {
                return true;
            }
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Shared exec helper
// ---------------------------------------------------------------------------

/// Run `officecli <args…> --json` in the sandbox, returning stdout (folded).
/// stderr / non-zero exit → `ToolError::Failed` carrying officecli's own
/// message so the model can self-correct.
async fn run<C: WorkspaceCtx + SandboxCtx>(
    ctx: Arc<C>,
    argv: Vec<String>,
    timeout: Duration,
) -> Result<ToolResult, ToolError> {
    // Keep writes synchronous: sandbox teardown kills background residents.
    // Disable background update checks for the host-managed copy.
    let output = if let Some(cli) = ctx.service::<OfficeCli>() {
        let args = &argv[1..];
        let (_, mut cfg) = prepare_argv(&*ctx, &cli.0, args, timeout)?;
        cfg.env_vars.extend([
            ("OFFICECLI_NO_AUTO_RESIDENT".into(), "1".into()),
            ("OFFICECLI_SKIP_UPDATE".into(), "1".into()),
        ]);
        // Use the same sandbox and private workspace view, without shell
        // parsing, PATH lookup or platform-specific quoting.
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        ctx.spawn_process(&cfg, &cli.0, &args)?
            .output(Duration::from_secs(cfg.timeout_secs))
            .await
            .map_err(ToolError::from)?
    } else {
        // Hosts without a bundled executable retain sandbox PATH resolution.
        let cmd = format!("OFFICECLI_NO_AUTO_RESIDENT=1 {}", shell_join(&argv));
        let (_, cfg) = prepare(&*ctx, &cmd, timeout)?;
        ctx.run_command(&cmd, &[], &cfg).await?
    };

    if output.is_timeout {
        return Err(ToolError::Failed(format!(
            "officecli timed out after {}s — the resident may be holding the file open",
            timeout.as_secs()
        )));
    }
    if output.status != 0 {
        let mut msg = format!(
            "officecli failed (exit {}):\n{}",
            output.status, output.stderr
        );
        if !output.stdout.is_empty() {
            msg.push_str("\nstdout: ");
            msg.push_str(&output.stdout);
        }
        // `batch` is atomic by default: items that reported `succeeded` were
        // rolled back together with the failures — the model often misses this
        // and tries to "fix" operations that are already gone.
        if output.stdout.contains("\"atomicRolledBack\": true")
            || output.stdout.contains("\"atomicRolledBack\":true")
        {
            msg.push_str(
                "\nNote: the batch is atomic — every item (including the ones \
                 that reported \"succeeded\") was rolled back; the file is \
                 unchanged. Fix the failing items and re-run the batch.",
            );
        }
        return Err(ToolError::Failed(msg));
    }
    let mut content = output.stdout;
    if !output.stderr.is_empty() {
        content.push_str("\n── stderr ──\n");
        content.push_str(&output.stderr);
    }
    Ok(ToolResult::text(fold(&content)))
}

/// Join argv into one shell line, quoting args that need it (paths with
/// spaces, JSON `props` maps). Single-quote everything non-trivial.
fn shell_join(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            // An empty token must still be quoted: a bare nothing vanishes and
            // every later positional argument shifts one slot left.
            if !a.is_empty()
                && a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:@".contains(c))
            {
                a.clone()
            } else {
                format!("'{}'", a.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn fold(s: &str) -> String {
    if s.len() <= MAX_OUTPUT_CHARS {
        return s.to_string();
    }
    let head = MAX_OUTPUT_CHARS * 3 / 10;
    let tail = MAX_OUTPUT_CHARS - head;
    let mut out = String::with_capacity(MAX_OUTPUT_CHARS + 80);
    out.push_str(agent_tools_shell::util::head(s, head));
    out.push_str(&format!(
        "\n… [truncated {} bytes] …\n",
        s.len() - head - tail
    ));
    out.push_str(agent_tools_shell::util::tail(s, tail));
    out
}

/// Resolve a model-supplied file path for reading (workspace or any linked root).
fn resolve_read_file<C: WorkspaceCtx>(ctx: &Arc<C>, file: &str) -> Result<String, ToolError> {
    Ok(ctx.resolve_read(file)?.display().to_string())
}

/// Resolve a model-supplied file path for writing (workspace or read-write linked root).
fn resolve_write_file<C: WorkspaceCtx>(ctx: &Arc<C>, file: &str) -> Result<String, ToolError> {
    Ok(ctx.resolve(file)?.display().to_string())
}

fn is_file_prop_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "src"
            | "image"
            | "picture"
            | "file"
            | "media"
            | "source"
            | "csv"
            | "background-image"
            | "background_image"
    )
}

fn is_remote_or_data_uri(val: &str) -> bool {
    let lower = val.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("data:")
}

/// Validate and normalize any host file paths inside a `--prop` map so an
/// unconfined `officecli` run cannot embed arbitrary files from outside the
/// granted workspace / linked roots.
fn sanitize_props<C: WorkspaceCtx>(
    ctx: &Arc<C>,
    props: &std::collections::BTreeMap<String, serde_json::Value>,
) -> Result<std::collections::BTreeMap<String, serde_json::Value>, ToolError> {
    let mut out = props.clone();
    for (k, v) in out.iter_mut() {
        if !is_file_prop_key(k) {
            continue;
        }
        if let Some(raw) = v.as_str() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_remote_or_data_uri(trimmed) {
                continue;
            }
            let resolved = resolve_read_file(ctx, trimmed)?;
            *v = serde_json::Value::String(resolved);
        }
    }
    Ok(out)
}

/// Validate and normalize file-embedding paths inside `office_batch` commands JSON.
fn sanitize_batch_commands<C: WorkspaceCtx>(
    ctx: &Arc<C>,
    commands: &serde_json::Value,
) -> Result<serde_json::Value, ToolError> {
    let mut cloned = commands.clone();
    if let Some(items) = cloned.as_array_mut() {
        for item in items {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            if let Some(props) = obj.get_mut("props").and_then(|v| v.as_object_mut()) {
                for (k, v) in props.iter_mut() {
                    if !is_file_prop_key(k) {
                        continue;
                    }
                    if let Some(raw) = v.as_str() {
                        let trimmed = raw.trim();
                        if trimmed.is_empty() || is_remote_or_data_uri(trimmed) {
                            continue;
                        }
                        *v = serde_json::Value::String(resolve_read_file(ctx, trimmed)?);
                    }
                }
            }
            for (k, v) in obj.iter_mut() {
                if !is_file_prop_key(k) {
                    continue;
                }
                if let Some(raw) = v.as_str() {
                    let trimmed = raw.trim();
                    if trimmed.is_empty() || is_remote_or_data_uri(trimmed) {
                        continue;
                    }
                    *v = serde_json::Value::String(resolve_read_file(ctx, trimmed)?);
                }
            }
        }
    }
    Ok(cloned)
}

fn timeout_of(secs: Option<u64>) -> Duration {
    secs.map(Duration::from_secs)
        .unwrap_or(DEFAULT_TIMEOUT)
        .min(Duration::from_secs(600))
}

// ---------------------------------------------------------------------------
// Arg shapes — one per verb group. `props` carries the --prop key/values.
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct FileArgs {
    /// Path to the .docx/.xlsx/.pptx file (workspace-relative or absolute).
    file: String,
    /// Optional timeout in seconds (default 120, max 600).
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GetArgs {
    /// Path to the document file.
    file: String,
    /// Node path inside the document (default `/` — the whole tree root).
    path: Option<String>,
    /// How many levels of children to expand (default 1).
    depth: Option<u32>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct QueryArgs {
    /// Path to the document file.
    file: String,
    /// CSS-like selector to query elements (e.g. `table`, `slide > shape`).
    selector: String,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SetArgs {
    /// Path to the document file.
    file: String,
    /// Node path to modify.
    path: String,
    /// Properties to set — key→value map (each becomes `--prop k=v`).
    props: std::collections::BTreeMap<String, serde_json::Value>,
    /// Restrict the set to text matching this literal/regex — `--find`.
    find: Option<String>,
    /// Replacement text — `--replace` (needs `find`; use path `/` for
    /// whole-document find&replace).
    replace: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct AddArgs {
    /// Path to the document file.
    file: String,
    /// Parent node path the new element is added under.
    parent: String,
    /// Element type to create (e.g. `shape`, `paragraph`, `row`, `slide`).
    /// Omit when cloning via `from`.
    #[serde(rename = "type")]
    elem_type: Option<String>,
    /// Initial properties — key→value map.
    props: Option<std::collections::BTreeMap<String, serde_json::Value>>,
    /// Insert after this anchor path — `--after` (accepts `find:<text>`).
    after: Option<String>,
    /// Insert before this anchor path — `--before` (accepts `find:<text>`).
    before: Option<String>,
    /// 0-based position inside the parent — `--index`.
    index: Option<i64>,
    /// Clone this existing element instead of creating a blank one — `--from`.
    from: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RemoveArgs {
    /// Path to the document file.
    file: String,
    /// Node path to remove.
    path: String,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct MoveArgs {
    /// Path to the document file.
    file: String,
    /// Node path to move.
    path: String,
    /// New parent path (`to`), or position anchor (`after`/`before`).
    to: Option<String>,
    after: Option<String>,
    before: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct BatchArgs {
    /// Path to the document file.
    file: String,
    /// JSON array of command objects — each `{"command":"<verb>", ...args}`
    /// (sibling fields, not a CLI string). Runs as one open/save cycle.
    commands: serde_json::Value,
    /// Abort on the first failed command — `--stop-on-error`.
    stop_on_error: Option<bool>,
    /// Bypass document protection — `--force`.
    force: Option<bool>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct MergeArgs {
    /// Template document (with `{{key}}` placeholders).
    template: String,
    /// Output document path to write.
    output: String,
    /// JSON object of placeholder→value for the merge.
    data: serde_json::Value,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ImportArgs {
    /// Target .xlsx file.
    file: String,
    /// Parent path inside the workbook to import into.
    parent: String,
    /// CSV/TSV source file to import.
    source: String,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct CreateArgs {
    /// Output file — extension picks the format (.docx/.xlsx/.pptx).
    file: String,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ViewArgs {
    /// Path to the document file.
    file: String,
    /// View mode: `text` (default), `annotated`, `outline`, `stats`,
    /// `issues`, `html`, `svg`, `screenshot`, `pdf`, `forms`.
    mode: Option<String>,
    /// Single page/slide index — `--page` (screenshot, docx html).
    page: Option<u32>,
    /// First page/slide — `--start` (text/svg ranges).
    start: Option<u32>,
    /// Last page/slide — `--end` (text/svg ranges).
    end: Option<u32>,
    /// Not accepted — this tool is read-only. Use `office_exec` for an
    /// output file (screenshot/svg/pdf). Kept so an old call gets a clear
    /// error instead of a silent drop.
    output: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct HelpArgs {
    /// Topic path, e.g. `pptx shape`, `docx paragraph`, `xlsx cell`,
    /// `pptx add chart`, `docx set run`. Empty = the full command index.
    topic: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SkillArgs {
    /// Specialized ruleset to print: `word`, `pptx`, `excel`, `pitch-deck`,
    /// `morph-ppt`, `morph-ppt-3d`, `academic-paper`, `financial-model`,
    /// `data-dashboard`. Load ONE per artifact.
    name: String,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RawArgs {
    /// Path to the document file.
    file: String,
    /// Document part, e.g. `slide1.xml` (see `office_help` topic `pptx raw`).
    part: String,
    /// XPath to act on — when present together with `action`/`xml` this runs
    /// `raw-set`; otherwise it runs the read-only `raw` dump.
    xpath: Option<String>,
    /// `raw-set` action: `append`, `prepend`, `insertbefore`, `insertafter`,
    /// `replace`, `remove`, `setattr`.
    action: Option<String>,
    /// XML payload for `raw-set`.
    xml: Option<String>,
    timeout_secs: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ExecArgs {
    /// Raw officecli argv (everything after the binary name), e.g.
    /// `["help","pptx","shape"]`, `["dump","deck.pptx","/"]`,
    /// `["mark","deck.pptx","/slide[1]/shape[2]","--prop","find=draft"]`.
    /// `--json` is appended automatically; verbs that don't take it are rare —
    /// if one rejects the flag, report the error instead of falling back to
    /// `bash`.
    args: Vec<String>,
    timeout_secs: Option<u64>,
}

// ---------------------------------------------------------------------------
// Specs — the whole family registered together for the office registry.
// ---------------------------------------------------------------------------

/// Every `office_*` spec. The engine registers the returned vec into the
/// office registry — keeping them out of the shared builtin set.
/// Resident-mode lifecycle verbs (`open`/`save`/`close`) are omitted because
/// `OFFICECLI_NO_AUTO_RESIDENT=1` persists every write directly to disk.
pub fn specs<C: WorkspaceCtx + SandboxCtx>() -> Vec<ToolSpec<C>> {
    vec![
        office_create(),
        office_get(),
        office_query(),
        office_set(),
        office_add(),
        office_remove(),
        office_move(),
        office_batch(),
        office_merge(),
        office_import(),
        office_view(),
        office_validate(),
        office_help(),
        office_skill(),
        office_raw(),
        office_exec(),
    ]
}

// -- individual specs -------------------------------------------------------

fn is_sensitive_office_path(path: &str) -> bool {
    path.split(['/', '\\']).any(|part| {
        let lower = part.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            ".git"
                | ".github"
                | ".husky"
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

fn is_sensitive_office_target<C: WorkspaceCtx>(ctx: &C, path: &str) -> bool {
    is_sensitive_office_path(path)
        || ctx
            .resolve(path)
            .is_ok_and(|target| is_sensitive_office_path(&target.to_string_lossy()))
}

fn l2_write_review<C: WorkspaceCtx>(
    action: &'static str,
    file_key: &'static str,
    base_risk: agent_tool::CallRisk,
    args: &agent_tool::Args,
    ctx: &Arc<C>,
) -> agent_tool::Review {
    let file = args
        .get(file_key)
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if !file.is_empty() && is_sensitive_office_target(&**ctx, file) {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::Critical,
            action: Some("sensitive_edit".into()),
            summary: Some(format!("{action} {file}")),
            ..Default::default()
        };
    }
    agent_tool::Review {
        risk: base_risk,
        action: Some(action.into()),
        summary: (!file.is_empty()).then(|| format!("{action} {file}")),
        ..Default::default()
    }
}

fn batch_review<C: WorkspaceCtx>(args: &agent_tool::Args, ctx: &Arc<C>) -> agent_tool::Review {
    let file = args
        .get("file")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let summary = (!file.is_empty()).then(|| format!("batch {file}"));
    if !file.is_empty() && is_sensitive_office_target(&**ctx, file) {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::Critical,
            action: Some("sensitive_edit".into()),
            summary,
            ..Default::default()
        };
    }
    if args.get("force").and_then(|v| v.as_bool()) == Some(true) {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::Critical,
            action: Some("batch".into()),
            summary,
            ..Default::default()
        };
    }
    let Some(items) = args.get("commands").and_then(|v| v.as_array()) else {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::RequiresApproval,
            action: Some("batch".into()),
            summary,
            ..Default::default()
        };
    };
    let has_destructive_or_raw = items.iter().any(|item| {
        item.get("command")
            .and_then(|v| v.as_str())
            .is_some_and(|cmd| {
                matches!(
                    cmd.trim().to_ascii_lowercase().as_str(),
                    "remove" | "delete" | "raw-set" | "raw_set"
                )
            })
    });
    if has_destructive_or_raw {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::RequiresApproval,
            action: Some("destructive_edit".into()),
            summary,
            ..Default::default()
        };
    }
    if items.len() >= 50 {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::RequiresApproval,
            action: Some("bulk_edit".into()),
            summary,
            ..Default::default()
        };
    }
    agent_tool::Review {
        risk: agent_tool::CallRisk::Normal,
        action: Some("batch".into()),
        summary,
        ..Default::default()
    }
}

fn office_create<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_create",
        schema: schema_for::<CreateArgs>(
            "Create a blank Office document. The file extension picks the \
             format: .docx, .xlsx or .pptx.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("create", "file", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: CreateArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_create args: {e}")))?;
                let f = resolve_write_file(&ctx, &a.file)?;
                // `officecli create` does not create missing parent dirs —
                // the output-layout contract puts every deliverable in its
                // own `<slug>/` folder, which usually does not exist yet.
                if let Some(parent) = std::path::Path::new(&f).parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        ToolError::Failed(format!("office_create: mkdir {}: {e}", parent.display()))
                    })?;
                }
                run(
                    ctx,
                    vec!["officecli".into(), "create".into(), f, "--json".into()],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_get<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_get",
        schema: schema_for::<GetArgs>(
            "Get a document node by path (default `/` = the document root). \
             Read-only.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: GetArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_get args: {e}")))?;
                let f = resolve_read_file(&ctx, &a.file)?;
                run(
                    ctx,
                    vec![
                        "officecli".into(),
                        "get".into(),
                        f,
                        a.path.unwrap_or_else(|| "/".into()),
                        "--depth".into(),
                        a.depth.unwrap_or(1).to_string(),
                        "--json".into(),
                    ],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_query<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_query",
        schema: schema_for::<QueryArgs>(
            "Query document elements with a CSS-like selector. Read-only.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: QueryArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_query args: {e}")))?;
                let f = resolve_read_file(&ctx, &a.file)?;
                run(
                    ctx,
                    vec![
                        "officecli".into(),
                        "query".into(),
                        f,
                        a.selector,
                        "--json".into(),
                    ],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_set<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_set",
        schema: schema_for::<SetArgs>(
            "Modify a document node's properties (`props` becomes `--prop k=v`).",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("set", "file", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: SetArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_set args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                let props = sanitize_props(&ctx, &a.props)?;
                let mut argv = vec!["officecli".into(), "set".into(), file, a.path.clone()];
                if let Some(f) = a.find {
                    argv.extend(["--find".into(), f]);
                }
                if let Some(r) = a.replace {
                    argv.extend(["--replace".into(), r]);
                }
                push_props(&mut argv, &props);
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_add<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_add",
        schema: schema_for::<AddArgs>(
            "Add a new element (shape/paragraph/row/slide…) under a parent path.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("add", "file", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: AddArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_add args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                let props = a
                    .props
                    .as_ref()
                    .map(|p| sanitize_props(&ctx, p))
                    .transpose()?;
                let mut argv = vec!["officecli".into(), "add".into(), file, a.parent];
                if let Some(t) = a.elem_type {
                    argv.extend(["--type".into(), t]);
                }
                if let Some(x) = a.after {
                    argv.extend(["--after".into(), x]);
                }
                if let Some(x) = a.before {
                    argv.extend(["--before".into(), x]);
                }
                if let Some(i) = a.index {
                    argv.extend(["--index".into(), i.to_string()]);
                }
                if let Some(f) = a.from {
                    argv.extend(["--from".into(), f]);
                }
                if let Some(p) = props {
                    push_props(&mut argv, &p);
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_remove<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_remove",
        schema: schema_for::<RemoveArgs>("Remove an element from the document."),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review(
                "remove",
                "file",
                agent_tool::CallRisk::RequiresApproval,
                args,
                ctx,
            )
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: RemoveArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_remove args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                run(
                    ctx,
                    vec![
                        "officecli".into(),
                        "remove".into(),
                        file,
                        a.path,
                        "--json".into(),
                    ],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_move<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_move",
        schema: schema_for::<MoveArgs>(
            "Move an element to a new parent (`to`) or position (`after`/`before`).",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("move", "file", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: MoveArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_move args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                let mut argv = vec!["officecli".into(), "move".into(), file, a.path];
                if let Some(t) = a.to {
                    argv.extend(["--to".into(), t]);
                }
                if let Some(x) = a.after {
                    argv.extend(["--after".into(), x]);
                }
                if let Some(x) = a.before {
                    argv.extend(["--before".into(), x]);
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_batch<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_batch",
        schema: schema_for::<BatchArgs>(
            "Run many document edits in one pass. `commands` is a JSON array of \
             objects like `{\"command\":\"add\",\"parent\":\"/slide[1]\",\"type\":\"shape\",\"props\":{...}}`.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| batch_review(args, ctx))),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: BatchArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_batch args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                let commands = sanitize_batch_commands(&ctx, &a.commands)?;
                let cmds = serde_json::to_string(&commands)
                    .map_err(|e| ToolError::Args(format!("office_batch commands: {e}")))?;
                let mut argv = vec![
                    "officecli".into(),
                    "batch".into(),
                    file,
                    "--commands".into(),
                    cmds,
                ];
                if a.stop_on_error == Some(true) {
                    argv.push("--stop-on-error".into());
                }
                if a.force == Some(true) {
                    argv.push("--force".into());
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_merge<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_merge",
        schema: schema_for::<MergeArgs>(
            "Merge a template (with {{key}} placeholders) with JSON `data` into \
             `output`.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("merge", "output", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: MergeArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_merge args: {e}")))?;
                let template = resolve_read_file(&ctx, &a.template)?;
                let output = resolve_write_file(&ctx, &a.output)?;
                if let Some(parent) = std::path::Path::new(&output).parent() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        ToolError::Failed(format!("office_merge: mkdir {}: {e}", parent.display()))
                    })?;
                }
                let data = serde_json::to_string(&a.data)
                    .map_err(|e| ToolError::Args(format!("office_merge data: {e}")))?;
                run(
                    ctx,
                    vec![
                        "officecli".into(),
                        "merge".into(),
                        template,
                        output,
                        "--data".into(),
                        data,
                        "--json".into(),
                    ],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_import<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_import",
        schema: schema_for::<ImportArgs>(
            "Import CSV/TSV `source` into an .xlsx sheet at `parent`.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::WorkspaceMutation,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, ctx| {
            l2_write_review("import", "file", agent_tool::CallRisk::Normal, args, ctx)
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: ImportArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_import args: {e}")))?;
                let file = resolve_write_file(&ctx, &a.file)?;
                let source = resolve_read_file(&ctx, &a.source)?;
                run(
                    ctx,
                    vec![
                        "officecli".into(),
                        "import".into(),
                        file,
                        a.parent,
                        source,
                        "--json".into(),
                    ],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

/// Reject any `office_view` call that would write a file. Kept separate from
/// the exec closure so the rule is testable without a tool context.
fn view_read_only(a: &ViewArgs) -> Result<(), ToolError> {
    if a.output.is_some() {
        return Err(ToolError::Args(
            "office_view is read-only and cannot write `output`. To save a \
             rendered file, use office_exec with an explicit -o argv (gated \
             by approval)."
                .into(),
        ));
    }
    Ok(())
}

fn office_view<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_view",
        schema: schema_for::<ViewArgs>(
            "Render a document in a view mode (e.g. `text`, `markdown`, `grid`) \
             for reading. Read-only.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: ViewArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_view args: {e}")))?;
                // This tool is read-only and auto-runs without approval. `-o`
                // writes a file, and the shared office root means that could
                // overwrite another session's deliverable — so refuse it here.
                // Writing a render is an `office_exec` call, which is gated.
                view_read_only(&a)?;
                let file = resolve_read_file(&ctx, &a.file)?;
                let mut argv = vec!["officecli".into(), "view".into(), file];
                // `mode` is a required positional in officecli; default to text.
                argv.push(a.mode.unwrap_or_else(|| "text".into()));
                if let Some(p) = a.page {
                    argv.extend(["--page".into(), p.to_string()]);
                }
                if let Some(s) = a.start {
                    argv.extend(["--start".into(), s.to_string()]);
                }
                if let Some(e) = a.end {
                    argv.extend(["--end".into(), e.to_string()]);
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_validate<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_validate",
        schema: schema_for::<FileArgs>(
            "Validate the document against the OpenXML schema. Run before \
             delivery — any schema error must be fixed first. Read-only.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: FileArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_validate args: {e}")))?;
                let f = resolve_read_file(&ctx, &a.file)?;
                run(
                    ctx,
                    vec!["officecli".into(), "validate".into(), f, "--json".into()],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

fn office_help<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_help",
        schema: schema_for::<HelpArgs>(
            "Show officecli's element/property schema for a topic (e.g. \
             `pptx shape`, `docx paragraph`, `xlsx cell`, `pptx add chart`). \
             Use this instead of guessing property names — empty `topic` lists \
             every command and element.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: HelpArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_help args: {e}")))?;
                let mut argv = vec!["officecli".into(), "help".into()];
                if let Some(t) = a.topic {
                    argv.extend(t.split_whitespace().map(|s| s.to_string()));
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn office_skill<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_skill",
        schema: schema_for::<SkillArgs>(
            "Print a format-specific officecli ruleset (`word`, `pptx`, \
             `excel`, `pitch-deck`, `morph-ppt`, `academic-paper`, \
             `financial-model`, `data-dashboard`, …) — the layout/typography/QA \
             rules that govern one artifact. Load ONE per document.",
        ),
        readonly: true,
        class: agent_tool::ToolClass::Observation,
        network: false,
        staged: false,
        review: None,
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: SkillArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_skill args: {e}")))?;
                run(
                    ctx,
                    vec!["officecli".into(), "load_skill".into(), a.name],
                    timeout_of(a.timeout_secs),
                )
                .await
            }
            .boxed()
        }),
    }
}

impl RawArgs {
    fn writes(&self) -> bool {
        self.xpath.is_some() || self.action.is_some() || self.xml.is_some()
    }
}

fn raw_review(args: &agent_tool::Args) -> agent_tool::Review {
    let Ok(call) = serde_json::from_value::<RawArgs>(args.clone()) else {
        return agent_tool::Review {
            risk: agent_tool::CallRisk::RequiresApproval,
            action: Some("raw-set".into()),
            ..Default::default()
        };
    };
    if call.writes() {
        if is_sensitive_office_path(&call.file) {
            return agent_tool::Review {
                action: Some("sensitive_edit".into()),
                risk: agent_tool::CallRisk::Critical,
                summary: Some(format!("raw-set {}", call.file)),
                ..Default::default()
            };
        }
        return agent_tool::Review {
            action: Some("raw-set".into()),
            risk: agent_tool::CallRisk::RequiresApproval,
            summary: Some(format!("raw-set {}", call.file)),
            ..Default::default()
        };
    }
    agent_tool::Review {
        action: Some("raw".into()),
        risk: agent_tool::CallRisk::Readonly,
        ..Default::default()
    }
}

fn office_raw<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_raw",
        schema: schema_for::<RawArgs>(
            "L3 raw-XML layer. With only `part` it dumps the part's XML \
             (read-only); with `xpath` + `action` + `xml` it runs `raw-set` for \
             edits no L2 verb can express.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::Process,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, _| raw_review(args))),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: RawArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_raw args: {e}")))?;
                let file = if a.writes() {
                    resolve_write_file(&ctx, &a.file)?
                } else {
                    resolve_read_file(&ctx, &a.file)?
                };
                let mut argv = vec!["officecli".into()];
                if a.writes() {
                    argv.push("raw-set".into());
                    argv.push(file);
                    argv.push(a.part);
                    if let Some(x) = a.xpath {
                        argv.extend(["--xpath".into(), x]);
                    }
                    if let Some(ac) = a.action {
                        argv.extend(["--action".into(), ac]);
                    }
                    if let Some(x) = a.xml {
                        argv.extend(["--xml".into(), x]);
                    }
                } else {
                    argv.push("raw".into());
                    argv.push(file);
                    argv.push(a.part);
                }
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

fn has_parent_dir(raw: &str) -> bool {
    std::path::Path::new(raw)
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn is_home_path(raw: &str) -> bool {
    raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\")
}

fn is_output_flag(flag: &str) -> bool {
    matches!(flag, "-o" | "--output" | "--out")
}

fn is_input_file_flag(flag: &str) -> bool {
    matches!(
        flag,
        "-f" | "--file"
            | "-i"
            | "--input"
            | "--source"
            | "--template"
            | "--src"
            | "--image"
            | "--csv"
    )
}

fn looks_like_host_file_extension(raw: &str) -> bool {
    let Some(ext) = std::path::Path::new(raw)
        .extension()
        .and_then(|e| e.to_str())
    else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "docx"
            | "doc"
            | "xlsx"
            | "xls"
            | "pptx"
            | "ppt"
            | "pdf"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "svg"
            | "bmp"
            | "html"
            | "htm"
            | "csv"
            | "tsv"
            | "json"
            | "txt"
            | "xml"
            | "zip"
            | "md"
            | "sh"
            | "py"
            | "js"
            | "ts"
            | "env"
            | "log"
            | "tmp"
    )
}

/// Whether an absolute Unix-style path like `/body` or `/slide[1]` is an
/// in-document officecli node path rather than a host filesystem path.
/// Any path whose top-level host directory exists (e.g. `/tmp/new.docx`,
/// `/Users/.../out.pdf`, `/etc/hosts`), or that carries a host file extension,
/// or a Windows prefix path, is treated as a host path and MUST pass
/// `WorkspaceCtx` scope checks.
fn is_document_node_path(raw: &str) -> bool {
    let path = std::path::Path::new(raw);
    if !raw.starts_with('/') || looks_like_host_file_extension(raw) {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::Prefix(_)))
    {
        return false;
    }
    let mut normals = path.components().filter_map(|c| match c {
        std::path::Component::Normal(s) => Some(s),
        _ => None,
    });
    let Some(first) = normals.next() else {
        // Bare `/` is the document root.
        return true;
    };
    // If `/<first>` exists on the host filesystem (e.g. `/tmp`, `/Users`,
    // `/var`, `/etc`, `/home`, `/private`), treat it as a host path even when
    // the full leaf file does not exist yet.
    !std::path::Path::new("/").join(first).exists()
}

fn check_exec_path<C: WorkspaceCtx>(
    ctx: &Arc<C>,
    raw: &str,
    write: bool,
    allow_doc_node: bool,
) -> Result<Option<String>, ToolError> {
    if has_parent_dir(raw) || is_home_path(raw) {
        return Err(ToolError::PathEscape(raw.to_string()));
    }
    let path = std::path::Path::new(raw);
    let is_abs = path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::Prefix(_)));
    if is_abs {
        match ctx.scope_of(raw)? {
            PathScope::Workspace(p) => return Ok(Some(p.display().to_string())),
            PathScope::Linked {
                path: p,
                access: RootAccess::ReadWrite,
                ..
            } => return Ok(Some(p.display().to_string())),
            PathScope::Linked { path: p, root, .. } => {
                if write {
                    return Err(ToolError::Failed(format!(
                        "`{raw}` is in the linked workspace {} which is linked read-only — \
                         the user can grant read-write access to it",
                        root.display()
                    )));
                }
                return Ok(Some(p.display().to_string()));
            }
            PathScope::Outside(_) => {
                if allow_doc_node && is_document_node_path(raw) {
                    return Ok(None);
                }
                return Err(ToolError::PathEscape(raw.to_string()));
            }
        }
    }
    // Relative path: enforce workspace confinement (catches symlink escapes).
    if write {
        Ok(Some(resolve_write_file(ctx, raw)?))
    } else {
        Ok(Some(resolve_read_file(ctx, raw)?))
    }
}

/// Validate and normalize every `office_exec` argument against `WorkspaceCtx`.
/// Blocks `..`, `~`, non-existent host absolute paths, `-o=/abs/path` forms,
/// and symlink escapes even when process sandboxing is off, while allowing
/// in-document node paths (`/body`, `/slide[1]`) and granted linked roots.
fn validate_exec_args<C: WorkspaceCtx>(
    ctx: &Arc<C>,
    args: &[String],
) -> Result<Vec<String>, ToolError> {
    let verb = args
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let verb_writes_target = matches!(
        verb.as_str(),
        "create" | "set" | "add" | "remove" | "move" | "batch" | "merge" | "import" | "raw-set"
    );
    let mut out = Vec::with_capacity(args.len());
    let mut expect_output = false;
    let mut expect_input = false;
    let mut expect_prop = false;

    for (idx, arg) in args.iter().enumerate() {
        if expect_output {
            expect_output = false;
            let resolved = check_exec_path(ctx, arg, true, false)?.unwrap_or_else(|| arg.clone());
            out.push(resolved);
            continue;
        }
        if expect_input {
            expect_input = false;
            let resolved = check_exec_path(ctx, arg, false, false)?.unwrap_or_else(|| arg.clone());
            out.push(resolved);
            continue;
        }
        if expect_prop {
            expect_prop = false;
            if let Some((k, v)) = arg.split_once('=') {
                if is_file_prop_key(k) && !v.trim().is_empty() && !is_remote_or_data_uri(v) {
                    let resolved = resolve_read_file(ctx, v.trim())?;
                    out.push(format!("{k}={resolved}"));
                    continue;
                }
            }
            out.push(arg.clone());
            continue;
        }
        if is_output_flag(arg) {
            expect_output = true;
            out.push(arg.clone());
            continue;
        }
        if is_input_file_flag(arg) {
            expect_input = true;
            out.push(arg.clone());
            continue;
        }
        if arg == "--prop" || arg == "-p" {
            expect_prop = true;
            out.push(arg.clone());
            continue;
        }
        if let Some((flag, val)) = arg.split_once('=') {
            if is_output_flag(flag) {
                let resolved =
                    check_exec_path(ctx, val, true, false)?.unwrap_or_else(|| val.to_string());
                out.push(format!("{flag}={resolved}"));
                continue;
            }
            if is_input_file_flag(flag) {
                let resolved =
                    check_exec_path(ctx, val, false, false)?.unwrap_or_else(|| val.to_string());
                out.push(format!("{flag}={resolved}"));
                continue;
            }
            if (flag == "--prop" || flag == "-p") && val.contains('=') {
                if let Some((k, v)) = val.split_once('=') {
                    if is_file_prop_key(k) && !v.trim().is_empty() && !is_remote_or_data_uri(v) {
                        let resolved = resolve_read_file(ctx, v.trim())?;
                        out.push(format!("{flag}={k}={resolved}"));
                        continue;
                    }
                }
            }
            if is_file_prop_key(flag) && !val.trim().is_empty() && !is_remote_or_data_uri(val) {
                let resolved = resolve_read_file(ctx, val.trim())?;
                out.push(format!("{flag}={resolved}"));
                continue;
            }
            // Any other `--flag=val` whose value looks like an absolute/home/parent path.
            if has_parent_dir(val) || is_home_path(val) || std::path::Path::new(val).is_absolute() {
                if let Some(resolved) = check_exec_path(ctx, val, false, true)? {
                    out.push(format!("{flag}={resolved}"));
                    continue;
                }
            }
            out.push(arg.clone());
            continue;
        }
        // Standalone flags (`--json`, `-v`, etc.) pass through.
        if arg.starts_with('-') {
            out.push(arg.clone());
            continue;
        }
        if has_parent_dir(arg) || is_home_path(arg) {
            return Err(ToolError::PathEscape(arg.clone()));
        }
        let path = std::path::Path::new(arg);
        let is_abs = path.is_absolute()
            || path
                .components()
                .any(|c| matches!(c, std::path::Component::Prefix(_)));
        let is_file_slot = (idx == 1 && verb_writes_target)
            || (idx == 2 && verb == "merge")
            || looks_like_host_file_extension(arg);
        if is_abs {
            let write = (idx == 1 && verb_writes_target && verb != "merge")
                || (idx == 2 && verb == "merge");
            let allow_doc = !is_file_slot;
            if let Some(resolved) = check_exec_path(ctx, arg, write, allow_doc)? {
                out.push(resolved);
            } else {
                out.push(arg.clone());
            }
            continue;
        }
        if is_file_slot || arg.contains('/') || arg.contains('\\') {
            let write = (idx == 1 && verb_writes_target && verb != "merge")
                || (idx == 2 && verb == "merge");
            let resolved = check_exec_path(ctx, arg, write, false)?.unwrap_or_else(|| arg.clone());
            out.push(resolved);
            continue;
        }
        out.push(arg.clone());
    }
    if expect_output || expect_input {
        return Err(ToolError::Args(
            "office_exec: file flag missing its path argument".into(),
        ));
    }
    Ok(out)
}

fn office_exec<C: WorkspaceCtx + SandboxCtx>() -> ToolSpec<C> {
    ToolSpec {
        name: "office_exec",
        schema: schema_for::<ExecArgs>(
            "Escape hatch: run officecli with a verbatim argv for verbs no \
             dedicated `office_*` tool covers (e.g. `dump`, `mark`, `watch`, \
             `refresh`, `goto`, `plugins`). Prefer the dedicated tools — they \
             keep the call shape uniform.",
        ),
        readonly: false,
        class: agent_tool::ToolClass::Process,
        network: false,
        staged: false,
        review: Some(Arc::new(|args, _| agent_tool::Review {
            risk: agent_tool::CallRisk::RequiresApproval,
            action: args
                .get("args")
                .and_then(|a| a.get(0))
                .and_then(|v| v.as_str())
                .map(String::from),
            ..Default::default()
        })),
        cancel_aware: false,
        exec: Arc::new(|args, ctx| {
            async move {
                let a: ExecArgs = serde_json::from_value(args)
                    .map_err(|e| ToolError::Args(format!("office_exec args: {e}")))?;
                if a.args.is_empty() {
                    return Err(ToolError::Args(
                        "office_exec needs a non-empty `args` argv".into(),
                    ));
                }
                let validated = validate_exec_args(&ctx, &a.args)?;
                let mut argv = vec!["officecli".into()];
                argv.extend(validated);
                argv.push("--json".into());
                run(ctx, argv, timeout_of(a.timeout_secs)).await
            }
            .boxed()
        }),
    }
}

/// Append `--prop k=v` for each entry of a props map.
fn push_props(
    argv: &mut Vec<String>,
    props: &std::collections::BTreeMap<String, serde_json::Value>,
) {
    for (k, v) in props {
        let val = match v {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        argv.extend(["--prop".into(), format!("{k}={val}")]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn bundled_executable_must_be_an_absolute_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(OfficeCli::from_path(std::path::Path::new("officecli")).is_none());
        assert!(OfficeCli::from_path(tmp.path()).is_none());
        assert!(OfficeCli::from_path(&tmp.path().join("missing")).is_none());
        assert!(OfficeCli::from_path(&std::env::current_exe().unwrap()).is_some());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bundled_cli_uses_literal_arguments_and_synchronous_writes() {
        use agent_tool::ToolContext;
        use std::os::unix::fs::{symlink, PermissionsExt};

        #[derive(Default)]
        struct Ctx(agent_tool::Extensions);
        impl ToolContext for Ctx {
            fn extensions(&self) -> &agent_tool::Extensions {
                &self.0
            }
            fn extensions_mut(&mut self) -> &mut agent_tool::Extensions {
                &mut self.0
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let cli = tmp.path().join("host's bundled cli");
        let root = tmp.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(
            &cli,
            r#"#!/bin/sh
test "$OFFICECLI_NO_AUTO_RESIDENT:$OFFICECLI_SKIP_UPDATE" = 1:1 || exit 1
printf %s "$2" > received
"#,
        )
        .unwrap();
        assert!(OfficeCli::from_path(&cli).is_none());
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&cli, root.join("officecli")).unwrap();
        assert!(OfficeCli::from_path(&root.join("officecli")).is_none());
        let mut ctx = Ctx::default()
            .with_workspace(&root)
            .with_sandbox(Arc::new(agent_sandbox::NoneBackend));
        ctx.0
            .insert_shared(Arc::new(OfficeCli::from_path(&cli).unwrap()));
        let file = "a ' $(echo expanded) & b.docx";
        run(
            Arc::new(ctx),
            argv(&["officecli", "create", file]),
            DEFAULT_TIMEOUT,
        )
        .await
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join("received")).unwrap(),
            file
        );
    }

    /// Plain tokens pass through unquoted — the common case stays readable.
    #[test]
    fn shell_join_leaves_plain_tokens_bare() {
        assert_eq!(
            shell_join(&argv(&["officecli", "get", "a.docx", "/body", "--json"])),
            "officecli get a.docx /body --json"
        );
    }

    /// Anything with spaces or JSON is single-quoted so the shell sees one word.
    #[test]
    fn shell_join_quotes_spaces_and_json() {
        assert_eq!(
            shell_join(&argv(&["officecli", "set", "my deck.pptx", r#"{"a":1}"#])),
            r#"officecli set 'my deck.pptx' '{"a":1}'"#
        );
    }

    /// An embedded single quote is closed, escaped, and reopened.
    #[test]
    fn shell_join_escapes_single_quotes() {
        assert_eq!(
            shell_join(&argv(&["officecli", "set", "it's.docx"])),
            r"officecli set 'it'\''s.docx'"
        );
    }

    /// An empty argument must survive as an explicit empty word. Dropping it
    /// shifts every following positional argument one slot left.
    #[test]
    fn shell_join_keeps_empty_argument() {
        assert_eq!(
            shell_join(&argv(&["officecli", "set", "f.docx", "", "--json"])),
            "officecli set f.docx '' --json"
        );
    }

    /// Short output is returned untouched.
    #[test]
    fn fold_passes_short_output_through() {
        assert_eq!(fold("hello"), "hello");
    }

    /// Long output keeps its head and tail and names what was dropped.
    #[test]
    fn fold_truncates_middle_and_reports_bytes() {
        let s = "a".repeat(MAX_OUTPUT_CHARS * 2);
        let out = fold(&s);
        assert!(out.len() < s.len());
        assert!(out.contains("[truncated"));
        assert!(out.starts_with('a') && out.ends_with('a'));
    }

    /// `office_view` is read-only: an `output` path would overwrite a file,
    /// so it is refused, while a plain read still goes through.
    #[test]
    fn view_refuses_output_path() {
        let read = ViewArgs {
            file: "a.docx".into(),
            mode: Some("text".into()),
            page: None,
            start: None,
            end: None,
            output: None,
            timeout_secs: None,
        };
        assert!(view_read_only(&read).is_ok());

        let writing = ViewArgs {
            output: Some("victim.txt".into()),
            ..read
        };
        let err = view_read_only(&writing).unwrap_err();
        assert!(err.to_string().contains("read-only"), "{err}");
    }

    /// `office_exec` must refuse `..`, `~`, non-existent host absolute paths,
    /// attached `-o=/abs/path` forms and read-only linked-root writes, while
    /// allowing in-document node paths (`/body`, `/slide[1]`), workspace paths,
    /// and legitimately linked roots.
    #[test]
    fn exec_arg_guard_blocks_escapes_and_allows_document_paths_and_linked_roots() {
        use agent_capabilities::{LinkedRoot, LinkedRoots};
        use agent_tool::ToolContext;

        #[derive(Default)]
        struct Ctx(agent_tool::Extensions);
        impl ToolContext for Ctx {
            fn extensions(&self) -> &agent_tool::Extensions {
                &self.0
            }
            fn extensions_mut(&mut self) -> &mut agent_tool::Extensions {
                &mut self.0
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let ws = base.join("ws");
        let ro = base.join("ro");
        let rw = base.join("rw");
        let outside = base.join("outside");
        for d in [&ws, &ro, &rw, &outside] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(ro.join("tpl.docx"), "tpl").unwrap();
        std::fs::write(outside.join("secret.docx"), "secret").unwrap();

        let links = Arc::new(LinkedRoots::default());
        links.set(vec![
            LinkedRoot {
                path: ro.clone(),
                access: RootAccess::Read,
            },
            LinkedRoot {
                path: rw.clone(),
                access: RootAccess::ReadWrite,
            },
        ]);
        let mut ctx = Ctx::default().with_workspace(&ws);
        ctx.install_linked_roots(links);
        let ctx = Arc::new(ctx);

        // Allowed: document node paths, plain values, workspace files, linked reads/writes.
        assert!(validate_exec_args(&ctx, &argv(&["get", "deck.pptx", "/slide[1]"])).is_ok());
        assert!(validate_exec_args(&ctx, &argv(&["dump", "a.docx", "/body"])).is_ok());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "mark",
                "deck.pptx",
                "/slide[1]/shape[2]",
                "--prop",
                "text=hello"
            ])
        )
        .is_ok());
        assert!(validate_exec_args(
            &ctx,
            &argv(&["get", ro.join("tpl.docx").to_str().unwrap(), "/"])
        )
        .is_ok());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "view",
                "deck.pptx",
                "pdf",
                "-o",
                rw.join("out.pdf").to_str().unwrap()
            ])
        )
        .is_ok());

        // Blocked: parent traversal, home paths, existing & NON-EXISTENT host absolute paths,
        // attached `-o=/...` flags, and writes into read-only linked roots.
        assert!(validate_exec_args(&ctx, &argv(&["get", "../secret.docx", "/"])).is_err());
        assert!(validate_exec_args(&ctx, &argv(&["get", "assets/../../x.docx", "/"])).is_err());
        assert!(validate_exec_args(&ctx, &argv(&["create", "~/evil.docx"])).is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&["get", outside.join("secret.docx").to_str().unwrap(), "/"])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&["create", outside.join("nonexistent.docx").to_str().unwrap()])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "view",
                "deck.pptx",
                "pdf",
                "-o",
                outside.join("new.pdf").to_str().unwrap()
            ])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "view",
                "deck.pptx",
                "pdf",
                &format!("-o={}", outside.join("secret.docx").display()),
            ])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "view",
                "deck.pptx",
                "pdf",
                &format!("--output={}", outside.join("new.pdf").display()),
            ])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "view",
                "deck.pptx",
                "pdf",
                "-o",
                ro.join("out.pdf").to_str().unwrap()
            ])
        )
        .is_err());
        assert!(validate_exec_args(
            &ctx,
            &argv(&[
                "add",
                "deck.pptx",
                "/slide[1]",
                "--prop",
                &format!("src={}", outside.join("secret.docx").display()),
            ])
        )
        .is_err());

        // Read-only linked root resolves for read, refuses for write.
        assert!(resolve_read_file(&ctx, ro.join("tpl.docx").to_str().unwrap()).is_ok());
        assert!(resolve_write_file(&ctx, ro.join("tpl.docx").to_str().unwrap()).is_err());

        // `sanitize_props` and `sanitize_batch_commands` enforce read scope on `src`.
        let mut bad_props = std::collections::BTreeMap::new();
        bad_props.insert(
            "src".into(),
            serde_json::Value::String(outside.join("secret.docx").display().to_string()),
        );
        assert!(sanitize_props(&ctx, &bad_props).is_err());
        let bad_batch = serde_json::json!([
            {
                "command": "add",
                "parent": "/slide[1]",
                "type": "picture",
                "props": { "src": outside.join("secret.docx").display().to_string() }
            }
        ]);
        assert!(sanitize_batch_commands(&ctx, &bad_batch).is_err());
        let good_batch = serde_json::json!([
            {
                "command": "add",
                "parent": "/slide[1]",
                "type": "picture",
                "props": { "src": ro.join("tpl.docx").display().to_string() }
            }
        ]);
        assert!(sanitize_batch_commands(&ctx, &good_batch).is_ok());
    }

    /// A prepared view must hand officecli its private file, not the host
    /// source. The real `officecli` binary is not required: the resolved path
    /// is written through the same leased shell pipeline the tool uses.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn leased_file_path_is_private_and_the_source_stays_unchanged() {
        use std::os::unix::fs::PermissionsExt;
        use std::sync::Arc;

        use agent_capabilities::{SandboxCtx, WorkspaceCtx};
        use agent_sandbox::snapshot::{
            SnapshotBudget, SnapshotLease, SnapshotPreference, WorkspaceSnapshot,
        };
        use agent_sandbox::spawn::{
            spawn_isolated, ExecutionKind, IsolatedSpawn, MemoryEnforcement, SandboxedChild,
        };
        use agent_sandbox::{
            CommandOutput, SandboxBackend, SandboxCapabilities, SandboxConfig, SandboxTier,
        };
        use agent_tool::ToolContext;
        use agent_tools_shell::sandbox_cfg::prepare;

        #[derive(Default)]
        struct Ctx(agent_tool::Extensions);

        impl ToolContext for Ctx {
            fn extensions(&self) -> &agent_tool::Extensions {
                &self.0
            }

            fn extensions_mut(&mut self) -> &mut agent_tool::Extensions {
                &mut self.0
            }
        }

        struct LeasedBackend;

        #[async_trait::async_trait]
        impl SandboxBackend for LeasedBackend {
            fn id(&self) -> &'static str {
                "leased-test"
            }

            fn tier(&self) -> SandboxTier {
                SandboxTier::L2
            }

            fn capabilities(&self) -> SandboxCapabilities {
                SandboxCapabilities {
                    filesystem: true,
                    network: true,
                    snapshots: true,
                }
            }

            async fn run_command(
                &self,
                _: &str,
                _: &[&str],
                _: &SandboxConfig,
            ) -> anyhow::Result<CommandOutput> {
                anyhow::bail!("ordinary command execution must not be used")
            }

            fn wrap_spawn(
                &self,
                _: &SandboxConfig,
                _: &str,
                _: &[&str],
            ) -> Option<tokio::process::Command> {
                panic!("ordinary process wrapping must not be used")
            }

            fn spawn_leased(
                &self,
                lease: Arc<SnapshotLease>,
                cfg: &SandboxConfig,
                cmd: &str,
                args: &[&str],
            ) -> anyhow::Result<SandboxedChild> {
                let executable = std::fs::canonicalize(cmd)?;
                let request = IsolatedSpawn {
                    executable: executable.clone(),
                    linux_launcher: None,
                    linux_cgroup_parent: None,
                    args: args.iter().map(std::ffi::OsString::from).collect(),
                    root: Some(lease.map_source(&cfg.workspace_dir)?.0),
                    kind: ExecutionKind::Tool,
                    read_only: vec!["/bin".into(), "/usr/lib".into(), "/System/Library".into()],
                    deny_read: Vec::new(),
                    deny_write: Vec::new(),
                    env: Vec::new(),
                    max_memory_bytes: 64 * 1024 * 1024,
                    max_processes: 1,
                    memory_enforcement: MemoryEnforcement::MonitoredRss,
                    tool_policy: Some(cfg.clone()),
                };
                spawn_isolated(lease, &request)
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let source = base.join("source");
        let storage = base.join("storage");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&storage).unwrap();
        std::fs::set_permissions(&storage, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(source.join("original"), "unchanged").unwrap();
        let mut snapshot = WorkspaceSnapshot::prepare(
            &[source.clone()],
            &storage,
            SnapshotBudget {
                max_bytes: 1024 * 1024,
                max_entries: 64,
                max_depth: 8,
            },
            SnapshotPreference::PrivateCopy,
        )
        .unwrap();
        let mut ctx = Ctx::default().with_workspace(&source);
        ctx.install_workspace_lease(snapshot.lease().unwrap())
            .unwrap();
        ctx.install_sandbox(Arc::new(LeasedBackend));
        let ctx = Arc::new(ctx);

        let resolved = resolve_write_file(&ctx, "original").unwrap();
        let lease = ctx.workspace_lease().unwrap();
        let (id, relative) = lease.map_source(&source.join("original")).unwrap();
        let private_file = lease.working_root(id).unwrap().join(relative);
        assert_eq!(resolved, private_file.display().to_string());
        assert_ne!(resolved, source.join("original").display().to_string());
        assert!(resolve_write_file(&ctx, "../secret").is_err());
        assert!(validate_exec_args(&ctx, &argv(&["get", "../secret", "/"])).is_err());

        let cmd = format!("printf leased > {}", shell_join(&[resolved]));
        let (_verdict, cfg) = prepare(&*ctx, &cmd, Duration::from_secs(30)).unwrap();
        assert!(
            !cfg.allow_network,
            "a file write must not open tool network"
        );
        let output = ctx.run_command(&cmd, &[], &cfg).await.unwrap();
        assert_eq!(output.status, 0, "{}", output.stderr);
        assert_eq!(std::fs::read_to_string(&private_file).unwrap(), "leased");
        assert_eq!(
            std::fs::read_to_string(source.join("original")).unwrap(),
            "unchanged"
        );
        assert!(
            snapshot.seal().is_err(),
            "the live command must hold the lease"
        );
        drop(lease);
        drop(ctx);
        assert_eq!(snapshot.seal().unwrap().len(), 1);
    }

    /// Missing timeout uses the default; an oversized one is clamped.
    #[test]
    fn timeout_of_defaults_and_clamps() {
        assert_eq!(timeout_of(None), DEFAULT_TIMEOUT);
        assert_eq!(timeout_of(Some(5)), Duration::from_secs(5));
        assert_eq!(timeout_of(Some(10_000)), Duration::from_secs(600));
    }
}

#[test]
fn raw_access_matches_the_dispatched_verb() {
    use agent_tool::CallRisk;
    let mut call = serde_json::json!({"file":"slides.pptx","part":"slide1.xml"});
    assert_eq!(raw_review(&call).risk, CallRisk::Readonly);
    for key in ["xpath", "action", "xml"] {
        call[key] = serde_json::json!("value");
        assert_eq!(raw_review(&call).risk, CallRisk::RequiresApproval);
        call[key] = serde_json::Value::Null;
    }
    let mut sensitive = serde_json::json!({"file":".husk/x.pptx","part":"slide1.xml","xml":"<a/>"});
    assert_eq!(raw_review(&sensitive).risk, CallRisk::RequiresApproval);
    sensitive["file"] = serde_json::json!(".husk/.git/x.pptx");
    assert_eq!(raw_review(&sensitive).risk, CallRisk::Critical);
}

#[test]
fn l2_and_batch_reviews_are_explicit_and_escalate_destructive_ops() {
    use agent_tool::{CallRisk, ToolContext};

    #[derive(Default)]
    struct Ctx(agent_tool::Extensions);
    impl ToolContext for Ctx {
        fn extensions(&self) -> &agent_tool::Extensions {
            &self.0
        }
        fn extensions_mut(&mut self) -> &mut agent_tool::Extensions {
            &mut self.0
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let ctx = Arc::new(Ctx::default().with_workspace(tmp.path()));
    let all = specs::<Ctx>();
    let review_of = |name: &str, args: serde_json::Value| {
        let spec = all.iter().find(|s| s.name == name).unwrap();
        let review_fn = spec.review.as_ref().expect(name);
        review_fn(&args, &ctx)
    };
    for (name, args) in [
        ("office_create", serde_json::json!({"file": "deck.pptx"})),
        (
            "office_set",
            serde_json::json!({"file": "deck.pptx", "path": "/slide[1]", "props": {}}),
        ),
        (
            "office_add",
            serde_json::json!({"file": "deck.pptx", "parent": "/slide[1]"}),
        ),
        (
            "office_move",
            serde_json::json!({"file": "deck.pptx", "path": "/slide[1]"}),
        ),
        (
            "office_merge",
            serde_json::json!({"template": "t.docx", "output": "out.docx", "data": {}}),
        ),
        (
            "office_import",
            serde_json::json!({"file": "book.xlsx", "parent": "/Sheet1", "source": "a.csv"}),
        ),
    ] {
        assert_eq!(review_of(name, args).risk, CallRisk::Normal, "{name}");
    }
    assert_eq!(
        review_of(
            "office_remove",
            serde_json::json!({"file": "deck.pptx", "path": "/slide[1]"})
        )
        .risk,
        CallRisk::RequiresApproval
    );
    assert_eq!(
        review_of(
            "office_batch",
            serde_json::json!({"file": "deck.pptx", "commands": [{"command": "add"}]})
        )
        .risk,
        CallRisk::Normal
    );
    assert_eq!(
        review_of(
            "office_batch",
            serde_json::json!({"file": "deck.pptx", "commands": [{"command": "remove"}]})
        )
        .risk,
        CallRisk::RequiresApproval
    );
    assert_eq!(
        review_of(
            "office_batch",
            serde_json::json!({"file": "deck.pptx", "commands": [{"command": "raw-set"}]})
        )
        .risk,
        CallRisk::RequiresApproval
    );
    assert_eq!(
        review_of(
            "office_batch",
            serde_json::json!({"file": "deck.pptx", "commands": [{"command": "add"}], "force": true})
        )
        .risk,
        CallRisk::Critical
    );
}
