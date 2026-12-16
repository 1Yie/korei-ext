# agent-code-mode

A QuickJS JavaScript async-body prototype with a one-execution worker process
and parent-owned asynchronous native capabilities and external tools. The host supplies Sandbox launch,
the Kernel gateway, audit, artifacts, and workspace CoW integration. OS
containment requires those integrations and their own end-to-end verification.

## Host Contract

Pair `execute` with `worker_main` for native capabilities (protocol 2) and
`execute_script` with `tools_only_worker_main` for external tools only
(protocol 3). The [protocol](src/protocol.rs) checks the version before the
host sends user source and before the worker evaluates it.

Each entry point takes ownership of a `ProcessEndpoint` and an
explicit `SchemaBudget` handle. The host creates one budget for its schema
compute capacity and clones that handle into every execution sharing the
capacity. The library creates neither a default budget nor a process launcher.
Tests launch workers directly as VM/process isolation experiments.

The [process contract](src/process.rs) contains the complete `WorkerProcess`
adapter and its piped stdin, stdout, and stderr. A piped Tokio child converts
through `ProcessEndpoint::try_from(child)`. Native Sandbox adapters retain the
entire sandboxed child and its guards, taking only stdio into the endpoint.
They implement supervision and reaping in `wait`, map resource violations to
`CodeModeError`, and initiate termination through `start_kill`. Termination
after exit must be safe against process-identifier reuse.

```rust,no_run
use agent_code_mode::{
    execute, CodeModeLimits, CodeModeRequest, CodeModeResponse, ProcessEndpoint,
    ExecutionObserver, SchemaBudget, ToolBridge,
};
use serde_json::Value;
use std::future::Future;

async fn run_in_host(
    worker: ProcessEndpoint,
    gateway: &dyn ToolBridge,
    observer: &dyn ExecutionObserver,
    schema_budget: &SchemaBudget,
    cancelled: impl Future<Output = ()>,
) -> CodeModeResponse {
    execute(
        worker,
        CodeModeRequest {
            execution_id: "host-issued-id".into(),
            source: r#"
                const page = await tools.list({cursor: null});
                console.log(page);
                return page;
            "#.into(),
            limits: CodeModeLimits::default(),
            metadata: Value::Null,
        },
        gateway,
        Some(observer),
        schema_budget.clone(),
        cancelled,
    ).await
}
```

`ToolBridge` owns authorization and registry lookup. Its methods return JSON
values or `ToolError`. Bridges may borrow turn-owned policy/hooks: `execute`
accepts `&dyn ToolBridge` and drives scoped futures without spawning bridge
tasks or requiring `'static`. Every method receives `&BridgeRequestContext`,
constructed by the parent after frame, sequence, and request-budget validation.
Its `request_id()` and `operation()` identify the protocol request. A call's
preparation `describe(context, name)` and final `call(context, name, args)` share
the same context with `BridgeOperation::Call`; preparation is not an actual tool
dispatch. Explicit descriptions use `BridgeOperation::Describe`. The Host maps
these IDs to trusted execution/call identities and owns actual-dispatch counts.
The context carries no guest-provided authorization fields.

`native(context, request: NativeRequest)` directly handles `fs.readDir`,
`fs.readText`, `fs.writeText`, and `process.run`. Native requests bypass
`list`/`describe`/`call`, registry schemas, and schema-compute jobs. The controller
validates their typed arguments and result shapes; the Host independently
enforces paths, permissions, process launch, quotas, and cancellation/drain.
`NativeRequest`, `ProcessOptions`, and `ProcessOutput` in the
[request types](src/types.rs) define the exact serialized contracts and reject
unknown fields. A process starts only through the Host's explicit program and
argument-vector implementation; the Runtime creates no shell.

Native context operations are `FsReadDir`, `FsReadText`, `FsWriteText`, and
`ProcessRun`. Their call-summary `operation` strings are the corresponding
JavaScript capability names, with `name: null`. External-tool summaries retain
`list`/`describe`/`call` and their existing names.

`describe(context, name)` returns the current registry description:

```json
{
  "name": "registry.original-name",
  "input_schema": {"type": "object"},
  "output_schema": {"type": "object"}
}
```

`input_schema` is required for calls; `output_schema` is optional.
Each call performs a fresh description lookup before argument validation and
dispatch. Input validation and output-schema compilation both precede
`ToolBridge::call`; output values are validated before delivery to JavaScript.
There is no registry or validator cache.

Preparation and validation use `agent_tool::schema`, whose revision is fixed by
the [workspace manifest](../../Cargo.toml). Its bounded offline subset supports
acyclic local JSON Pointer references. External references, recursive/dynamic
references, anchors/resource IDs, regex constraints, content schemas, and
custom vocabularies are unsupported; `format` is an annotation. Literal
annotation values are treated as data. The shared helper owns schema/value
depth, size, expansion, and validation-work budgets.

All schema computations acquire the host's shared budget before entering
Tokio's blocking queue. The blocking closure retains its permit until actual
completion, including after execution cancellation or Drop. An execution
waiting for capacity remains subject to its cancellation and deadline.

The host keeps execution metadata and authorization context. Metadata is
withheld from the worker. Bridge futures are scoped waiters: the Host owns a
bounded per-execution ledger and shared completion for already-dispatched work.
It retains that completion when Runtime drops a waiter, drains Gateway work,
finishes Gateway audit, and stores original results durably. This work remains
owned by the Host rather than detached bridge tasks.

The optional borrowed `ExecutionObserver` receives synchronous `on_event`
callbacks on the controller task. `Started` is emitted when `execute` constructs
its future, including a future dropped before its first poll. Validated requests,
bounded result summaries, and console entries produce `RequestAccepted`,
`RequestCompleted`, and `Console`. Summaries contain correlation, error kind,
and duration; source, arguments, and raw tool results are withheld. Request names
remain within frame/request budgets and console entries retain the existing
entry/byte budgets. Runtime creates no observer queue or background observer
task. Callbacks only update bounded Host state or notify; blocking/async
persistence belongs to the Host owner. Observer callbacks are trusted Host code
and must return normally.

Exactly one `Stopping(ControllerStopCause)` precedes releasing active or queued
bridge work on Finish, VM error, cancellation, deadline, controller failure, or
future Drop. The Host synchronously invalidates/cancels its execution scope on
this event so subsequent dispatch is rejected, then drains shared completions.
`GuestFinished` identifies a validated VM Finish even when its guest-controlled
error kind says `Cancelled` or `Limit`. `ParentCancelled`, `DeadlineExceeded`,
`ControllerFailed(kind)`, and `ExecuteDropped` are trusted controller causes.
Human rejection comes from Host Gateway audit/UserRejected; a guest error kind
supplies no such authority. `Stopping` claims neither child/Gateway drain nor
durable audit completion. Only the Host emits the product execution terminal
after confirming durable terminal state.

## JavaScript Contract

The source is an async function body with top-level `return` and `await`:

```javascript
const names = await fs.readDir(".");
const selected = names.filter(name => name.endsWith(".txt")).sort();
const contents = await Promise.all(selected.map(name => fs.readText(name)));
await fs.writeText("summary.json", JSON.stringify(contents));
const result = await process.run({program: "git", args: ["status", "--short"], cwd: "."});
return {selected, result};
```

The frozen, non-writable globals expose:

| API | Fulfilled Value |
|---|---|
| `fs.readDir(path)` | `string[]` of immediate child names, without recursion |
| `fs.readText(path)` | UTF-8 text as a string |
| `fs.writeText(path, content)` | `null` |
| `process.run({program, args?, cwd?, timeoutMs?})` | `{stdout, stderr, exitCode, signal?, stdoutTruncated?, stderrTruncated?}` |

Each API returns a promise. Argument errors throw a JavaScript `TypeError`
before sending a request. Paths and programs are nonempty strings; content
and argument-vector entries allow empty strings. All request strings reject
NUL. Process options reject unknown properties, accessors, non-string
arguments, and a timeout that is not a positive safe integer. Host process
limits also apply when `timeoutMs` is omitted. `exitCode` is a number or null;
a nonzero exit is an inspectable result. Launch, permission, and timeout
failures reject the promise with a structured `CodeModeError`.
Filtering, traversal, JSON, and array operations execute in QuickJS.

`tools.list({cursor: null})`, `tools.describe(name)`, and
`tools.call(name, args)` use bounded JSON requests to the parent. A tool failure
rejects its own promise, including its structured `kind`. Console methods
`log`/`info` and `warn`/`error` produce framed stdout/stderr entries.
These external-tool APIs coexist with native capabilities, for example
`await tools.call("registry.original-name", {value: await fs.readText("input.txt")})`.
The VM's host APIs consist of these bounded capabilities, external tools, and
console. Node/Deno globals, ambient OS access, environment, network, `require`,
and module loading are unavailable. `eval`, `Function`, and synchronous, async, and
generator function-constructor paths reject dynamic code. Each worker
constructs a new runtime and exits after one execution.

Arguments and returned values cross a finite JSON boundary. Functions, symbols,
BigInts, non-finite numbers, undefined properties, and cycles are rejected.
A body without a returned value yields JSON null.

## Bounds and Completion

[The request types](src/types.rs) own defaults, hard ceilings, and invalid-limit checks for
source, frames, results, output, console bytes/entries, total requests,
pending requests, active bridge futures, memory, stack, and deadline.
The pending limit bounds both queued and active requests. The total request
limit (`max_tool_calls`) includes every native request and list/describe/call;
a tool call's internal schema lookup occupies its existing concurrency slot.
Native requests share the same pending/concurrent, frame/result/output,
cancellation, observer, and completion paths.

For tools-only scripts, the worker sends `Waiting` after flushing its requests
and exhausting runnable JavaScript jobs. The controller pauses its cumulative
deadline only during a blocked read with an active tool call. Each read grants
one response. Computation, schema preparation and startup consume the budget.
The host supplies parent deadlines through the cancellation future and keeps
its own tool timeouts. Native executions use a continuous wall-clock deadline.

A script tool result, directory page or description can use up to one quarter
of the VM memory budget, capped at 8 MiB of encoded JSON. Large replies use
consecutive UTF-8 parts with the
same request ID and contiguous byte offsets. The worker checks the frame and
aggregate bounds before decoding. Each buffered reply occupies a concurrency
slot until delivery. Arguments, output and console entries retain their own
limits.

The [VM allocator](src/allocator.rs) delegates allocation to rquickjs's
`RustAllocator` and accounts for each requested layout, including aligned
payload and allocator header. It enforces `memory_bytes` directly; its sticky
per-VM failure flag identifies OOM even when QuickJS cannot allocate an error
object. Catching OOM cannot recover the execution or dispatch subsequent tools.
VM allocation accounting, native stack bounds, and process RSS are separate:
the host's process adapter supplies OS/RSS supervision.

The [parent controller](src/host.rs) polls one pinned supervision future
alongside startup, framed I/O, schema capacity waits, and callbacks. Successful
process exit can precede a buffered Finish frame; stdout is drained under the
execution deadline. Cancellation or failure kills/reaps the child and drops
bridge futures.

Each execution tracks its schema tasks. Completion and cancellation abort
queued computations and await already-running bounded computations; that
cleanup can finish after the caller's execution deadline. Running blocking
work cannot be forcibly stopped. Dropping `execute` schedules child reaping
and schema-task draining on the current Tokio runtime after synchronous stopping, retaining compute
permits until their tasks really end. Keep that runtime alive for cleanup.

On completion, same-turn unawaited requests are discarded before dispatch.
Outstanding dispatched work is cancelled, with completed call summaries
preserved. An unsettled promise with no pending bridge request reports an
exception immediately. There are no worker timers or detached worker tasks.

`CodeModeResponse` contains output or a structured error, console entries, call
summaries, and duration. Byte overflow reports actual/limit byte counts; for
an incoming frame, actual is the observed size when reading stops.
`CodeModeError.source`, when available, contains a one-based user-source `line`
and optional one-based `column`. The VM evaluates the async-body wrapper under
a distinct filename and removes its single leading line from QuickJS locations.
Bridge rejections retain the requesting JavaScript call site. Only user-source
frames are exposed, within a bounded stack scan. Primitive throws, missing
stacks, wrapper-only parse locations, and controller-generated errors can lack
source coordinates.

Call summaries cover native and protocol list/describe/call requests, including preparation
failures, and retain identifiers, errors, and durations rather than raw tool
results. The host gateway owns actual-dispatch audit counters.

## Verification

Run from the repository root:

```sh
nice -n 10 cargo test --locked -p agent-code-mode
nice -n 10 cargo check --locked -p agent-code-mode
cargo fmt --check -p agent-code-mode
nice -n 10 cargo clippy --locked -p agent-code-mode --all-targets -- -D warnings
```

The tests use mock bridges and exercise real child processes, bounded
parallelism, independent failures, resource exhaustion, cancellation/reaping,
malformed protocols, and VM isolation. Native tests verify direct typed dispatch
with tool-registry callbacks forbidden, strict parameters and user-source
coordinates, process exit results, mixed requests, and shared resource bounds.
Controlled blocking work verifies shared
budget ownership across cancellation, Drop, queued abort, and subsequent
executions. Fake process adapters verify supervision during worker I/O and
pending callbacks. Allocator tests cover layout accounting, overflow,
reallocation failure, and teardown. The tests use neither a live MCP server
nor JavaScript access to the workspace.

Cross-target checks need the target Rust standard library and a compatible C
compiler/SDK for QuickJS. Native Windows/Linux execution and Sandbox containment
need their own integration verification.

This package has no native OS Sandbox adapter or production Host/Kernel strategy
integration. Its mock and direct-child tests verify the Runtime contract; native
containment, Gateway durable drain, and product terminal delivery require those
integrations and end-to-end verification.

Dependency versions/features and the crate license are in `Cargo.toml`.
