use crate::{
    allocator::BoundedAllocator,
    protocol::{self, bounded_json, Operation, ParentFrame, ToolRequest, WorkerFrame},
    types::{check_bytes, HARD_FRAME_BYTES},
    CodeModeError, CodeModeRequest, ConsoleEntry, ConsoleStream, ErrorKind, SourceLocation,
};
use rquickjs::{context::EvalOptions, Context, Ctx, Exception, Function, Object, Promise, Runtime};
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::HashSet,
    io::{BufRead, Write},
    rc::Rc,
    time::{Duration, Instant},
};

const BOOTSTRAP: &str = r#"
(function(request, log, nativeEnabled) {
    "use strict";
    const stringify = JSON.stringify.bind(JSON);
    const parse = JSON.parse.bind(JSON);
    const pending = new Map();
    const set = pending.set.bind(pending);
    const get = pending.get.bind(pending);
    const remove = pending.delete.bind(pending);
    const freeze = Object.freeze;
    const isFinite = Number.isFinite;
    const denyCode = function() { throw new TypeError("Dynamic code is disabled"); };
    for (const constructor of [Function, (async function(){}).constructor,
                                (function*(){}).constructor, (async function*(){}).constructor]) {
        Object.defineProperty(constructor.prototype, "constructor",
            {value:denyCode, writable:false, configurable:false});
    }
    for (const name of ["eval", "Function"]) {
        Object.defineProperty(globalThis, name,
            {value:denyCode, writable:false, configurable:false});
    }
    function encode(value) {
        return stringify(value, (_key, item) => {
            const kind = typeof item;
            if (kind === "undefined" || kind === "function" || kind === "symbol" ||
                kind === "bigint" || (kind === "number" && !isFinite(item))) {
                throw new TypeError("Only finite JSON values may cross the bridge boundary");
            }
            return item;
        });
    }
    const PromiseType = Promise;
    function invoke(operation) {
        const site = new Error();
        return new PromiseType((resolve, reject) => {
            const id = request(encode(operation));
            set(id, {resolve, reject, site});
        });
    }
    const tools = freeze({
        list: ({cursor = null} = {}) => invoke({op:"list", cursor}),
        describe: name => invoke({op:"describe", name}),
        call: (name, args) => invoke({op:"call", name, args})
    });
    const write = stream => (...items) => log(stream, items.map(item =>
        typeof item === "string" ? item : encode(item)).join(" "));
    Object.defineProperty(globalThis, "tools", {value:tools});
    function text(value, name, allowEmpty = false) {
        if (typeof value !== "string" || value.includes("\0") || (!allowEmpty && !value.length))
            throw new TypeError(name + " must be " + (allowEmpty ? "" : "nonempty ") + "NUL-free text");
        return value;
    }
    function arity(actual, expected) {
        if (actual !== expected) throw new TypeError("expected " + expected + " arguments");
    }
    const fs = freeze({
        readDir(...args) {
            arity(args.length, 1);
            return invoke({op:"native", request:{capability:"fs.readDir", path:text(args[0], "path")}});
        },
        readText(...args) {
            arity(args.length, 1);
            return invoke({op:"native", request:{capability:"fs.readText", path:text(args[0], "path")}});
        },
        writeText(...args) {
            arity(args.length, 2);
            return invoke({op:"native", request:{capability:"fs.writeText",
                path:text(args[0], "path"), content:text(args[1], "content", true)}});
        }
    });
    const process = freeze({
        run(...args) {
            arity(args.length, 1);
            const input = args[0];
            if (input === null || typeof input !== "object" || Array.isArray(input) ||
                ![Object.prototype, null].includes(Object.getPrototypeOf(input)))
                throw new TypeError("process options must be a plain object");
            const options = {};
            for (const key of Reflect.ownKeys(input)) {
                if (!["program", "args", "cwd", "timeoutMs"].includes(key))
                    throw new TypeError("unknown process option");
                const descriptor = Object.getOwnPropertyDescriptor(input, key);
                if (!Object.prototype.hasOwnProperty.call(descriptor, "value"))
                    throw new TypeError("process options must be data properties");
                options[key] = descriptor.value;
            }
            options.program = text(options.program, "program");
            if (Object.prototype.hasOwnProperty.call(options, "args")) {
                if (!Array.isArray(options.args)) throw new TypeError("args must be an array");
                options.args = Array.from(options.args, value => text(value, "argument", true));
            }
            if (Object.prototype.hasOwnProperty.call(options, "cwd"))
                options.cwd = text(options.cwd, "cwd");
            if (Object.prototype.hasOwnProperty.call(options, "timeoutMs") &&
                (!Number.isSafeInteger(options.timeoutMs) || options.timeoutMs <= 0))
                throw new TypeError("timeoutMs must be a positive safe integer");
            return invoke({op:"native", request:{capability:"process.run", options}});
        }
    });
    if (nativeEnabled) {
        for (const [name, value] of Object.entries({fs, process}))
            Object.defineProperty(globalThis, name, {value});
    }
    Object.defineProperty(globalThis, "console", {value:freeze({
        log:write("stdout"), info:write("stdout"), debug:write("stdout"),
        warn:write("stderr"), error:write("stderr")
    })});
    return {
        encode: value => encode(value === undefined ? null : value),
        settle: text => {
            const message = parse(text);
            const entry = get(message.id);
            if (!entry) throw new Error("Unknown tool result");
            remove(message.id);
            if ("Ok" in message.result) entry.resolve(message.result.Ok);
            else {
                const error = new Error(message.result.Err.message);
                Object.assign(error, message.result.Err);
                error.stack = entry.site.stack;
                entry.reject(error);
            }
        }
    };
})
"#;

#[derive(Default)]
struct State {
    next: u64,
    pending: HashSet<u64>,
    requests: Vec<ToolRequest>,
    console: Vec<ConsoleEntry>,
    console_bytes: usize,
    console_entries: usize,
    fatal: Option<CodeModeError>,
}

fn reject<T>(ctx: &Ctx<'_>, state: &mut State, error: CodeModeError) -> rquickjs::Result<T> {
    let message = error.message.clone();
    state.fatal = Some(error);
    Err(Exception::throw_message(ctx, &message))
}

fn source_location(stack: &str, source_lines: usize) -> Option<SourceLocation> {
    // The async-body wrapper contributes exactly one line before the user's source.
    for frame in stack.lines() {
        let Some((_, coordinates)) = frame.split_once("code-mode.js:") else {
            continue;
        };
        let mut parts = coordinates.split(':');
        let Some(line) = parts
            .next()
            .and_then(|line| line.trim_end_matches(')').parse::<u32>().ok())
            .and_then(|line| line.checked_sub(1))
            .filter(|line| *line > 0 && *line as usize <= source_lines)
        else {
            continue;
        };
        let column = parts
            .next()
            .and_then(|column| column.trim_end_matches(')').parse::<u32>().ok())
            .filter(|column| *column > 0);
        return Some(SourceLocation { line, column });
    }
    None
}

fn source_line_count(source: &str) -> usize {
    let mut previous = '\0';
    let mut lines = 1;
    for character in source.chars() {
        if matches!(character, '\r' | '\u{2028}' | '\u{2029}')
            || (character == '\n' && previous != '\r')
        {
            lines += 1;
        }
        previous = character;
    }
    lines
}

fn exception_error(
    ctx: &Ctx<'_>,
    deadline: Instant,
    error: rquickjs::Error,
    source_lines: usize,
) -> CodeModeError {
    if Instant::now() >= deadline {
        return CodeModeError::new(ErrorKind::Timeout, "JavaScript deadline exceeded");
    }
    let mut source = None;
    let message = if error.is_exception() {
        let exception = ctx.catch();
        if let Some(object) = exception.as_object() {
            source = object.get::<_, String>("stack").ok().and_then(|stack| {
                let mut end = stack.len().min(8192);
                while !stack.is_char_boundary(end) {
                    end -= 1;
                }
                source_location(&stack[..end], source_lines)
            });
            if let Ok(kind) = object.get::<_, String>("kind") {
                if let Ok(kind) = serde_json::from_value::<ErrorKind>(Value::String(kind)) {
                    let mut error = CodeModeError::new(
                        kind,
                        object
                            .get::<_, String>("message")
                            .unwrap_or_else(|_| "tool request failed".into()),
                    );
                    error.actual_bytes = object.get("actual_bytes").ok();
                    error.limit_bytes = object.get("limit_bytes").ok();
                    error.source = source;
                    return error;
                }
            }
            object
                .get::<_, String>("message")
                .unwrap_or_else(|_| "JavaScript exception".into())
        } else {
            exception
                .as_string()
                .and_then(|s| s.to_string().ok())
                .unwrap_or_else(|| "JavaScript exception".into())
        }
    } else {
        error.to_string()
    };
    let kind = if message.contains("out of memory")
        || message.contains("stack overflow")
        || message.contains("call stack size")
        || message.contains("allocation")
    {
        ErrorKind::Limit
    } else {
        ErrorKind::JsException
    };
    let mut error = CodeModeError::new(kind, message);
    error.source = source;
    error
}

fn memory_error() -> CodeModeError {
    CodeModeError::new(ErrorKind::Limit, "JavaScript memory limit exceeded")
}

fn execute_vm(
    native_enabled: bool,
    request: &CodeModeRequest,
    input: &mut impl BufRead,
    output: &mut impl Write,
) -> Result<Value, CodeModeError> {
    request.validate()?;
    let limits = &request.limits;
    let deadline = Rc::new(Cell::new(
        Instant::now() + Duration::from_millis(limits.deadline_ms),
    ));
    let allocator = BoundedAllocator::new(limits.memory_bytes);
    let memory = allocator.status();
    let init_error = |error: rquickjs::Error| {
        if memory.failed() {
            memory_error()
        } else {
            protocol::protocol(error.to_string())
        }
    };
    let runtime = Runtime::new_with_alloc(allocator).map_err(init_error)?;
    runtime.set_max_stack_size(limits.stack_bytes);
    let interrupted_memory = memory.clone();
    let interrupt_deadline = deadline.clone();
    runtime.set_interrupt_handler(Some(Box::new(move || {
        interrupted_memory.failed() || Instant::now() >= interrupt_deadline.get()
    })));
    let context = Context::full(&runtime).map_err(init_error)?;
    let state = Rc::new(RefCell::new(State::default()));
    context.with(|ctx| {
        let js_error = |ctx: &Ctx<'_>, error| {
            if memory.failed() {
                memory_error()
            } else {
                exception_error(
                    ctx,
                    deadline.get(),
                    error,
                    source_line_count(&request.source),
                )
            }
        };
        let mut inner = || -> Result<Value, CodeModeError> {
            let state_request = state.clone();
            let request_limits = limits.clone();
            let request_memory = memory.clone();
            let native_request = Function::new(
                ctx.clone(),
                move |ctx: Ctx<'_>, text: String| -> rquickjs::Result<u64> {
                    let mut state = state_request.borrow_mut();
                    if request_memory.failed() {
                        return reject(&ctx, &mut state, memory_error());
                    }
                    if let Err(error) = check_bytes(
                        "bridge arguments",
                        text.len(),
                        request_limits.max_result_bytes,
                    ) {
                        return reject(&ctx, &mut state, error);
                    }
                    if state.next as usize >= request_limits.max_tool_calls
                        || state.pending.len() >= request_limits.max_pending
                    {
                        return reject(
                            &ctx,
                            &mut state,
                            CodeModeError::new(
                                ErrorKind::Limit,
                                "bridge call or pending limit exceeded",
                            ),
                        );
                    }
                    let operation: Operation = match serde_json::from_str(&text) {
                        Ok(operation) => operation,
                        Err(error) => return Err(Exception::throw_type(&ctx, &error.to_string())),
                    };
                    if let Operation::Call { name, .. } | Operation::Describe { name } = &operation
                    {
                        if name.is_empty() || name.len() > 1024 {
                            return Err(Exception::throw_type(
                                &ctx,
                                "tool name must contain 1..=1024 bytes",
                            ));
                        }
                    }
                    state.next += 1;
                    let id = state.next;
                    state.pending.insert(id);
                    state.requests.push(ToolRequest { id, operation });
                    Ok(id)
                },
            )
            .map_err(|e| js_error(&ctx, e))?;
            let state_console = state.clone();
            let console_limits = limits.clone();
            let native_console = Function::new(
                ctx.clone(),
                move |ctx: Ctx<'_>, stream: String, text: String| -> rquickjs::Result<()> {
                    let mut state = state_console.borrow_mut();
                    let total = state.console_bytes.saturating_add(text.len());
                    if let Err(error) =
                        check_bytes("console", total, console_limits.max_console_bytes)
                    {
                        return reject(&ctx, &mut state, error);
                    }
                    if state.console_entries >= console_limits.max_console_entries {
                        return reject(
                            &ctx,
                            &mut state,
                            CodeModeError::new(ErrorKind::Limit, "console entry limit exceeded"),
                        );
                    }
                    state.console_bytes = total;
                    state.console_entries += 1;
                    state.console.push(ConsoleEntry {
                        stream: if stream == "stderr" {
                            ConsoleStream::Stderr
                        } else {
                            ConsoleStream::Stdout
                        },
                        text,
                    });
                    Ok(())
                },
            )
            .map_err(|e| js_error(&ctx, e))?;
            let bootstrap: Function = ctx.eval(BOOTSTRAP).map_err(|e| js_error(&ctx, e))?;
            let functions: Object = bootstrap
                .call((native_request, native_console, native_enabled))
                .map_err(|e| js_error(&ctx, e))?;
            let encode: Function = functions.get("encode").map_err(|e| js_error(&ctx, e))?;
            let settle: Function = functions.get("settle").map_err(|e| js_error(&ctx, e))?;
            let source = format!("(async function() {{\n{}\n}})()", request.source);
            let mut options = EvalOptions::default();
            options.filename = Some("code-mode.js".into());
            let promise: Promise = ctx
                .eval_with_options(source, options)
                .map_err(|e| js_error(&ctx, e))?;
            loop {
                // Stop at this promise's settlement, even if detached jobs remain.
                // WouldBlock returns control to the host to service bridge requests.
                let result = promise.finish::<rquickjs::Value>();
                if memory.failed() {
                    return Err(memory_error());
                }
                if let Some(error) = state.borrow().fatal.clone() {
                    return Err(error);
                }
                if Instant::now() >= deadline.get() {
                    return Err(CodeModeError::new(
                        ErrorKind::Timeout,
                        "JavaScript deadline exceeded",
                    ));
                }
                let entries = std::mem::take(&mut state.borrow_mut().console);
                for entry in entries {
                    protocol::write_frame(
                        output,
                        &WorkerFrame::Console { entry },
                        limits.max_frame_bytes,
                    )?;
                }
                match result {
                    Ok(value) => {
                        let text: String = encode.call((value,)).map_err(|e| js_error(&ctx, e))?;
                        check_bytes("output", text.len(), limits.max_output_bytes)?;
                        return serde_json::from_str(&text)
                            .map_err(|e| protocol::protocol(e.to_string()));
                    }
                    Err(rquickjs::Error::WouldBlock) => {}
                    Err(error) => return Err(js_error(&ctx, error)),
                }
                let requests = std::mem::take(&mut state.borrow_mut().requests);
                for request in requests {
                    protocol::write_frame(
                        output,
                        &WorkerFrame::Request { request },
                        limits.max_frame_bytes,
                    )?;
                }
                if state.borrow().pending.is_empty() {
                    return Err(CodeModeError::new(
                        ErrorKind::JsException,
                        "execution has an unsettled promise with no pending tool calls",
                    ));
                }
                let (frame, result_limit) = if native_enabled {
                    (
                        protocol::read_frame(input, limits.max_frame_bytes)?,
                        limits.max_result_bytes,
                    )
                } else {
                    protocol::write_frame(output, &WorkerFrame::Waiting, limits.max_frame_bytes)?;
                    let waiting = Instant::now();
                    let limit = limits.script_result_bytes();
                    let frame = protocol::read_script_result(input, limits.max_frame_bytes, limit)?;
                    deadline.set(deadline.get() + waiting.elapsed());
                    (frame, limit)
                };
                match frame {
                    ParentFrame::Result { id, result } => {
                        if !state.borrow_mut().pending.remove(&id) {
                            return Err(protocol::protocol("duplicate or unknown tool result ID"));
                        }
                        if let Ok(value) = &result {
                            bounded_json(value, result_limit, "tool result")?;
                        }
                        let text = serde_json::to_string(&ParentFrame::Result { id, result })
                            .map_err(|e| protocol::protocol(e.to_string()))?;
                        settle
                            .call::<_, ()>((text,))
                            .map_err(|e| js_error(&ctx, e))?;
                    }
                    ParentFrame::ResultPart { .. } => {
                        return Err(protocol::protocol("unexpected tool result part"))
                    }
                    ParentFrame::Start { .. } => {
                        return Err(protocol::protocol("duplicate start frame"))
                    }
                }
            }
        };
        let result = inner();
        // Logging before a synchronous exception still belongs to this execution.
        for entry in std::mem::take(&mut state.borrow_mut().console) {
            protocol::write_frame(
                output,
                &WorkerFrame::Console { entry },
                limits.max_frame_bytes,
            )?;
        }
        if memory.failed() {
            Err(memory_error())
        } else if let Some(error) = state.borrow().fatal.clone() {
            Err(error)
        } else {
            result
        }
    })
}

/// Run one execution over stdin/stdout and then exit. The process must be sandboxed by its host.
pub fn worker_main() -> Result<(), CodeModeError> {
    run_worker(true)
}

/// Expose only the tool bridge and console. The host must also reject native requests.
pub fn tools_only_worker_main() -> Result<(), CodeModeError> {
    run_worker(false)
}

fn run_worker(native_enabled: bool) -> Result<(), CodeModeError> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    let expected = if native_enabled {
        protocol::PROTOCOL_VERSION
    } else {
        protocol::SCRIPT_VERSION
    };
    protocol::write_frame(
        &mut output,
        &WorkerFrame::Ready { version: expected },
        HARD_FRAME_BYTES,
    )?;
    let request = match protocol::read_frame(&mut input, HARD_FRAME_BYTES)? {
        ParentFrame::Start { version, request } if version == expected => request,
        ParentFrame::Start { version, .. } => {
            return Err(protocol::protocol(format!(
                "host protocol version mismatch: expected {expected}, received {version}",
            )))
        }
        _ => {
            return Err(protocol::protocol(format!(
                "expected version {expected} start frame",
            )))
        }
    };
    let result = execute_vm(native_enabled, &request, &mut input, &mut output);
    let limit = request.limits.max_frame_bytes.clamp(4096, HARD_FRAME_BYTES);
    let frame = WorkerFrame::Finish { result };
    match protocol::encode(&frame, limit) {
        Ok(bytes) => {
            output
                .write_all(&bytes)
                .map_err(|e| protocol::protocol(e.to_string()))?;
            output
                .flush()
                .map_err(|e| protocol::protocol(e.to_string()))
        }
        Err(error) => protocol::write_frame(
            &mut output,
            &WorkerFrame::Finish { result: Err(error) },
            limit,
        ),
    }
}
