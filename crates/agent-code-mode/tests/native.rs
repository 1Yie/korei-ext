use agent_code_mode::*;
use async_trait::async_trait;
use serde_json::{json, Value};
use std::{
    future::pending,
    process::Stdio,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::Duration,
};
use tokio::{process::Command, sync::Notify};

fn worker() -> ProcessEndpoint {
    Command::new(env!("CARGO_BIN_EXE_agent-code-mode-worker"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap()
        .try_into()
        .unwrap()
}

fn request(source: &str) -> CodeModeRequest {
    CodeModeRequest {
        execution_id: "native-test".into(),
        source: source.into(),
        limits: CodeModeLimits::default(),
        metadata: Value::Null,
    }
}

async fn evaluate(request: CodeModeRequest, bridge: &NativeBridge) -> CodeModeResponse {
    tokio::time::timeout(
        Duration::from_secs(8),
        execute(
            worker(),
            request,
            bridge,
            None,
            SchemaBudget::new(1).unwrap(),
            pending(),
        ),
    )
    .await
    .expect("native worker watchdog")
}

#[derive(Default)]
struct NativeBridge {
    requests: Mutex<Vec<NativeRequest>>,
    files: Mutex<std::collections::HashMap<String, String>>,
    allow_tools: bool,
    active: AtomicUsize,
    peak: AtomicUsize,
    started: Notify,
}

struct Active<'a>(&'a AtomicUsize);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[async_trait]
impl ToolBridge for NativeBridge {
    async fn list(&self, _: &BridgeRequestContext, _: Value) -> Result<Value, ToolError> {
        assert!(self.allow_tools, "native request entered list");
        Ok(json!(["echo"]))
    }
    async fn describe(&self, _: &BridgeRequestContext, name: &str) -> Result<Value, ToolError> {
        assert!(self.allow_tools, "native request entered describe");
        Ok(json!({"name":name, "input_schema":{}}))
    }
    async fn call(
        &self,
        _: &BridgeRequestContext,
        _: &str,
        args: Value,
    ) -> Result<Value, ToolError> {
        assert!(self.allow_tools, "native request entered call");
        Ok(args)
    }
    async fn native(
        &self,
        context: &BridgeRequestContext,
        request: NativeRequest,
    ) -> Result<Value, CodeModeError> {
        let operation = match &request {
            NativeRequest::ReadDir { .. } => BridgeOperation::FsReadDir,
            NativeRequest::ReadText { .. } => BridgeOperation::FsReadText,
            NativeRequest::WriteText { .. } => BridgeOperation::FsWriteText,
            NativeRequest::Run { .. } => BridgeOperation::ProcessRun,
        };
        assert_eq!(context.operation(), operation);
        self.requests.lock().unwrap().push(request.clone());
        let active = self.active.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(active, Ordering::SeqCst);
        let _active = Active(&self.active);
        match request {
            NativeRequest::ReadDir { .. } => Ok(json!(["b.txt", "a.txt", "sub"])),
            NativeRequest::ReadText { path } => match path.as_str() {
                "slow" => {
                    self.started.notify_one();
                    pending().await
                }
                "pause" => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    Ok(json!("done"))
                }
                "large" => Ok(json!("x".repeat(5000))),
                "invalid" => Ok(json!(42)),
                "denied" => Err(CodeModeError::new(ErrorKind::Native, "read denied")),
                "timeout" => Err(CodeModeError::new(ErrorKind::Timeout, "process timed out")),
                _ => Ok(json!(self
                    .files
                    .lock()
                    .unwrap()
                    .get(&path)
                    .cloned()
                    .unwrap_or_else(|| "hello".into()))),
            },
            NativeRequest::WriteText { path, content } => {
                self.files.lock().unwrap().insert(path, content);
                Ok(Value::Null)
            }
            NativeRequest::Run { options } if options.program == "fail-start" => Err(
                CodeModeError::new(ErrorKind::Native, "program could not start"),
            ),
            NativeRequest::Run { options } if options.program == "timeout" => {
                Err(CodeModeError::new(ErrorKind::Timeout, "process timed out"))
            }
            NativeRequest::Run { options } if options.program == "invalid-result" => Ok(json!({
                "stdout":"", "stderr":"", "exitCode":0, "stdoutTruncated":null
            })),
            NativeRequest::Run { options } => Ok(serde_json::to_value(ProcessOutput {
                stdout: options.args.join("|"),
                stderr: "diagnostic".into(),
                exit_code: if options.program == "signal" {
                    None
                } else {
                    Some(7)
                },
                signal: if options.program == "signal" {
                    Some("SIGTERM".into())
                } else {
                    None
                },
                stdout_truncated: Some(true),
                stderr_truncated: Some(false),
            })
            .unwrap()),
        }
    }
}

#[derive(Default)]
struct Events(Mutex<Vec<(BridgeOperation, Option<String>)>>);
impl ExecutionObserver for Events {
    fn on_event(&self, event: ExecutionEvent<'_>) {
        if let ExecutionEvent::RequestAccepted { context, name } = event {
            self.0
                .lock()
                .unwrap()
                .push((context.operation(), name.map(str::to_owned)));
        }
    }
}

#[tokio::test]
async fn native_globals_use_direct_typed_bridge_and_preserve_process_results() {
    let bridge = NativeBridge::default();
    let events = Events::default();
    let response = execute(
        worker(),
        request(r#"
const names = await fs.readDir(".");
const selected = names.filter(name => name.endsWith(".txt")).sort();
const wrote = await fs.writeText("out.txt", JSON.stringify(selected));
const text = await fs.readText("out.txt");
const result = await process.run({program:"explicit", args:["a b", ";", ""], cwd:".", timeoutMs:1000});
const signalled = await process.run({program:"signal"});
return {names, selected, wrote, text, result, signalled};
"#),
        &bridge,
        Some(&events),
        SchemaBudget::new(1).unwrap(),
        pending(),
    ).await;
    assert!(response.error.is_none(), "{response:?}");
    let output = response.output.unwrap();
    assert_eq!(output["names"], json!(["b.txt", "a.txt", "sub"]));
    assert_eq!(output["selected"], json!(["a.txt", "b.txt"]));
    assert!(output["wrote"].is_null());
    assert_eq!(output["text"], r#"["a.txt","b.txt"]"#);
    assert_eq!(
        output["result"],
        json!({"stdout":"a b|;|", "stderr":"diagnostic", "exitCode":7,
        "stdoutTruncated":true, "stderrTruncated":false})
    );
    assert_eq!(output["signalled"]["exitCode"], Value::Null);
    assert_eq!(output["signalled"]["signal"], "SIGTERM");
    assert_eq!(
        response
            .calls
            .iter()
            .map(|call| call.operation.as_str())
            .collect::<Vec<_>>(),
        [
            "fs.readDir",
            "fs.writeText",
            "fs.readText",
            "process.run",
            "process.run"
        ]
    );
    assert!(response.calls.iter().all(|call| call.name.is_none()));
    assert_eq!(
        *events.0.lock().unwrap(),
        [
            (BridgeOperation::FsReadDir, None),
            (BridgeOperation::FsWriteText, None),
            (BridgeOperation::FsReadText, None),
            (BridgeOperation::ProcessRun, None),
            (BridgeOperation::ProcessRun, None),
        ]
    );
    assert_eq!(
        bridge.requests.lock().unwrap()[3],
        NativeRequest::Run {
            options: ProcessOptions {
                program: "explicit".into(),
                args: vec!["a b".into(), ";".into(), "".into()],
                cwd: Some(".".into()),
                timeout_ms: Some(1000),
            }
        }
    );
}

#[tokio::test]
async fn native_argument_errors_are_local_js_exceptions_at_user_line() {
    let bridge = NativeBridge::default();
    let cases = [
        "fs.readDir()",
        "fs.readDir(1)",
        "fs.readDir('', 1)",
        "fs.readDir('')",
        "fs.readText('a\\0b')",
        "fs.readText(null)",
        "fs.writeText('a')",
        "fs.writeText('a', 1)",
        "fs.writeText('a', 'b\\0c')",
        "fs.writeText('a', '', 1)",
        "process.run()",
        "process.run(null)",
        "process.run([])",
        "process.run('sh')",
        "process.run({})",
        "process.run({program:''})",
        "process.run({program:'s\\0h'})",
        "process.run({program:'sh', shell:true})",
        "process.run({program:'sh', args:'-c'})",
        "process.run({program:'sh', args:[1]})",
        "process.run({program:'sh', args:[,]})",
        "process.run({program:'sh', args:['\\0']})",
        "process.run({program:'sh', cwd:1})",
        "process.run({program:'sh', cwd:''})",
        "process.run({program:'sh', cwd:'a\\0b'})",
        "process.run({program:'sh', timeoutMs:0})",
        "process.run({program:'sh', timeoutMs:-1})",
        "process.run({program:'sh', timeoutMs:1.5})",
        "process.run({program:'sh', timeoutMs:Infinity})",
        "process.run({program:'sh', timeoutMs:NaN})",
        "process.run({program:'sh', timeoutMs:'1'})",
        "process.run({program:'sh', timeoutMs:9007199254740992})",
        "process.run({program:'sh', args:undefined})",
        "process.run({program:'sh', [Symbol('option')]:1})",
        "process.run({get program(){return 'sh'}})",
    ];
    for call in cases {
        let response = evaluate(
            request(&format!("const before = 1;\nawait {call};\nreturn before;")),
            &bridge,
        )
        .await;
        let error = response.error.as_ref().expect(call);
        assert_eq!(error.kind, ErrorKind::JsException, "{call}: {response:?}");
        assert_eq!(
            error.source.map(|source| source.line),
            Some(2),
            "{call}: {response:?}"
        );
        assert!(response.calls.is_empty(), "{call}: {response:?}");
    }
    assert!(bridge.requests.lock().unwrap().is_empty());
}

#[tokio::test]
async fn globals_are_frozen_and_have_no_ambient_os_access() {
    let response = evaluate(
        request(
            r#"
for (const name of ["tools", "fs", "process"]) {
    const descriptor = Object.getOwnPropertyDescriptor(globalThis, name);
    if (descriptor.writable || descriptor.configurable || !Object.isFrozen(globalThis[name]))
        throw new Error("mutable export");
}
return {fs:Object.keys(fs).sort(), process:Object.keys(process), tool:Object.keys(tools).sort(),
    env:typeof process.env, cwd:typeof process.cwd, require:typeof require,
    importResult:await import("node:fs").then(() => "loaded", () => "denied")};
"#,
        ),
        &NativeBridge::default(),
    )
    .await;
    assert!(response.error.is_none(), "{response:?}");
    assert_eq!(
        response.output.unwrap(),
        json!({
            "fs":["readDir","readText","writeText"], "process":["run"], "tool":["call","describe","list"],
            "env":"undefined", "cwd":"undefined", "require":"undefined", "importResult":"denied"
        })
    );
}

#[tokio::test]
async fn native_and_external_calls_share_total_pending_and_concurrent_budgets() {
    let bridge = NativeBridge {
        allow_tools: true,
        ..Default::default()
    };
    let response = evaluate(
        request(
            r#"
const [text, echoed] = await Promise.all([fs.readText("in.txt"), tools.call("echo", {ok:true})]);
return {text, echoed, list:await tools.list(), description:await tools.describe("echo")};
"#,
        ),
        &bridge,
    )
    .await;
    assert!(response.error.is_none(), "{response:?}");
    assert_eq!(
        response.output.as_ref().unwrap()["echoed"],
        json!({"ok":true})
    );
    assert_eq!(response.calls.len(), 4);

    let mut total =
        request("await fs.readText('in'); await tools.call('echo', {}); await fs.readDir('.');");
    total.limits.max_tool_calls = 2;
    total.limits.max_pending = 2;
    total.limits.max_concurrent = 2;
    let response = evaluate(total, &bridge).await;
    assert_eq!(response.error.unwrap().kind, ErrorKind::Limit);
    assert_eq!(response.calls.len(), 2);

    for source in [
        "await Promise.all([fs.readText('pause'), fs.readDir('.')]);",
        "await Promise.all([fs.readText('pause'), tools.call('echo', {})]);",
    ] {
        let mut pending_request = request(source);
        pending_request.limits.max_pending = 1;
        pending_request.limits.max_concurrent = 1;
        let response = evaluate(pending_request, &bridge).await;
        assert_eq!(response.error.unwrap().kind, ErrorKind::Limit);
    }

    let bridge = NativeBridge::default();
    let mut concurrent =
        request("return await Promise.all(Array.from({length:6}, () => fs.readText('pause')))");
    concurrent.limits.max_concurrent = 2;
    let response = evaluate(concurrent, &bridge).await;
    assert!(response.error.is_none(), "{response:?}");
    assert_eq!(bridge.peak.load(Ordering::SeqCst), 2);
    assert_eq!(bridge.active.load(Ordering::SeqCst), 0);
    assert_eq!(response.calls.len(), 6);
}

#[tokio::test]
async fn native_values_share_result_frame_output_and_console_limits() {
    for (source, boundary) in [
        ("await fs.readText('large')", "result"),
        ("await fs.writeText('out', 'x'.repeat(5000))", "arguments"),
        ("await fs.writeText('out', 'x'.repeat(5000))", "frame"),
        ("return await fs.readText('large')", "output"),
        ("console.log(await fs.readText('large'))", "console"),
    ] {
        let bridge = NativeBridge::default();
        let mut bounded = request(source);
        match boundary {
            "result" | "arguments" => bounded.limits.max_result_bytes = 1024,
            "frame" => bounded.limits.max_frame_bytes = 4096,
            "output" => bounded.limits.max_output_bytes = 1024,
            "console" => bounded.limits.max_console_bytes = 1024,
            _ => unreachable!(),
        }
        let response = evaluate(bounded, &bridge).await;
        assert_eq!(
            response.error.as_ref().unwrap().kind,
            ErrorKind::Limit,
            "{boundary}: {response:?}"
        );
        if matches!(boundary, "arguments" | "frame") {
            assert!(bridge.requests.lock().unwrap().is_empty(), "{response:?}");
        }
    }
}

#[tokio::test]
async fn native_cancellation_and_deadline_drop_active_and_queued_work() {
    for cancel in [true, false] {
        let bridge = NativeBridge::default();
        let (send, receive) = tokio::sync::oneshot::channel::<()>();
        let mut bounded =
            request("await Promise.all([fs.readText('slow'), fs.writeText('queued', 'data')]);");
        bounded.limits.max_concurrent = 1;
        bounded.limits.deadline_ms = 500;
        let execution = execute(
            worker(),
            bounded,
            &bridge,
            None,
            SchemaBudget::new(1).unwrap(),
            async {
                let _ = receive.await;
            },
        );
        tokio::pin!(execution);
        tokio::select! {
            _ = bridge.started.notified() => {}
            response = &mut execution => panic!("ended before native dispatch: {response:?}"),
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("native dispatch watchdog"),
        }
        if cancel {
            send.send(()).unwrap();
        }
        let response = tokio::time::timeout(Duration::from_secs(5), execution)
            .await
            .unwrap();
        assert_eq!(
            response.error.unwrap().kind,
            if cancel {
                ErrorKind::Cancelled
            } else {
                ErrorKind::Timeout
            }
        );
        assert_eq!(bridge.active.load(Ordering::SeqCst), 0);
        assert_eq!(bridge.requests.lock().unwrap().len(), 1);
        assert!(bridge.files.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn user_errors_and_native_errors_keep_user_source_coordinates() {
    let bridge = NativeBridge::default();
    for (source, expected, line) in [
        (
            "await process.run({program:'invalid-result'});",
            ErrorKind::Native,
            1,
        ),
        (
            "const a = 1;\r\nthrow new Error('crlf');",
            ErrorKind::JsException,
            2,
        ),
        (
            "const a = 1;\rthrow new Error('cr');",
            ErrorKind::JsException,
            2,
        ),
        (
            "const a = 1;\u{2028}throw new Error('separator');",
            ErrorKind::JsException,
            2,
        ),
        (
            "const a = 1;\nawait process.run({program:'fail-start'});",
            ErrorKind::Native,
            2,
        ),
        (
            "const a = 1;\nawait process.run({program:'timeout'});",
            ErrorKind::Timeout,
            2,
        ),
        (
            "const a = 1;\nthrow new Error('boom');",
            ErrorKind::JsException,
            2,
        ),
        (
            "function fail() {\nthrow new Error('nested');\n}\nfail();",
            ErrorKind::JsException,
            2,
        ),
        (
            "const a = 1;\nawait fs.readText('denied');",
            ErrorKind::Native,
            2,
        ),
        (
            "const a = 1;\nawait fs.readText('timeout');",
            ErrorKind::Timeout,
            2,
        ),
        (
            "const a = 1;\nawait fs.readText('invalid');",
            ErrorKind::Native,
            2,
        ),
        ("const a = 1;\nconst broken = ;", ErrorKind::JsException, 2),
    ] {
        let response = evaluate(request(source), &bridge).await;
        let error = response.error.as_ref().expect(source);
        assert_eq!(error.kind, expected, "{source}: {response:?}");
        assert_eq!(
            error.source.map(|source| source.line),
            Some(line),
            "{source}: {response:?}"
        );
        assert!(serde_json::to_string(error).unwrap().len() < 1400);
    }
    let response = evaluate(
        request("try { await fs.readText('denied'); } catch (e) { return e.kind; }"),
        &bridge,
    )
    .await;
    assert!(response.error.is_none(), "{response:?}");
    assert_eq!(response.output.unwrap(), "native");
    for source in ["throw 'primitive';", "if (true) {"] {
        let response = evaluate(request(source), &bridge).await;
        let error = response.error.unwrap();
        assert_eq!(error.kind, ErrorKind::JsException);
        assert!(error.source.is_none(), "{source}: {error:?}");
    }
}

#[test]
fn typed_native_requests_reject_unknown_fields_and_invalid_host_inputs() {
    for value in [
        json!({"capability":"fs.readDir","path":".","recursive":true}),
        json!({"capability":"fs.readText","path":"a","extra":null}),
        json!({"capability":"fs.writeText","path":"a"}),
        json!({"capability":"process.run","options":{"program":"sh","shell":true}}),
        json!({"capability":"process.run","options":{"program":"sh","timeoutMs":1.5}}),
        json!({"capability":"process.run","options":{"program":"sh","args":[1]}}),
        json!({"capability":"process.run","options":{"program":"sh","cwd":null}}),
        json!({"capability":"process.run","options":{"program":"sh","timeoutMs":null}}),
    ] {
        assert!(
            serde_json::from_value::<NativeRequest>(value.clone()).is_err(),
            "{value}"
        );
    }
    for value in [
        json!({"capability":"fs.readDir","path":""}),
        json!({"capability":"fs.readText","path":"a\0b"}),
        json!({"capability":"fs.writeText","path":"a","content":"b\0c"}),
        json!({"capability":"process.run","options":{"program":"sh","timeoutMs":0}}),
        json!({"capability":"process.run","options":{"program":"sh","timeoutMs":9007199254740992_u64}}),
        json!({"capability":"process.run","options":{"program":"","args":[]}}),
        json!({"capability":"process.run","options":{"program":"sh","args":["a\0b"]}}),
    ] {
        let request: NativeRequest = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            request.validate().unwrap_err().kind,
            ErrorKind::Native,
            "{value}"
        );
    }
}
