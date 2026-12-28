#![cfg(unix)]

use std::path::Path;

use agent_plugin::{McpClient, PluginManager, PluginManifest};
use serde_json::{json, Value};

#[tokio::test]
async fn list_changed_updates_dispatch_while_a_call_is_in_flight() {
    let dir = tempfile::tempdir().unwrap();
    let script = r#"
state=old
while IFS= read -r line; do
    id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
    case "$line" in
        *notifications/initialized*) continue ;;
        *initialize*) result='{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"live","version":"1"}}' ;;
        *tools/list*)
            case "$state" in
                old) result='{"tools":[{"name":"old"}]}' ;;
                new) result='{"tools":[{"name":"new.tool"}]}' ;;
                broken) result='{"invalid":true}'; touch "$MARKER" ;;
                empty) result='{"tools":[]}' ;;
            esac ;;
        *tools/call*)
            case "$line" in
                *'"name":"old"'*) state=new ;;
                *'"empty":true'*) state=empty ;;
                *'"name":"new.tool"'*) state=broken ;;
                *) exit 2 ;;
            esac
            printf '%s\n' '{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}'
            result='{"content":[{"type":"text","text":"ok"}]}' ;;
        *) continue ;;
    esac
    printf '{"jsonrpc":"2.0","id":%s,"result":%s}\n' "$id" "$result"
done
"#;
    let mut manifest = server_manifest(dir.path(), json!({}));
    manifest.entry = Some(
        json!({"command":"/bin/sh","args":["-c",script],"env":{"MARKER":dir.path().join("refreshed")}}),
    );
    let mut manager = PluginManager::new(agent_paths::AppPaths::new(
        dir.path().join("cfg"),
        dir.path(),
        ".test",
    ));
    manager.register_plugin(manifest, dir.path()).await.unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(4), async {
        assert_eq!(
            manager
                .dispatch_tool_call("fixture__old", json!({}))
                .await
                .unwrap(),
            "ok\n"
        );
        while manager.status()[0]["tools"] != json!(["new.tool"]) {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            manager.exported_tools()[0]["function"]["name"],
            "fixture__new_tool"
        );
        for removed in ["fixture__old", "old", "fixture:old"] {
            assert!(manager
                .dispatch_tool_call(removed, json!({}))
                .await
                .is_err());
        }
        assert_eq!(
            manager
                .dispatch_tool_call("fixture__new_tool", json!({}))
                .await
                .unwrap(),
            "ok\n"
        );
        while !dir.path().join("refreshed").exists() {
            tokio::task::yield_now().await;
        }
        manager
            .dispatch_tool_call("new.tool", json!({"empty": true}))
            .await
            .unwrap();
        while !manager.exported_tools().is_empty() {
            tokio::task::yield_now().await;
        }
        assert!(manager
            .dispatch_tool_call("fixture__new_tool", json!({}))
            .await
            .is_err());
    })
    .await
    .expect("stdio reader must continue processing RPC replies during refresh");
}

fn server_manifest(dir: &Path, reply: Value) -> PluginManifest {
    let script = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *initialize*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"fixture","version":"1"}}}\n' "$id" ;;
    *tools/list*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"run","inputSchema":{"type":"object"}}]}}\n' "$id" ;;
    *tools/call*)
      [ "$EXIT_ON_CALL" = 1 ] && exit 0
      printf 'call\n' >> "$CALL_LOG"
      printf '{"jsonrpc":"2.0","id":%s,%s}\n' "$id" "$TOOL_REPLY" ;;
  esac
done
"#;
    let reply = serde_json::to_string(&reply).unwrap();
    let mut manifest: PluginManifest = serde_json::from_value(json!({
        "id": "fixture", "name": "fixture", "kind": "mcp",
        "entry": {
            "command": "/bin/sh", "args": ["-c", script],
            "env": {
                "TOOL_REPLY": &reply[1..reply.len() - 1],
                "CALL_LOG": dir.join("calls")
            }
        }
    }))
    .unwrap();
    manifest.dir = dir.to_path_buf();
    manifest
}

#[tokio::test]
async fn stdio_tool_results_preserve_error_status_and_text() {
    let cases = [
        (
            json!({"result": {"isError": true, "content": [
                {"type": "text", "text": "DATABASE_QUOTA_EXCEEDED"},
                {"type": "text", "text": "retry after 60s"}
            ]}}),
            Err("DATABASE_QUOTA_EXCEEDED\nretry after 60s\n"),
        ),
        (
            json!({"result": {"isError": true, "content": []}}),
            Err("MCP tool `run` failed without error content"),
        ),
        (
            json!({"result": {"isError": true, "content": [{"type": "text", "text": ""}]}}),
            Err("MCP tool `run` failed without error content"),
        ),
        (
            json!({"result": {"isError": false, "content": [
                {"type": "text", "text": "one"}, {"type": "text", "text": "two"}
            ]}}),
            Ok("one\ntwo\n"),
        ),
        (
            json!({"result": {"content": [{"type": "text", "text": "success"}]}}),
            Ok("success\n"),
        ),
        (json!({"result": {"content": []}}), Ok("")),
    ];
    for (reply, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let client = McpClient::start(&server_manifest(dir.path(), reply), "test", &[])
            .await
            .unwrap();
        let actual = client
            .call_tool("run", json!({}))
            .await
            .map_err(|error| error.to_string());
        assert_eq!(
            actual.as_ref().map(String::as_str).map_err(String::as_str),
            expected,
            "{actual:?}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("calls")).unwrap(),
            "call\n"
        );
    }
}

#[tokio::test]
async fn stdio_rpc_errors_preserve_the_server_message() {
    let dir = tempfile::tempdir().unwrap();
    let client = McpClient::start(
        &server_manifest(
            dir.path(),
            json!({"error": {"code": -32000, "message": "RPC_QUOTA_EXCEEDED"}}),
        ),
        "test",
        &[],
    )
    .await
    .unwrap();
    let error = client.call_tool("run", json!({})).await.unwrap_err();
    assert!(error.to_string().contains("RPC_QUOTA_EXCEEDED"), "{error}");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("calls")).unwrap(),
        "call\n"
    );
}

#[tokio::test]
async fn manager_caps_success_application_errors_and_rpc_errors_at_the_same_utf8_budget() {
    const CAP: usize = 40 * 1024;
    let text = format!("quota: {}", "界".repeat(15_000));
    for reply in [
        json!({"result": {"content": [{"type": "text", "text": text}]}}),
        json!({"result": {"isError": true, "content": [{"type": "text", "text": text}]}}),
        json!({"error": {"code": -32000, "message": text}}),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let manifest = server_manifest(dir.path(), reply.clone());
        let paths =
            agent_paths::AppPaths::new(dir.path().join("config"), dir.path().join("data"), ".test");
        let mut manager = PluginManager::new(paths);
        manager.register_plugin(manifest, dir.path()).await.unwrap();
        let result = manager.dispatch_tool_call("fixture__run", json!({})).await;
        let is_error = reply.get("error").is_some() || reply["result"]["isError"] == true;
        assert_eq!(result.is_err(), is_error);
        let output = match result {
            Ok(output) | Err(output) => output,
        };
        let (body, suffix) = output
            .rsplit_once("\n… [truncated ")
            .expect("output is capped");
        assert!(body.len() <= CAP, "{} bytes", body.len());
        assert!(body.len() >= CAP - 3, "{} bytes", body.len());
        assert!(suffix.ends_with(" bytes]"), "{suffix:?}");
        assert!(output.len() < CAP + 64, "{} bytes", output.len());
        assert_eq!(
            std::fs::read_to_string(dir.path().join("calls")).unwrap(),
            "call\n"
        );
    }
}

#[tokio::test]
async fn stdio_exit_releases_pending_calls_and_withdraws_tools() {
    let dir = tempfile::tempdir().unwrap();
    let mut manifest = server_manifest(dir.path(), json!({}));
    manifest.entry.as_mut().unwrap()["env"]["EXIT_ON_CALL"] = json!("1");
    let mut manager = PluginManager::new(agent_paths::AppPaths::new(
        dir.path().join("config"),
        dir.path(),
        ".test",
    ));
    manager.register_plugin(manifest, dir.path()).await.unwrap();
    assert_eq!(manager.status()[0]["connected"], true);
    let call = manager.dispatch_tool_call("fixture__run", json!({}));
    let error = tokio::time::timeout(std::time::Duration::from_secs(3), call)
        .await
        .unwrap()
        .unwrap_err();
    assert!(error.contains("disconnected"), "{error}");
    assert_eq!(manager.status()[0]["connected"], false);
    assert!(manager.exported_tools().is_empty());
}
