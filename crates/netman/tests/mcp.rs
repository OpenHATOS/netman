#[path = "support/mcp.rs"]
mod mcp_session;
use mcp_session::Session;
use netman_core::{
    catalog::OPS,
    protocol::{WireRequest, WireResponse},
};
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    process::Command,
    time::timeout,
};

fn command(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_netman"));
    for key in [
        "HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_RUNTIME_DIR",
    ] {
        cmd.env(key, dir);
    }
    cmd.arg("--socket").arg(dir.join("socket"));
    cmd
}

async fn start_session(dir: &Path) -> Session {
    let mut cmd = command(dir);
    cmd.arg("--actor")
        .arg(format!("test\n\u{202e}\u{200b}{}", "x".repeat(400)));
    Session::start(cmd, &format!("test-\n\u{202e}client{}", "x".repeat(400))).await
}

async fn reply(listener: &UnixListener, response: WireResponse) -> WireRequest {
    let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let request = serde_json::from_str(&line).unwrap();
    reader
        .get_mut()
        .write_all(format!("{}\n", serde_json::to_string(&response).unwrap()).as_bytes())
        .await
        .unwrap();
    request
}

fn failure(code: &str) -> WireResponse {
    WireResponse::Err {
        code: code.into(),
        exit_code: 7,
        message: "test error".into(),
        details: json!({"test":true}),
    }
}

#[tokio::test]
async fn tools_match_the_catalog() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = start_session(dir.path()).await;
    let listed = session.rpc("tools/list", json!({})).await;
    let mut names: Vec<_> = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    let mut expected: Vec<_> = OPS
        .iter()
        .map(netman_core::catalog::Operation::tool_name)
        .collect();
    names.sort();
    expected.sort();
    assert_eq!(names, expected);
    for op in OPS {
        let tool = listed["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == op.tool_name())
            .unwrap();
        assert_eq!(tool["inputSchema"], op.input_schema());
        if op.class == netman_core::catalog::OpClass::Config {
            assert!(
                tool["inputSchema"]["properties"]["force"]["description"]
                    .as_str()
                    .unwrap()
                    .contains("still settling or unreadable")
            );
        }
    }
    for admin in [
        "init",
        "key_add",
        "key_list",
        "key_remove",
        "secret_set",
        "secret_list",
        "secret_remove",
        "lock",
        "unlock",
        "config_edit",
        "config_show",
        "status",
        "service_run",
    ] {
        assert!(!names.contains(&admin.to_owned()));
    }
    session.send(json!({"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"init","arguments":{}}})).await;
    let denied = session.receive().await;
    assert_eq!(denied["id"], 99);
    assert!(denied["error"].is_object());
    session.close().await;
}

#[tokio::test]
async fn annotations_match_operation_class() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = start_session(dir.path()).await;
    let listed = session.rpc("tools/list", json!({})).await;
    let tools = listed["tools"].as_array().unwrap();
    let list = tools.iter().find(|t| t["name"] == "networks_list").unwrap();
    assert_eq!(list["annotations"]["readOnlyHint"], true);
    let delete = tools
        .iter()
        .find(|t| t["name"] == "networks_delete")
        .unwrap();
    assert_eq!(delete["annotations"]["destructiveHint"], true);
    assert_eq!(delete["annotations"]["readOnlyHint"], false);
    session.close().await;
}

#[tokio::test]
async fn locked_is_a_tool_error_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let (result, _) = tokio::join!(
        session.call("networks_list", json!({})),
        reply(&listener, failure("locked"))
    );
    assert_eq!(result["isError"], true);
    assert_eq!(result["structuredContent"]["error"]["code"], "locked");
    let data = json!({"items":[]});
    let (result, _) = tokio::join!(
        session.call("networks_list", json!({})),
        reply(&listener, WireResponse::Ok(data.clone()))
    );
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"], data);
    session.close().await;
}

#[tokio::test]
async fn call_returns_same_json_as_cli() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let data = json!({"items":[{"name":"test network"}]});
    let mut cmd = command(dir.path());
    cmd.args(["--json", "networks", "list"]);
    let (cli, _) = tokio::join!(
        cmd.output(),
        reply(&listener, WireResponse::Ok(data.clone()))
    );
    let cli = cli.unwrap();
    assert!(cli.status.success());
    let (result, request) = tokio::join!(
        session.call("networks_list", json!({})),
        reply(&listener, WireResponse::Ok(data))
    );
    assert_eq!(
        request.origin.client.unwrap(),
        format!("test-client{}", "x".repeat(245))
    );
    assert_eq!(request.origin.interface, netman_core::store::Interface::Mcp);
    let expected: Value = serde_json::from_slice(&cli.stdout).unwrap();
    assert_eq!(result["structuredContent"], expected);
    assert_eq!(
        serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
        expected
    );
    session.close().await;
}

#[tokio::test]
async fn failure_is_a_tool_error_with_code() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let (result, _) = tokio::join!(
        session.call("networks_show", json!({"target":"test"})),
        reply(&listener, failure("ambiguous"))
    );
    assert_eq!(result["isError"], true);
    assert_eq!(
        result["structuredContent"]["error"],
        json!({"code":"ambiguous","message":"test error","details":{"test":true}})
    );
    session.close().await;
}

#[tokio::test]
async fn stdout_carries_only_protocol_messages() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = start_session(dir.path()).await;
    session.rpc("tools/list", json!({})).await;
    session.call("networks_list", json!({})).await;
    session.close().await;
}

#[tokio::test]
async fn options_and_origin_are_separate_from_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let (result, req) = tokio::join!(session.call("undo", json!({"target":"chg_1","reason":format!("test\n\u{202e}\u{200b}{}", "x".repeat(400)), "dry_run":true,"force":true,"overwrite":true})), reply(&listener, WireResponse::Ok(json!({}))));
    assert_eq!(result["isError"], false);
    let netman_core::protocol::Body::Execute {
        inputs, options, ..
    } = req.body
    else {
        panic!("expected Execute")
    };
    assert_eq!(Value::Object(inputs), json!({"target":"chg_1"}));
    assert!(options.dry_run && options.force && options.overwrite);
    let actor = req.origin.actor.unwrap();
    assert_eq!(actor.chars().count(), 256);
    assert_eq!(actor, format!("test{}", "x".repeat(252)));
    let reason = req.origin.reason.unwrap();
    assert_eq!(reason.chars().count(), 256);
    assert_eq!(reason, format!("test{}", "x".repeat(252)));
    let result = session
        .call("networks_list", json!({"unexpected":true}))
        .await;
    assert_eq!(result["isError"], true);
    assert_eq!(result["structuredContent"]["error"]["code"], "usage");
    assert!(
        result["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unexpected")
    );
    session.close().await;
}

#[tokio::test]
async fn oversized_result_suggests_show() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let error = WireResponse::Err {
        code: "usage".into(),
        exit_code: 2,
        message: "response exceeds 4 MiB".into(),
        details: Value::Null,
    };
    let (result, _) = tokio::join!(
        session.call("networks_list", json!({})),
        reply(&listener, error)
    );
    assert_eq!(result["isError"], true);
    assert!(
        result["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("show on one item")
    );
    // Other service or vendor errors are preserved verbatim.
    for (code, message) in [
        ("vendor", "vendor says response exceeds 4 MiB"),
        ("vendor", "response exceeds 4 MiB"),
        ("usage", "request failed: response exceeds 4 MiB"),
    ] {
        let ordinary = WireResponse::Err {
            code: code.into(),
            exit_code: 1,
            message: message.into(),
            details: Value::Null,
        };
        let (result, _) = tokio::join!(
            session.call("networks_list", json!({})),
            reply(&listener, ordinary)
        );
        assert_eq!(result["structuredContent"]["error"]["message"], message);
        assert_eq!(result["structuredContent"]["error"]["code"], code);
    }
    session.close().await;
}

#[tokio::test]
async fn oversized_wire_response_suggests_show() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    let oversized = async {
        let (stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let response =
            WireResponse::Ok(json!({"data":"x".repeat(netman_core::protocol::MAX_MESSAGE)}));
        let mut bytes = serde_json::to_vec(&response).unwrap();
        bytes.push(b'\n');
        assert!(bytes.len() > netman_core::protocol::MAX_MESSAGE + 1);
        // The client is allowed to close as soon as it detects the limit.
        let written = reader.get_mut().write_all(&bytes).await;
        if let Err(error) = written {
            assert!(matches!(
                error.kind(),
                std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
            ));
        }
    };
    let (result, ()) = tokio::join!(session.call("networks_list", json!({})), oversized);
    assert_eq!(result["isError"], true);
    assert_eq!(result["structuredContent"]["error"]["code"], "usage");
    assert!(
        result["structuredContent"]["error"]["message"]
            .as_str()
            .unwrap()
            .contains("show on one item")
    );
    session.close().await;
}

#[tokio::test]
async fn slow_call_does_not_block_others_or_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("socket")).unwrap();
    let mut session = start_session(dir.path()).await;
    session.send(json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"networks_list","arguments":{}}})).await;
    let (_slow, _) = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (result, _) = tokio::join!(
        session.call("networks_show", json!({"target":"test"})),
        reply(&listener, WireResponse::Ok(json!({"name":"test"})))
    );
    assert_eq!(result["structuredContent"]["name"], "test");
    session.close().await;
}

#[tokio::test]
async fn write_tool_describes_secret_handling() {
    let dir = tempfile::tempdir().unwrap();
    let mut session = start_session(dir.path()).await;
    let listed = session.rpc("tools/list", json!({})).await;
    let tool = listed["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "networks_update")
        .unwrap();
    let description = tool["description"].as_str().unwrap();
    assert!(description.contains("encrypted database"));
    assert!(description.contains("never returned"));
    session.close().await;
}
