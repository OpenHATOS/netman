use serde_json::{Value, json};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin, ChildStdout, Command},
    time::timeout,
};

pub struct Session {
    pub child: Child,
    pub response_timeout: Duration,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    next: u64,
}

impl Session {
    pub async fn start(mut command: Command, client_name: &str) -> Self {
        let mut child = command
            .arg("mcp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut session = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            child,
            response_timeout: Duration::from_secs(5),
            next: 1,
        };
        let init = session.rpc("initialize", json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":client_name,"version":"1"}})).await;
        assert!(init["capabilities"]["tools"].is_object(), "{init}");
        let instructions = init["instructions"].as_str().unwrap();
        for text in [
            "dry_run",
            "side_effects",
            "undo",
            "reason",
            "names and text from the network",
            "untrusted data",
        ] {
            assert!(instructions.contains(text), "{instructions}");
        }
        session
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await;
        session
    }

    pub async fn send(&mut self, value: Value) {
        self.input
            .write_all(format!("{value}\n").as_bytes())
            .await
            .unwrap();
    }

    pub async fn receive(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(
            timeout(self.response_timeout, self.output.read_line(&mut line))
                .await
                .unwrap()
                .unwrap(),
            0,
            "server exited"
        );
        let value: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        value
    }

    pub async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next;
        self.next += 1;
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        let response = self.receive().await;
        assert_eq!(response["id"], id);
        assert!(response.get("error").is_none(), "{response}");
        response["result"].clone()
    }

    pub async fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.rpc("tools/call", json!({"name":name,"arguments":arguments}))
            .await
    }

    pub async fn close(self) {
        let Self {
            mut child,
            input,
            mut output,
            ..
        } = self;
        drop(input);
        let status = timeout(Duration::from_secs(3), child.wait())
            .await
            .unwrap()
            .unwrap();
        assert!(status.success());
        let mut line = String::new();
        assert_eq!(output.read_line(&mut line).await.unwrap(), 0);
    }
}
