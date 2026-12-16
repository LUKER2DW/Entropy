//! Exercise the built server through the same pipes a local MCP client uses.
#![cfg(target_os = "linux")]

use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn discovery_works_without_a_session_and_delegation_stays_closed() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_vault-mcp"))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    for message in [
        json!({"id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
        json!({"method":"notifications/initialized"}),
        json!({"id":2,"method":"tools/list"}),
        json!({"id":3,"method":"tools/call","params":{"name":"vault_connect","arguments":{"name":"Test agent"}}}),
        json!({"id":4,"method":"tools/call","params":{"name":"vault_status"}}),
        json!({"id":5,"method":"ping"}),
    ] {
        let mut request = message;
        request["jsonrpc"] = json!("2.0");
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let output = server.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let replies: Vec<Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(replies.len(), 5);
    for (i, reply) in replies.iter().enumerate() {
        assert_eq!(reply["jsonrpc"], "2.0");
        assert_eq!(reply["id"], i + 1);
    }
    assert_eq!(replies[0]["result"]["protocolVersion"], "2025-03-26");
    assert!(
        replies[0]["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("Linux")
    );
    assert!(
        replies[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "vault_connect")
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert_eq!(replies[3]["result"]["isError"], true);
    assert_eq!(
        replies[3]["result"]["structuredContent"],
        json!({"type":"error"})
    );
    assert_eq!(replies[4]["result"], json!({}));
}
