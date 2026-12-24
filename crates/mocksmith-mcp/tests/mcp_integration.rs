use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_mocksmith-mcp");

struct McpClient {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl McpClient {
    fn spawn(args: &[&str]) -> Self {
        let mut child = Command::new(BIN)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mocksmith-mcp");
        let stdin = child.stdin.take().expect("stdin pipe");
        let stdout = BufReader::new(child.stdout.take().expect("stdout pipe"));
        Self {
            child,
            stdin,
            stdout,
        }
    }

    fn send_raw(&mut self, line: &str) {
        writeln!(self.stdin, "{line}").expect("write request");
        self.stdin.flush().expect("flush request");
    }

    fn request(&mut self, msg: Value) -> Value {
        self.send_raw(&serde_json::to_string(&msg).expect("serialize request"));
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read response");
        assert!(n > 0, "unexpected EOF waiting for JSON-RPC response");
        serde_json::from_str(&line).expect("parse JSON-RPC response")
    }

    fn notify(&mut self, msg: Value) {
        self.send_raw(&serde_json::to_string(&msg).expect("serialize notification"));
    }

    fn shutdown(mut self) {
        drop(self.stdin);
        let status = self.child.wait().expect("wait mocksmith-mcp");
        assert!(status.success(), "mocksmith-mcp exited with {status}");
    }
}

#[test]
fn startup_rejects_out_of_range_caps_and_invalid_allow_dirs_with_exit_2() {
    for bad_args in [
        vec!["--max-rows", "0"],
        vec!["--max-rows", "100001"],
        vec!["--max-inline-bytes", "0"],
        vec!["--max-inline-bytes", "4194305"],
        vec!["--max-input-bytes", "0"],
        vec!["--max-input-bytes", "268435457"],
        vec!["--allow-dir", "/nonexistent-mocksmith-mcp-dir-999999"],
        vec!["--allow-write-dir", "/nonexistent-mocksmith-mcp-dir-999999"],
    ] {
        let out = Command::new(BIN)
            .args(&bad_args)
            .output()
            .expect("run mocksmith-mcp");
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for args {bad_args:?}, got {:?}",
            out.status
        );
    }
}

#[test]
fn mcp_protocol_and_all_four_tools_inline_and_parquet() {
    let dir = TempDir::new().expect("tempdir");
    let read_dir = dir.path().join("read");
    let write_dir = dir.path().join("write");
    std::fs::create_dir_all(&read_dir).unwrap();
    std::fs::create_dir_all(&write_dir).unwrap();

    let schema_path = read_dir.join("invoice.schema.json");
    let schema_json = r#"{
        "type": "object",
        "required": ["id", "email", "amount"],
        "properties": {
            "id": { "type": "string", "format": "uuid" },
            "email": { "type": "string", "format": "email" },
            "amount": { "type": "integer", "minimum": 1, "maximum": 1000 }
        }
    }"#;
    std::fs::write(&schema_path, schema_json).unwrap();

    let sample_csv_path = read_dir.join("customers.csv");
    std::fs::write(
        &sample_csv_path,
        "id,email,amount\n550e8400-e29b-41d4-a716-446655440000,alice.secret@private.corp,100\n550e8400-e29b-41d4-a716-446655440001,bob.secret@private.corp,250\n",
    )
    .unwrap();

    let mut client = McpClient::spawn(&[
        "--allow-dir",
        read_dir.to_str().unwrap(),
        "--allow-write-dir",
        write_dir.to_str().unwrap(),
        "--max-rows",
        "500",
        "--max-inline-bytes",
        "65536",
    ]);

    // 1. initialize + notifications/initialized + ping
    let init = client.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }));
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "mocksmith-mcp");

    client.notify(json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    }));

    let ping = client.request(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "ping"
    }));
    assert_eq!(ping["result"], json!({}));

    // 2. tools/list
    let list = client.request(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list"
    }));
    let tools = list["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "inspect_dataset",
            "emit_policy",
            "generate_fixtures",
            "validate_dataset"
        ]
    );
    // Ensure neither show_top_values nor salt appears in any tool schema.
    let serialized_tools = serde_json::to_string(&tools).unwrap();
    assert!(!serialized_tools.contains("show_top_values"));
    assert!(!serialized_tools.contains("\"salt\""));

    // 3. inspect_dataset (allowlisted file, zero raw PII leaked)
    let inspect = client.request(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "inspect_dataset",
            "arguments": { "path": sample_csv_path.to_str().unwrap() }
        }
    }));
    assert_eq!(inspect["result"]["isError"], false);
    let inspect_text = inspect["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!inspect_text.contains("alice.secret@private.corp"));
    assert!(!inspect_text.contains("bob.secret@private.corp"));
    let inspect_val: Value = serde_json::from_str(inspect_text).unwrap();
    assert_eq!(inspect_val["report_version"], "1");
    assert_eq!(inspect_val["has_pii"], true);

    // 4. emit_policy (zero raw values)
    let policy = client.request(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "emit_policy",
            "arguments": { "path": sample_csv_path.to_str().unwrap(), "alias": "customers" }
        }
    }));
    assert_eq!(policy["result"]["isError"], false);
    let policy_toml = policy["result"]["content"][0]["text"].as_str().unwrap();
    assert!(policy_toml.contains("customers.email"));
    assert!(!policy_toml.contains("alice.secret@private.corp"));

    // 5. generate_fixtures inline + validate_dataset
    let gen_inline = client.request(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": {
                "schema_path": schema_path.to_str().unwrap(),
                "rows": 5,
                "seed": 42,
                "format": "jsonl"
            }
        }
    }));
    assert_eq!(gen_inline["result"]["isError"], false);
    let gen_payload: Value =
        serde_json::from_str(gen_inline["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(gen_payload["rows_emitted"], 5);
    assert_eq!(gen_payload["validated"], true);
    let generated_jsonl = gen_payload["data"].as_str().unwrap();

    let val_ok = client.request(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "validate_dataset",
            "arguments": {
                "schema_content": schema_json,
                "data_content": generated_jsonl,
                "data_format": "jsonl"
            }
        }
    }));
    assert_eq!(val_ok["result"]["isError"], false);
    let val_ok_json: Value =
        serde_json::from_str(val_ok["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(val_ok_json["valid"], true);
    assert_eq!(val_ok_json["records_checked"], 5);

    // 6. validate_dataset on bad PII row never leaks raw value
    let val_bad = client.request(json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "validate_dataset",
            "arguments": {
                "schema_content": schema_json,
                "data_content": "{\"id\":\"SECRET-RAW-ID\",\"email\":\"SECRET-NOT-EMAIL\",\"amount\":-10}\n",
                "data_format": "jsonl"
            }
        }
    }));
    assert_eq!(val_bad["result"]["isError"], false);
    let val_bad_text = val_bad["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!val_bad_text.contains("SECRET-RAW-ID"));
    assert!(!val_bad_text.contains("SECRET-NOT-EMAIL"));
    let val_bad_json: Value = serde_json::from_str(val_bad_text).unwrap();
    assert_eq!(val_bad_json["valid"], false);
    assert!(val_bad_json["violation_count"].as_u64().unwrap() >= 3);

    // 7. Parquet generate -> inspect -> validate when compiled with parquet feature
    #[cfg(feature = "parquet")]
    {
        let pq_out = write_dir.join("out.parquet");
        let gen_pq = client.request(json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "generate_fixtures",
                "arguments": {
                    "schema_path": schema_path.to_str().unwrap(),
                    "rows": 20,
                    "seed": 7,
                    "format": "parquet",
                    "parquet_compression": "zstd",
                    "output_path": pq_out.to_str().unwrap()
                }
            }
        }));
        assert_eq!(gen_pq["result"]["isError"], false);
        assert!(pq_out.exists());

        // Copy generated parquet into read_dir and validate it via MCP
        let pq_read = read_dir.join("in.parquet");
        std::fs::copy(&pq_out, &pq_read).unwrap();
        let val_pq = client.request(json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "validate_dataset",
                "arguments": {
                    "schema_path": schema_path.to_str().unwrap(),
                    "data_path": pq_read.to_str().unwrap()
                }
            }
        }));
        assert_eq!(val_pq["result"]["isError"], false);
        let val_pq_json: Value =
            serde_json::from_str(val_pq["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(val_pq_json["valid"], true);
        assert_eq!(val_pq_json["records_checked"], 20);
    }

    // 8. Relational SQL DDL out_dir write
    let rel_dir = write_dir.join("rel_out");
    let ddl = "CREATE TABLE orgs (id INT PRIMARY KEY, name VARCHAR(40) NOT NULL); \
               CREATE TABLE users (id INT PRIMARY KEY, org_id INT NOT NULL REFERENCES orgs(id), email VARCHAR(80) NOT NULL);";
    let gen_rel = client.request(json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": {
                "schema_content": ddl,
                "schema_type": "sql",
                "rows": 3,
                "format": "jsonl",
                "out_dir": rel_dir.to_str().unwrap()
            }
        }
    }));
    assert_eq!(gen_rel["result"]["isError"], false);
    assert!(rel_dir.join("orgs.jsonl").exists());
    assert!(rel_dir.join("users.jsonl").exists());

    // 9. Malformed JSON-RPC error codes
    client.send_raw("{not-valid-json");
    let mut bad_line = String::new();
    client.stdout.read_line(&mut bad_line).unwrap();
    let parse_err: Value = serde_json::from_str(&bad_line).unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    let unknown_method = client.request(json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "does/not/exist"
    }));
    assert_eq!(unknown_method["error"]["code"], -32601);

    let unknown_tool = client.request(json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "tools/call",
        "params": { "name": "nonexistent_tool", "arguments": {} }
    }));
    assert_eq!(unknown_tool["error"]["code"], -32602);

    client.shutdown();
}

#[test]
fn sandbox_blocks_traversal_symlinks_disabled_writes_and_caps() {
    let dir = TempDir::new().expect("tempdir");
    let allowed = dir.path().join("allowed");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let secret_file = outside.join("secret.csv");
    std::fs::write(&secret_file, "email\nsecret@outside.corp\n").unwrap();

    let big_file = allowed.join("big.csv");
    std::fs::write(&big_file, format!("val\n{}\n", "a".repeat(512))).unwrap();

    // Symlink inside --allow-dir pointing outside
    #[cfg(unix)]
    let escape_link = {
        let link = allowed.join("escape.csv");
        std::os::unix::fs::symlink(&secret_file, &link).unwrap();
        link
    };

    // Start read-only server (no --allow-write-dir) with tight caps
    let mut client = McpClient::spawn(&[
        "--allow-dir",
        allowed.to_str().unwrap(),
        "--max-rows",
        "10",
        "--max-inline-bytes",
        "128",
        "--max-input-bytes",
        "256",
    ]);

    // 1. ../ traversal denied
    let traversal = allowed.join("..").join("outside").join("secret.csv");
    let res_trav = client.request(json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "inspect_dataset",
            "arguments": { "path": traversal.to_str().unwrap() }
        }
    }));
    assert_eq!(res_trav["result"]["isError"], true);
    let msg_trav = res_trav["result"]["content"][0]["text"].as_str().unwrap();
    assert!(msg_trav.contains("denied") || msg_trav.contains("outside"));
    assert!(!msg_trav.contains("secret@outside.corp"));

    // 2. Symlink pointing outside --allow-dir denied
    #[cfg(unix)]
    {
        let res_sym = client.request(json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "inspect_dataset",
                "arguments": { "path": escape_link.to_str().unwrap() }
            }
        }));
        assert_eq!(res_sym["result"]["isError"], true);
        let msg_sym = res_sym["result"]["content"][0]["text"].as_str().unwrap();
        assert!(msg_sym.contains("symlink"));
        assert!(!msg_sym.contains("secret@outside.corp"));
    }

    // 3. Write attempt when --allow-write-dir is empty denied
    let schema = r#"{"type":"object","required":["id"],"properties":{"id":{"type":"string","format":"uuid"}}}"#;
    let out_file = allowed.join("out.jsonl");
    let res_write = client.request(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": {
                "schema_content": schema,
                "rows": 2,
                "output_path": out_file.to_str().unwrap()
            }
        }
    }));
    assert_eq!(res_write["result"]["isError"], true);
    assert!(!Path::new(&out_file).exists());

    // 4. Exceeding --max-rows returns isError: true
    let res_rows = client.request(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": { "schema_content": schema, "rows": 11 }
        }
    }));
    assert_eq!(res_rows["result"]["isError"], true);

    // 5. Exceeding --max-inline-bytes returns isError: true
    let res_bytes = client.request(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": { "schema_content": schema, "rows": 10 }
        }
    }));
    assert_eq!(res_bytes["result"]["isError"], true);
    assert!(
        res_bytes["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--max-inline-bytes")
    );

    // 6. Inline parquet rejected (requires output_path / out_dir)
    let res_pq = client.request(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "generate_fixtures",
            "arguments": { "schema_content": schema, "rows": 2, "format": "parquet" }
        }
    }));
    assert_eq!(res_pq["result"]["isError"], true);

    // 7. Oversized allowlisted text file rejected by --max-input-bytes
    let res_big = client.request(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "inspect_dataset",
            "arguments": { "path": big_file.to_str().unwrap() }
        }
    }));
    assert_eq!(res_big["result"]["isError"], true);
    assert!(
        res_big["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("--max-input-bytes")
    );

    client.shutdown();
}
