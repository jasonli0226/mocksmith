use std::io::{BufRead, Write};

use serde::Deserialize;
use serde_json::{Value, json};

use crate::tools::{ServerConfig, ToolCallOutcome, call_tool, tool_definitions};

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_REQUEST_LINE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB per JSON-RPC message

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

enum LineRead {
    Eof,
    Line(String),
    TooLong,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, limit: usize) -> std::io::Result<LineRead> {
    let mut buf = Vec::new();
    let mut exceeded = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() && !exceeded {
                return Ok(LineRead::Eof);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            if !exceeded {
                if buf.len() + nl_pos <= limit {
                    buf.extend_from_slice(&available[..nl_pos]);
                } else {
                    exceeded = true;
                }
            }
            reader.consume(nl_pos + 1);
            break;
        }
        let chunk_len = available.len();
        if !exceeded {
            if buf.len() + chunk_len <= limit {
                buf.extend_from_slice(available);
            } else {
                exceeded = true;
                buf.clear();
            }
        }
        reader.consume(chunk_len);
    }

    if exceeded {
        return Ok(LineRead::TooLong);
    }
    if buf.ends_with(b"\r") {
        buf.pop();
    }
    String::from_utf8(buf).map(LineRead::Line).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 JSON-RPC line")
    })
}

fn write_json_line<W: Write>(writer: &mut W, payload: &Value) -> std::io::Result<()> {
    let encoded = serde_json::to_string(payload)
        .map_err(|e| std::io::Error::other(format!("JSON serialization error: {e}")))?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    })
}

/// Run the synchronous newline-delimited JSON-RPC 2.0 MCP server loop until EOF.
pub fn run_stdio_loop<R: BufRead, W: Write>(
    reader: R,
    writer: W,
    config: &ServerConfig,
) -> std::io::Result<()> {
    run_stdio_loop_with_limit(reader, writer, config, MAX_REQUEST_LINE_BYTES)
}

fn run_stdio_loop_with_limit<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    config: &ServerConfig,
    line_limit: usize,
) -> std::io::Result<()> {
    loop {
        let line = match read_bounded_line(&mut reader, line_limit) {
            Ok(LineRead::Eof) => break,
            Ok(LineRead::TooLong) => {
                let err = jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    format!("JSON-RPC message exceeds {line_limit} byte limit"),
                );
                write_json_line(&mut writer, &err)?;
                continue;
            }
            Ok(LineRead::Line(s)) => s,
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                let err = jsonrpc_error(Value::Null, JSONRPC_PARSE_ERROR, e.to_string());
                write_json_line(&mut writer, &err)?;
                continue;
            }
            Err(e) => return Err(e),
        };

        if line.trim().is_empty() {
            continue;
        }

        if let Some(response) = handle_line(&line, config) {
            write_json_line(&mut writer, &response)?;
        }
    }
    Ok(())
}

pub fn handle_line(line: &str, config: &ServerConfig) -> Option<Value> {
    let raw: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                format!("invalid JSON: {e}"),
            ));
        }
    };

    let Some(obj) = raw.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC request must be a JSON object",
        ));
    };

    let req_id = obj.get("id").cloned();
    let req: JsonRpcRequest = match serde_json::from_value(raw) {
        Ok(r) => r,
        Err(e) => {
            return Some(jsonrpc_error(
                req_id.unwrap_or(Value::Null),
                JSONRPC_INVALID_REQUEST,
                format!("invalid JSON-RPC request: {e}"),
            ));
        }
    };

    if req.jsonrpc != "2.0" {
        return Some(jsonrpc_error(
            req.id.unwrap_or(Value::Null),
            JSONRPC_INVALID_REQUEST,
            "jsonrpc version must be '2.0'",
        ));
    }

    // Notifications omit `id` and never receive a JSON-RPC response.
    let id = req.id?;

    // JSON-RPC 2.0 §4: `id` must be a string, number, or null (never object/array/bool).
    if !matches!(id, Value::String(_) | Value::Number(_) | Value::Null) {
        return Some(jsonrpc_error(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 'id' must be a string, number, or null",
        ));
    }

    match req.method.as_str() {
        "initialize" => {
            let requested_version = req
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let negotiated = requested_version
                .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);

            Some(jsonrpc_result(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "mocksmith-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => Some(jsonrpc_result(id, json!({}))),
        "tools/list" => Some(jsonrpc_result(
            id,
            json!({
                "tools": tool_definitions()
            }),
        )),
        "tools/call" => {
            let Some(params) = req.params.as_ref().and_then(Value::as_object) else {
                return Some(jsonrpc_error(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call params must be an object with 'name'",
                ));
            };
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call params missing string field 'name'",
                ));
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return Some(jsonrpc_error(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call 'arguments' must be a JSON object",
                ));
            }

            match call_tool(config, name, arguments) {
                ToolCallOutcome::Ok(text) => Some(jsonrpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false
                    }),
                )),
                ToolCallOutcome::ToolError(msg) => Some(jsonrpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                )),
                ToolCallOutcome::UnknownTool(tool) => Some(jsonrpc_error(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    format!("unknown tool '{tool}'"),
                )),
            }
        }
        other => Some(jsonrpc_error(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("method not found: '{other}'"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::sandbox::PathSandbox;
    use crate::tools::{DEFAULT_MAX_INLINE_BYTES, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_ROWS};

    fn test_config() -> ServerConfig {
        ServerConfig {
            sandbox: PathSandbox::new(&[], &[], DEFAULT_MAX_INPUT_BYTES).unwrap(),
            max_rows: DEFAULT_MAX_ROWS,
            max_inline_bytes: DEFAULT_MAX_INLINE_BYTES,
        }
    }

    #[test]
    fn oversized_line_returns_invalid_request_and_loop_survives_for_next_message() {
        let cfg = test_config();
        let huge_line = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"pad\":\"{}\"}}",
            "x".repeat(256)
        );
        let next_line = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let input = format!("{huge_line}\n{next_line}\n");

        let mut out = Vec::new();
        run_stdio_loop_with_limit(Cursor::new(input.as_bytes()), &mut out, &cfg, 64).unwrap();

        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["id"], Value::Null);
        assert_eq!(lines[0]["error"]["code"], JSONRPC_INVALID_REQUEST);
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"], json!({}));
    }

    #[test]
    fn rejects_non_scalar_jsonrpc_id_per_spec() {
        let cfg = test_config();
        let res = handle_line(
            r#"{"jsonrpc":"2.0","id":{"bad":true},"method":"ping"}"#,
            &cfg,
        )
        .unwrap();
        assert_eq!(res["id"], Value::Null);
        assert_eq!(res["error"]["code"], JSONRPC_INVALID_REQUEST);
    }
}
