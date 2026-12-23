use std::io::Write;
use std::process::{Command, Stdio};

use tempfile::NamedTempFile;

fn mocksmith_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mocksmith"))
}

const USER_SCHEMA: &str = r#"{
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "title": "User",
    "type": "object",
    "required": ["id", "email", "age"],
    "additionalProperties": false,
    "properties": {
        "id": { "type": "string", "format": "uuid" },
        "email": { "type": "string", "format": "email" },
        "age": { "type": "integer", "minimum": 18, "maximum": 99 },
        "nickname": { "type": ["string", "null"], "minLength": 2, "maxLength": 20 }
    }
}"#;

#[test]
fn generate_from_stdin_with_validate_and_json_report() {
    let mut child = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            "-",
            "--rows",
            "15",
            "--seed",
            "123",
            "--format",
            "jsonl",
            "--validate",
            "--report",
            "json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mocksmith");

    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(USER_SCHEMA.as_bytes())
        .unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));

    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 15);

    let stderr = String::from_utf8(output.stderr).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stderr).expect("valid report json");
    assert_eq!(report["report_version"], "1");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["metrics"]["rows_emitted"], 15);
    assert_eq!(report["resolved_options"]["seed"], 123);
    assert_eq!(report["resolved_options"]["seed_was_default"], false);
    assert_eq!(report["validation"]["violations"], 0);
}

#[test]
fn generate_edge_cases_and_minimal_csv() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file.write_all(USER_SCHEMA.as_bytes()).unwrap();

    // Edge cases default suite (no --rows)
    let edge_out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema_file.path().to_str().unwrap(),
            "--profile",
            "edge-cases",
            "--format",
            "json",
            "--validate",
        ])
        .output()
        .unwrap();
    assert_eq!(edge_out.status.code(), Some(0));
    let arr: Vec<serde_json::Value> = serde_json::from_slice(&edge_out.stdout).unwrap();
    assert!(arr.len() >= 3);

    // Minimal + CSV only includes required columns
    let min_csv = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema_file.path().to_str().unwrap(),
            "--profile",
            "minimal",
            "--rows",
            "3",
            "--format",
            "csv",
        ])
        .output()
        .unwrap();
    assert_eq!(min_csv.status.code(), Some(0));
    let csv_str = String::from_utf8(min_csv.stdout).unwrap();
    let first_line = csv_str.lines().next().unwrap();
    assert_eq!(first_line, "id,email,age");
}

#[test]
fn unsupported_json_schema_keyword_exits_with_code_3() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file
        .write_all(
            br#"{
                "type": "object",
                "properties": { "a": { "type": "string" } },
                "not": { "required": ["a"] }
            }"#,
        )
        .unwrap();

    let out = mocksmith_bin()
        .args(["generate", "--schema", schema_file.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn validate_rejects_double_stdin_with_exit_code_2() {
    let out = mocksmith_bin()
        .args(["validate", "--schema", "-", "-"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn validate_exits_5_on_invalid_data_without_leaking_raw_values() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file.write_all(USER_SCHEMA.as_bytes()).unwrap();

    let mut data_file = NamedTempFile::new().unwrap();
    data_file
        .write_all(
            br#"{"id":"RAW_SECRET_BAD_UUID","email":"raw.secret.leak@private.corp","age":10}"#,
        )
        .unwrap();

    let out = mocksmith_bin()
        .args([
            "validate",
            "--schema",
            schema_file.path().to_str().unwrap(),
            data_file.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(5));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["report_version"], "1");
    assert_eq!(parsed["valid"], false);
    assert!(!stdout.contains("RAW_SECRET_BAD_UUID"));
    assert!(!stdout.contains("raw.secret.leak@private.corp"));
}

#[test]
fn inspect_fail_on_pii_exits_4_and_hides_raw_values() {
    let mut pii_csv = NamedTempFile::with_suffix(".csv").unwrap();
    pii_csv
        .write_all(
            b"user_id,email,amount\n\
              550e8400-e29b-41d4-a716-446655440000,topsecret.alice@corp.io,100\n\
              550e8400-e29b-41d4-a716-446655440001,topsecret.bob@corp.io,200\n",
        )
        .unwrap();

    let out = mocksmith_bin()
        .args([
            "inspect",
            pii_csv.path().to_str().unwrap(),
            "--fail-on-pii",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("topsecret.alice@corp.io"));
    assert!(!stdout.contains("topsecret.bob@corp.io"));

    let mut clean_csv = NamedTempFile::with_suffix(".csv").unwrap();
    clean_csv
        .write_all(b"sku,quantity,price\nWIDGET-1,5,19.99\nWIDGET-2,12,4.50\n")
        .unwrap();

    let clean_out = mocksmith_bin()
        .args([
            "inspect",
            clean_csv.path().to_str().unwrap(),
            "--fail-on-pii",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(clean_out.status.code(), Some(0));
}

#[test]
fn generate_max_rows_guard_exits_2() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file.write_all(USER_SCHEMA.as_bytes()).unwrap();

    let out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema_file.path().to_str().unwrap(),
            "--rows",
            "500",
            "--max-rows",
            "100",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn generate_max_bytes_guard_exits_2_for_all_formats() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file.write_all(USER_SCHEMA.as_bytes()).unwrap();

    for fmt in ["json", "jsonl", "csv"] {
        let out = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                schema_file.path().to_str().unwrap(),
                "--rows",
                "20",
                "--format",
                fmt,
                "--max-bytes",
                "64",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit code 2 for --format {fmt} exceeding --max-bytes"
        );
    }
}

#[test]
fn default_seed_warning_is_included_in_json_report() {
    let mut schema_file = NamedTempFile::new().unwrap();
    schema_file.write_all(USER_SCHEMA.as_bytes()).unwrap();

    let out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema_file.path().to_str().unwrap(),
            "--rows",
            "2",
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(report["resolved_options"]["seed_was_default"], true);
    assert!(
        !report["warnings"].as_array().unwrap().is_empty(),
        "expected default seed warning in json report"
    );
}
