use std::fs;
use std::process::Command;

use serde_json::Value;
use tempfile::tempdir;

fn mocksmith_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mocksmith"))
}

const OPENAPI_YAML: &str = r##"
openapi: 3.0.3
info:
  title: Shop API
  version: "1.0.0"
components:
  schemas:
    Address:
      type: object
      required: [city]
      properties:
        city:
          type: string
          minLength: 2
          maxLength: 32
    Customer:
      type: object
      required: [id, email, address]
      additionalProperties: false
      properties:
        id:
          type: integer
          format: int32
          minimum: 0
          exclusiveMinimum: true
        email:
          type: string
          format: email
        note:
          type: string
          nullable: true
        address:
          $ref: "#/components/schemas/Address"
"##;

const MULTI_TABLE_DDL: &str = r#"
CREATE TYPE order_status AS ENUM ('pending', 'paid', 'shipped');

CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL,
    status order_status NOT NULL DEFAULT 'pending',
    total NUMERIC(10, 2) NOT NULL CHECK (total >= 0 AND total <= 10000),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(100) NOT NULL UNIQUE,
    manager_id INTEGER REFERENCES users(id)
);

ALTER TABLE orders
    ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id);
"#;

#[test]
fn openapi_generate_and_validate_roundtrip() {
    let dir = tempdir().unwrap();
    let api_path = dir.path().join("shop.yaml");
    let data_path = dir.path().join("customers.jsonl");
    fs::write(&api_path, OPENAPI_YAML).unwrap();

    // Generate validated JSONL from OpenAPI component
    let out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            api_path.to_str().unwrap(),
            "--component",
            "Customer",
            "--rows",
            "8",
            "--seed",
            "7",
            "--format",
            "jsonl",
            "--output",
            data_path.to_str().unwrap(),
            "--validate",
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(report["report_version"], "1");
    assert_eq!(report["metrics"]["rows_emitted"], 8);
    assert_eq!(report["resolved_options"]["component"], "Customer");

    // Validate generated file against same OpenAPI component -> exit 0
    let val_ok = mocksmith_bin()
        .args([
            "validate",
            "--schema",
            api_path.to_str().unwrap(),
            "--component",
            "Customer",
            data_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(val_ok.status.success());
    let val_json: Value = serde_json::from_slice(&val_ok.stdout).unwrap();
    assert_eq!(val_json["valid"], true);
    assert_eq!(val_json["records_checked"], 8);

    // Invalid record -> exit 5 without echoing raw email
    let bad_path = dir.path().join("bad.jsonl");
    fs::write(
        &bad_path,
        r#"{"id": 0, "email": "SECRET-NOT-EMAIL", "address": {"city": "X"}}"#,
    )
    .unwrap();
    let val_bad = mocksmith_bin()
        .args([
            "validate",
            "--schema",
            api_path.to_str().unwrap(),
            "--component",
            "Customer",
            bad_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(val_bad.status.code(), Some(5));
    let body = String::from_utf8(val_bad.stdout).unwrap();
    assert!(!body.contains("SECRET-NOT-EMAIL"));
}

#[test]
fn yaml_json_schema_auto_fallback_works_via_cli() {
    let dir = tempdir().unwrap();
    let yaml_schema = dir.path().join("item.yaml");
    fs::write(
        &yaml_schema,
        "title: Item\ntype: object\nrequired: [sku]\nproperties:\n  sku:\n    type: string\n    minLength: 4\n",
    )
    .unwrap();

    let out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            yaml_schema.to_str().unwrap(),
            "--rows",
            "3",
            "--seed",
            "1",
            "--format",
            "sql",
            "--table",
            "custom_items",
            "--sql-dialect",
            "mysql",
            "--validate",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let sql = String::from_utf8(out.stdout).unwrap();
    assert_eq!(sql.lines().count(), 3);
    assert!(sql.contains("INSERT INTO `custom_items` (`sku`) VALUES"));
}

#[test]
fn multi_table_sql_ddl_generates_topological_sql_and_grouped_json() {
    let dir = tempdir().unwrap();
    let ddl_path = dir.path().join("schema.sql");
    fs::write(&ddl_path, MULTI_TABLE_DDL).unwrap();

    // 1. Multi-table SQL script with batch-size 2 and --validate
    let sql_out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--sql-batch-size",
            "2",
            "--table-rows",
            "users=4",
            "--table-rows",
            "orders=6",
            "--seed",
            "42",
            "--format",
            "sql",
            "--validate",
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        sql_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sql_out.stderr)
    );
    let sql_text = String::from_utf8(sql_out.stdout).unwrap();
    let users_pos = sql_text
        .find("-- Table: users")
        .expect("users section present");
    let orders_pos = sql_text
        .find("-- Table: orders")
        .expect("orders section present");
    assert!(
        users_pos < orders_pos,
        "parent table users must be emitted before child table orders"
    );
    assert!(sql_text.contains(r#"INSERT INTO "users" ("id", "email", "manager_id") VALUES"#));
    assert!(sql_text.contains(
        r#"INSERT INTO "orders" ("id", "user_id", "status", "total", "created_at") VALUES"#
    ));
    let report: Value = serde_json::from_slice(&sql_out.stderr).unwrap();
    assert_eq!(report["metrics"]["rows_emitted"], 10);
    assert_eq!(report["validation"]["violations"], 0);

    // 2. Grouped multi-table JSON stream
    let json_out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--table-rows",
            "users=3",
            "--table-rows",
            "orders=5",
            "--seed",
            "42",
            "--format",
            "json",
            "--validate",
        ])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let grouped: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(grouped["users"].as_array().unwrap().len(), 3);
    assert_eq!(grouped["orders"].as_array().unwrap().len(), 5);

    // 3. Single table selection with --table orders (still respects parent users IDs 1..=3)
    let single_out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--table",
            "orders",
            "--table-rows",
            "users=3",
            "--table-rows",
            "orders=5",
            "--seed",
            "42",
            "--format",
            "jsonl",
            "--validate",
        ])
        .output()
        .unwrap();
    assert!(single_out.status.success());
    let lines: Vec<&str> = std::str::from_utf8(&single_out.stdout)
        .unwrap()
        .lines()
        .collect();
    assert_eq!(lines.len(), 5);
    for line in lines {
        let rec: Value = serde_json::from_str(line).unwrap();
        let uid = rec["user_id"].as_i64().unwrap();
        assert!((1..=3).contains(&uid));
    }
}

#[test]
fn multi_table_out_dir_writes_per_table_files_and_rolls_back_on_max_bytes() {
    let dir = tempdir().unwrap();
    let ddl_path = dir.path().join("schema.sql");
    fs::write(&ddl_path, MULTI_TABLE_DDL).unwrap();

    // Success case: CSV per table
    let csv_dir = dir.path().join("csv_out");
    let ok = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--rows",
            "4",
            "--seed",
            "9",
            "--format",
            "csv",
            "--out-dir",
            csv_dir.to_str().unwrap(),
            "--validate",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let users_csv = fs::read_to_string(csv_dir.join("users.csv")).unwrap();
    let orders_csv = fs::read_to_string(csv_dir.join("orders.csv")).unwrap();
    assert_eq!(users_csv.lines().count(), 5); // header + 4 rows
    assert_eq!(orders_csv.lines().count(), 5);

    // Atomic rollback on --max-bytes failure: zero persisted files in out-dir
    let fail_dir = dir.path().join("fail_out");
    let failed = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--rows",
            "10",
            "--seed",
            "9",
            "--format",
            "jsonl",
            "--max-bytes",
            "80",
            "--out-dir",
            fail_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(2));
    assert!(!fail_dir.join("users.jsonl").exists());
    assert!(!fail_dir.join("orders.jsonl").exists());
}

#[test]
fn phase3a_error_exit_codes_are_precise() {
    let dir = tempdir().unwrap();

    // 1. Ambiguous OpenAPI without --component -> exit 2
    let api_path = dir.path().join("shop.yaml");
    fs::write(&api_path, OPENAPI_YAML).unwrap();
    let res = mocksmith_bin()
        .args(["generate", "--schema", api_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 2. Swagger 2.0 -> exit 3
    let sw_path = dir.path().join("swagger.yaml");
    fs::write(&sw_path, "swagger: '2.0'\ninfo:\n  title: Old\n").unwrap();
    let res = mocksmith_bin()
        .args(["generate", "--schema", sw_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));

    // 3. Multi-table CSV without --out-dir or --table -> exit 2
    let ddl_path = dir.path().join("schema.sql");
    fs::write(&ddl_path, MULTI_TABLE_DDL).unwrap();
    let res = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--format",
            "csv",
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 4. Empty parent with NOT NULL FK -> exit 2
    let res = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            ddl_path.to_str().unwrap(),
            "--sql-dialect",
            "postgres",
            "--table-rows",
            "users=0",
            "--table-rows",
            "orders=3",
            "--format",
            "sql",
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(2));

    // 5. Cyclic SQL DDL -> exit 3
    let cyc_path = dir.path().join("cycle.sql");
    fs::write(
        &cyc_path,
        "CREATE TABLE a (id INT PRIMARY KEY, b_id INT REFERENCES b(id));\nCREATE TABLE b (id INT PRIMARY KEY, a_id INT REFERENCES a(id));\n",
    )
    .unwrap();
    let res = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            cyc_path.to_str().unwrap(),
            "--format",
            "sql",
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));

    // 6. Unsupported SQL column type -> exit 3
    let bad_type = dir.path().join("bad_type.sql");
    fs::write(
        &bad_type,
        "CREATE TABLE bin (id INT PRIMARY KEY, raw BYTEA);\n",
    )
    .unwrap();
    let res = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            bad_type.to_str().unwrap(),
            "--format",
            "sql",
        ])
        .output()
        .unwrap();
    assert_eq!(res.status.code(), Some(3));
}
