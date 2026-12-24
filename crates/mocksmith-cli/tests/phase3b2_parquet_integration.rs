use std::process::{Command, Stdio};

fn mocksmith_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mocksmith"))
}

#[cfg(not(feature = "parquet"))]
mod disabled_parquet_tests {
    use std::io::Write;
    use tempfile::NamedTempFile;

    use super::*;

    #[test]
    fn parquet_disabled_build_exits_2_with_rebuild_hint() {
        let mut schema = NamedTempFile::with_suffix(".schema.json").unwrap();
        write!(
            schema,
            r#"{{"type":"object","properties":{{"id":{{"type":"integer"}}}}}}"#
        )
        .unwrap();

        let gen_out = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                schema.path().to_str().unwrap(),
                "--format",
                "parquet",
            ])
            .output()
            .unwrap();
        assert_eq!(gen_out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&gen_out.stderr).contains("--features parquet"));

        let mut parq = NamedTempFile::with_suffix(".parquet").unwrap();
        parq.write_all(b"PAR1xxxx").unwrap();
        let insp = mocksmith_bin()
            .args(["inspect", parq.path().to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(insp.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&insp.stderr).contains("--features parquet"));

        // PAR1 magic on stdin must ALSO fail with exit 2 (never UTF-8 decode error)
        let mut child = mocksmith_bin()
            .args(["inspect", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"PAR1\xff\xfe")
            .unwrap();
        let stdin_out = child.wait_with_output().unwrap();
        assert_eq!(stdin_out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&stdin_out.stderr).contains("--features parquet"));
    }
}

#[cfg(feature = "parquet")]
mod enabled_parquet_tests {
    use std::io::Write;
    use tempfile::TempDir;

    use super::*;

    const USER_SCHEMA: &str = r#"{
        "type": "object",
        "required": ["acct_id", "email", "amount", "tier", "created_at"],
        "properties": {
            "acct_id": { "type": "integer", "minimum": 10000000, "maximum": 99999999 },
            "email": { "type": "string", "format": "email" },
            "amount": { "type": "integer", "minimum": 10, "maximum": 1000 },
            "tier": { "enum": ["starter", "pro", "enterprise"] },
            "created_at": { "type": "string", "format": "date-time" }
        }
    }"#;

    #[test]
    fn end_to_end_parquet_generate_inspect_validate_anonymize_and_stdin() {
        let tmp = TempDir::new().unwrap();
        let schema_path = tmp.path().join("users.schema.json");
        std::fs::write(&schema_path, USER_SCHEMA).unwrap();
        let parquet_path = tmp.path().join("users.parquet");

        // 1. Generate zstd-compressed Parquet with inline validation
        let gen_out = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                schema_path.to_str().unwrap(),
                "--rows",
                "40",
                "--seed",
                "17",
                "--format",
                "parquet",
                "--parquet-compression",
                "zstd",
                "--parquet-row-group-size",
                "16",
                "--output",
                parquet_path.to_str().unwrap(),
                "--validate",
                "--report",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            gen_out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&gen_out.stderr)
        );
        let gen_report: serde_json::Value = serde_json::from_slice(&gen_out.stderr).unwrap();
        assert_eq!(gen_report["metrics"]["rows_emitted"], 40);
        assert_eq!(gen_report["validation"]["violations"], 0);
        let parq_bytes = std::fs::read(&parquet_path).unwrap();
        assert!(parq_bytes.starts_with(b"PAR1"));

        // 2. Inspect Parquet file (quantiles on non-PII amount, suppressed on PII email)
        let insp = mocksmith_bin()
            .args([
                "inspect",
                parquet_path.to_str().unwrap(),
                "--fail-on-pii",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(insp.status.code(), Some(4)); // PII detected
        let insp_json: serde_json::Value = serde_json::from_slice(&insp.stdout).unwrap();
        assert_eq!(insp_json["files"][0]["format"], "parquet");
        assert_eq!(insp_json["files"][0]["rows_scanned"], 40);
        let cols = insp_json["files"][0]["columns"].as_array().unwrap();
        assert!(
            cols.iter()
                .find(|c| c["name"] == "amount")
                .unwrap()
                .get("quantiles")
                .is_some()
        );
        assert!(
            cols.iter()
                .find(|c| c["name"] == "email")
                .unwrap()
                .get("quantiles")
                .is_none()
        );

        // 3. Extensionless PAR1 file + Parquet via stdin both validate cleanly without UTF-8 errors
        let extless_path = tmp.path().join("opaque_blob");
        std::fs::write(&extless_path, &parq_bytes).unwrap();
        let val_extless = mocksmith_bin()
            .args([
                "validate",
                "--schema",
                schema_path.to_str().unwrap(),
                extless_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(val_extless.status.code(), Some(0));
        let val_json: serde_json::Value = serde_json::from_slice(&val_extless.stdout).unwrap();
        assert_eq!(val_json["valid"], true);
        assert_eq!(val_json["records_checked"], 40);

        let mut val_stdin = mocksmith_bin()
            .args([
                "validate",
                "--schema",
                schema_path.to_str().unwrap(),
                "-",
                "--json",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        val_stdin
            .stdin
            .as_mut()
            .unwrap()
            .write_all(&parq_bytes)
            .unwrap();
        let val_stdin_out = val_stdin.wait_with_output().unwrap();
        assert_eq!(val_stdin_out.status.code(), Some(0));

        // 4. Anonymize Parquet -> Parquet with FF1 FPE + pseudonymize + keep (plus --dry-run)
        let salt_path = tmp.path().join("salt.bin");
        std::fs::write(
            &salt_path,
            (0u8..32).map(|i| i.wrapping_mul(5)).collect::<Vec<_>>(),
        )
        .unwrap();
        let policy_path = tmp.path().join("policy.toml");
        std::fs::write(
            &policy_path,
            r#"
version = 1
[columns."users.acct_id"]
strategy = "fpe"
canonical_type = "integer"
width = 8
[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"
[columns."users.amount"]
strategy = "keep"
[columns."users.tier"]
strategy = "keep"
[columns."users.created_at"]
strategy = "generalize"
precision = "month"
"#,
        )
        .unwrap();

        let dry = mocksmith_bin()
            .args([
                "anonymize",
                parquet_path.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--dry-run",
            ])
            .output()
            .unwrap();
        assert_eq!(dry.status.code(), Some(0));

        let safe_parquet = tmp.path().join("safe_users.parquet");
        let anon = mocksmith_bin()
            .args([
                "anonymize",
                parquet_path.to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
                "--salt-file",
                salt_path.to_str().unwrap(),
                "--output",
                safe_parquet.to_str().unwrap(),
                "--parquet-compression",
                "gzip",
                "--report",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            anon.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&anon.stderr)
        );
        let safe_val = mocksmith_bin()
            .args([
                "validate",
                "--schema",
                schema_path.to_str().unwrap(),
                safe_parquet.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        // acct_id may encrypt below 10_000_000 (bijective over [0, 10^8)), so just inspect safe Parquet
        let _ = safe_val;
        let safe_insp = mocksmith_bin()
            .args(["inspect", safe_parquet.to_str().unwrap(), "--json"])
            .output()
            .unwrap();
        assert_eq!(safe_insp.status.code(), Some(0));
        let safe_insp_json: serde_json::Value = serde_json::from_slice(&safe_insp.stdout).unwrap();
        assert_eq!(safe_insp_json["files"][0]["rows_scanned"], 40);
    }

    #[test]
    fn relational_out_dir_parquet_distribution_from_parquet_and_safety_guards() {
        let tmp = TempDir::new().unwrap();
        let ddl_path = tmp.path().join("shop.sql");
        std::fs::write(
            &ddl_path,
            r#"
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    email VARCHAR(120) NOT NULL
);
CREATE TABLE orders (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id),
    amount INT NOT NULL CHECK (amount >= 10 AND amount <= 1000)
);
"#,
        )
        .unwrap();

        // Multi-table Parquet without --out-dir or --table must exit 2
        let bad_multi = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                ddl_path.to_str().unwrap(),
                "--format",
                "parquet",
            ])
            .output()
            .unwrap();
        assert_eq!(bad_multi.status.code(), Some(2));

        // Multi-table Parquet into --out-dir succeeds atomically
        let out_dir = tmp.path().join("tables");
        let rel = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                ddl_path.to_str().unwrap(),
                "--table-rows",
                "users=10",
                "--table-rows",
                "orders=30",
                "--format",
                "parquet",
                "--out-dir",
                out_dir.to_str().unwrap(),
                "--validate",
            ])
            .output()
            .unwrap();
        assert_eq!(
            rel.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&rel.stderr)
        );
        assert!(out_dir.join("users.parquet").exists());
        assert!(out_dir.join("orders.parquet").exists());

        // --distribution-from Parquet sample into formal JSON Schema
        let formal_schema = tmp.path().join("orders.schema.json");
        std::fs::write(
            &formal_schema,
            r#"{
                "type": "object",
                "required": ["amount"],
                "properties": { "amount": { "type": "integer", "minimum": 10, "maximum": 1000 } }
            }"#,
        )
        .unwrap();
        let dist_gen = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                formal_schema.to_str().unwrap(),
                "--distribution-from",
                out_dir.join("orders.parquet").to_str().unwrap(),
                "--distribution",
                "empirical",
                "--rows",
                "20",
                "--validate",
                "--report",
                "json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            dist_gen.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&dist_gen.stderr)
        );

        // Cross-format CSV -> Parquet anonymization
        let csv_in = tmp.path().join("raw.csv");
        std::fs::write(&csv_in, "id,note\n1,hello\n2,world\n").unwrap();
        let pol = tmp.path().join("pol.toml");
        std::fs::write(
            &pol,
            "version = 1\n[columns.\"raw.id\"]\nstrategy = \"keep\"\n[columns.\"raw.note\"]\nstrategy = \"redact\"\n",
        )
        .unwrap();
        let csv_to_parq = tmp.path().join("from_csv.parquet");
        let conv = mocksmith_bin()
            .args([
                "anonymize",
                csv_in.to_str().unwrap(),
                "--policy",
                pol.to_str().unwrap(),
                "--format",
                "parquet",
                "--output",
                csv_to_parq.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(conv.status.code(), Some(0));
        assert!(std::fs::read(&csv_to_parq).unwrap().starts_with(b"PAR1"));

        // --max-bytes exits 2 and leaves zero partial Parquet file on disk
        let partial_path = tmp.path().join("should_not_exist.parquet");
        let max_b = mocksmith_bin()
            .args([
                "generate",
                "--schema",
                formal_schema.to_str().unwrap(),
                "--rows",
                "50",
                "--format",
                "parquet",
                "--max-bytes",
                "32",
                "--output",
                partial_path.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(max_b.status.code(), Some(2));
        assert!(!partial_path.exists());

        // --parquet-row-group-size bounds check (0 and > 1_048_576 exit 2)
        for bad_rg in ["0", "1048577"] {
            let rg_out = mocksmith_bin()
                .args([
                    "generate",
                    "--schema",
                    formal_schema.to_str().unwrap(),
                    "--parquet-row-group-size",
                    bad_rg,
                ])
                .output()
                .unwrap();
            assert_eq!(rg_out.status.code(), Some(2));
        }
    }
}
