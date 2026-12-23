use std::fs;
use std::io::Write;
use std::process::Command;

use tempfile::{NamedTempFile, TempDir};

fn mocksmith_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mocksmith"))
}

fn write_strong_salt_file() -> NamedTempFile {
    let mut f = NamedTempFile::new().unwrap();
    let bytes: Vec<u8> = (0u8..48)
        .map(|i| i.wrapping_mul(13).wrapping_add(5))
        .collect();
    f.write_all(&bytes).unwrap();
    f
}

#[test]
fn anonymize_multi_file_cross_join_and_zero_raw_pii() {
    let dir = TempDir::new().unwrap();
    let users_path = dir.path().join("prod_users.csv");
    let orders_path = dir.path().join("prod_orders.jsonl");
    let out_dir = dir.path().join("safe_out");
    let policy_path = dir.path().join("policy.toml");
    let salt_file = write_strong_salt_file();

    fs::write(
        &users_path,
        "id,email,ssn,birth_date,postal_code,secret_note\n\
         550E8400-E29B-41D4-A716-446655440000,alice.secret@private.corp,123-45-6789,1987-04-12,94107,drop_me_1\n\
         550e8400-e29b-41d4-a716-446655440001,bob.secret@private.corp,234-56-7890,1993-11-02,10001,drop_me_2\n",
    )
    .unwrap();

    fs::write(
        &orders_path,
        "{\"user_id\":\"550e8400e29b41d4a716446655440000\",\"amount\":150,\"notes\":\"Mail alice.secret@private.corp or 123-45-6789\"}\n\
         {\"user_id\":\"550e8400-e29b-41d4-a716-446655440001\",\"amount\":299,\"notes\":\"Call +1-415-555-0199 from 192.168.1.42\"}\n\
         {\"user_id\":\"550e8400-e29b-41d4-a716-446655440000\",\"amount\":45,\"notes\":\"clean note\"}\n",
    )
    .unwrap();

    fs::write(
        &policy_path,
        r#"
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.user_identity]
columns = ["users.id", "orders.user_id"]
canonical_type = "uuid"
semantic = "uuid"
unique = true

[columns."users.email"]
strategy = "pseudonymize"
semantic = "email"

[columns."users.ssn"]
strategy = "mask"
keep_last = 4
preserve_format = true

[columns."users.birth_date"]
strategy = "generalize"
precision = "decade"

[columns."users.postal_code"]
strategy = "generalize"
precision = "prefix3"

[columns."users.secret_note"]
strategy = "drop"

[columns."orders.amount"]
strategy = "keep"

[columns."orders.notes"]
strategy = "scrub_text"
"#,
    )
    .unwrap();

    let out = mocksmith_bin()
        .args([
            "anonymize",
            users_path.to_str().unwrap(),
            orders_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--alias",
            &format!("users={}", users_path.display()),
            "--alias",
            &format!("orders={}", orders_path.display()),
            "--salt-file",
            salt_file.path().to_str().unwrap(),
            "--out-dir",
            out_dir.to_str().unwrap(),
            "--verify-unique",
            "--report",
            "json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
    assert_eq!(report["report_version"], "1");
    assert_eq!(report["command"], "anonymize");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["metrics"]["rows_emitted"], 5);

    let safe_users = fs::read_to_string(out_dir.join("prod_users.csv")).unwrap();
    let safe_orders = fs::read_to_string(out_dir.join("prod_orders.jsonl")).unwrap();

    // Verify dropped column omitted & zero raw PII remains
    assert_eq!(
        safe_users.lines().next().unwrap(),
        "id,email,ssn,birth_date,postal_code"
    );
    for forbidden in [
        "alice.secret@private.corp",
        "bob.secret@private.corp",
        "123-45-6789",
        "234-56-7890",
        "drop_me_1",
        "550e8400-e29b-41d4-a716-446655440000",
        "415-555-0199",
        "192.168.1.42",
    ] {
        assert!(!safe_users.contains(forbidden), "users leaked {forbidden}");
        assert!(
            !safe_orders.contains(forbidden),
            "orders leaked {forbidden}"
        );
    }
    assert!(safe_users.contains("***-**-6789"));
    assert!(safe_users.contains("1980-01-01"));
    assert!(safe_users.contains("94100"));
    assert!(safe_orders.contains("[REDACTED_EMAIL]"));
    assert!(safe_orders.contains("[REDACTED_SSN]"));
    assert!(safe_orders.contains("[REDACTED_PHONE]"));
    assert!(safe_orders.contains("[REDACTED_IPV4]"));

    // Verify 100% cross-file referential integrity (UUID normalized across uppercase/simple/hyphenated)
    let mut rdr = csv::Reader::from_reader(safe_users.as_bytes());
    let user_ids: Vec<String> = rdr.records().map(|r| r.unwrap()[0].to_string()).collect();
    let order_ids: Vec<String> = safe_orders
        .lines()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["user_id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(order_ids[0], user_ids[0]);
    assert_eq!(order_ids[1], user_ids[1]);
    assert_eq!(order_ids[2], user_ids[0]);
}

#[test]
fn inspect_emit_policy_roundtrips_cleanly_into_anonymize() {
    let dir = TempDir::new().unwrap();
    let input_csv = dir.path().join("customers.csv");
    let policy_path = dir.path().join("policy.toml");
    let output_csv = dir.path().join("safe_customers.csv");
    let salt_file = write_strong_salt_file();

    fs::write(
        &input_csv,
        "customer_id,email,birth_date,postal_code,plan_tier\n\
         550e8400-e29b-41d4-a716-446655440000,raw.secret@corp.io,1985-06-20,94107,pro\n\
         550e8400-e29b-41d4-a716-446655440001,other.secret@corp.io,1992-03-11,10001,free\n",
    )
    .unwrap();

    let inspect_out = mocksmith_bin()
        .args([
            "inspect",
            input_csv.to_str().unwrap(),
            "--emit-policy",
            policy_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(inspect_out.status.code(), Some(0));

    let emitted_policy = fs::read_to_string(&policy_path).unwrap();
    assert!(!emitted_policy.contains("raw.secret@corp.io"));
    assert!(!emitted_policy.contains("other.secret@corp.io"));
    assert!(emitted_policy.contains("on_unmatched_column = \"error\""));

    let anon_out = mocksmith_bin()
        .args([
            "anonymize",
            input_csv.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--salt-file",
            salt_file.path().to_str().unwrap(),
            "--output",
            output_csv.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        anon_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&anon_out.stderr)
    );
    let safe = fs::read_to_string(&output_csv).unwrap();
    assert!(!safe.contains("raw.secret@corp.io"));
    assert!(safe.contains("1980-01-01"));
    assert!(safe.contains("94100"));
    assert!(safe.contains("pro"));
}

#[test]
fn fail_closed_late_jsonl_key_leaves_no_partial_output_file() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("events.jsonl");
    let output = dir.path().join("events_safe.jsonl");
    let policy = dir.path().join("policy.toml");

    fs::write(
        &input,
        "{\"id\":1,\"ok\":\"a\"}\n\
         {\"id\":2,\"ok\":\"b\",\"late_secret_col\":\"SUPER_SECRET_RAW_VAL\"}\n",
    )
    .unwrap();
    fs::write(
        &policy,
        "version = 1\n[columns.\"events.id\"]\nstrategy = \"keep\"\n[columns.\"events.ok\"]\nstrategy = \"keep\"\n",
    )
    .unwrap();

    let out = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("SUPER_SECRET_RAW_VAL"));
    assert!(
        !output.exists(),
        "atomic write must not leave partial output file on mid-stream failure"
    );
}

#[test]
fn salt_guards_dry_run_auto_and_cli_safety_checks() {
    let dir = TempDir::new().unwrap();
    let input = dir.path().join("users.csv");
    let dotted = dir.path().join("prod.users.csv");
    let policy = dir.path().join("policy.toml");
    let out_file = dir.path().join("out.csv");

    fs::write(&input, "id,email\n1,alice@corp.io\n2,bob@corp.io\n").unwrap();
    fs::write(&dotted, "id,email\n1,alice@corp.io\n").unwrap();
    fs::write(
        &policy,
        "version = 1\n[columns.\"users.id\"]\nstrategy = \"keep\"\n[columns.\"users.email\"]\nstrategy = \"pseudonymize\"\nsemantic = \"email\"\n",
    )
    .unwrap();

    // 1. Missing salt exits 2
    let no_salt = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(no_salt.status.code(), Some(2));

    // 2. Weak salt via env exits 2
    let weak_salt = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--salt-env",
            "TEST_WEAK_SALT",
        ])
        .env("TEST_WEAK_SALT", "short_weak")
        .output()
        .unwrap();
    assert_eq!(weak_salt.status.code(), Some(2));

    // 3. --allow-weak-salt exits 0 with warning in JSON report
    let allow_weak = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--salt-env",
            "TEST_WEAK_SALT",
            "--allow-weak-salt",
            "--report",
            "json",
        ])
        .env("TEST_WEAK_SALT", "short_weak")
        .output()
        .unwrap();
    assert_eq!(allow_weak.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&allow_weak.stderr).unwrap();
    assert!(!report["warnings"].as_array().unwrap().is_empty());

    // 4. --dry-run validates without writing output file
    let dry = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--output",
            out_file.to_str().unwrap(),
            "--dry-run",
            "--report",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(dry.status.code(), Some(0));
    assert!(!out_file.exists());
    let dry_stdout = String::from_utf8_lossy(&dry.stdout);
    assert!(!dry_stdout.contains("alice@corp.io"));

    // 5. --auto emits warning and anonymizes PII
    let auto_out = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--auto",
            "--salt-env",
            "TEST_STRONG_SALT",
            "--report",
            "json",
        ])
        .env(
            "TEST_STRONG_SALT",
            "0123456789abcdefABCDEF!@#$%^&*()_+-=xyz987",
        )
        .output()
        .unwrap();
    assert_eq!(auto_out.status.code(), Some(0));
    assert!(!String::from_utf8_lossy(&auto_out.stdout).contains("alice@corp.io"));
    let auto_report: serde_json::Value = serde_json::from_slice(&auto_out.stderr).unwrap();
    assert!(
        auto_report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--auto"))
    );

    // 6. In-place overwrite refused with exit 2
    let inplace = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--salt-env",
            "TEST_STRONG_SALT",
            "--output",
            input.to_str().unwrap(),
        ])
        .env(
            "TEST_STRONG_SALT",
            "0123456789abcdefABCDEF!@#$%^&*()_+-=xyz987",
        )
        .output()
        .unwrap();
    assert_eq!(inplace.status.code(), Some(2));

    // 7. Dotted stem without --alias exits 2
    let dotted_err = mocksmith_bin()
        .args([
            "anonymize",
            dotted.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(dotted_err.status.code(), Some(2));

    // 8. Unmatched --alias path exits 2
    let bad_alias = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--alias",
            "other=/does/not/match.csv",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_alias.status.code(), Some(2));

    // 9. --output with multiple inputs exits 2
    let multi_out = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            dotted.to_str().unwrap(),
            "--alias",
            &format!("dotted={}", dotted.display()),
            "--policy",
            policy.to_str().unwrap(),
            "--output",
            out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(multi_out.status.code(), Some(2));

    // 10. --max-bytes exceeded exits 2
    let max_b = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--salt-env",
            "TEST_STRONG_SALT",
            "--max-bytes",
            "16",
        ])
        .env(
            "TEST_STRONG_SALT",
            "0123456789abcdefABCDEF!@#$%^&*()_+-=xyz987",
        )
        .output()
        .unwrap();
    assert_eq!(max_b.status.code(), Some(2));

    // 11. Double-stdin exits 2
    let dbl_stdin = mocksmith_bin()
        .args(["anonymize", "-", "-", "--auto"])
        .output()
        .unwrap();
    assert_eq!(dbl_stdin.status.code(), Some(2));

    // 12. Empty --salt-file exits 2
    let empty_salt = NamedTempFile::new().unwrap();
    let empty_salt_out = mocksmith_bin()
        .args([
            "anonymize",
            input.to_str().unwrap(),
            "--policy",
            policy.to_str().unwrap(),
            "--salt-file",
            empty_salt.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(empty_salt_out.status.code(), Some(2));

    // 13. Non-UTF-8 --salt-env exits 2 (Unix)
    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let bad_utf8 = OsString::from_vec(vec![0xff, 0xfe, 0xfd, 0x80]);
        let non_utf8_out = mocksmith_bin()
            .args([
                "anonymize",
                input.to_str().unwrap(),
                "--policy",
                policy.to_str().unwrap(),
                "--salt-env",
                "TEST_NON_UTF8_SALT",
                "--allow-weak-salt",
            ])
            .env("TEST_NON_UTF8_SALT", bad_utf8)
            .output()
            .unwrap();
        assert_eq!(non_utf8_out.status.code(), Some(2));
    }
}

#[test]
fn anonymize_json_array_repeat_determinism_and_heterogeneous_csv_fail_closed() {
    let dir = TempDir::new().unwrap();
    let arr_in = dir.path().join("items.json");
    let policy = dir.path().join("policy.toml");
    let salt_file = write_strong_salt_file();

    let mut records = Vec::new();
    for i in 1..=40 {
        records.push(serde_json::json!({
            "id": i,
            "email": format!("person{i}@private.internal"),
            "notes": format!("Reach person{i}@private.internal")
        }));
    }
    fs::write(&arr_in, serde_json::to_string_pretty(&records).unwrap()).unwrap();
    fs::write(
        &policy,
        r#"
version = 1
[columns."items.id"]
strategy = "pseudonymize"
canonical_type = "integer"
unique = true
[columns."items.email"]
strategy = "pseudonymize"
semantic = "email"
[columns."items.notes"]
strategy = "scrub_text"
"#,
    )
    .unwrap();

    // Repeat CLI runs with --jobs 1 vs --jobs 4 must be byte-for-byte identical
    let run_cli = |jobs: &str| {
        let out = mocksmith_bin()
            .args([
                "anonymize",
                arr_in.to_str().unwrap(),
                "--policy",
                policy.to_str().unwrap(),
                "--salt-file",
                salt_file.path().to_str().unwrap(),
                "--jobs",
                jobs,
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout
    };

    let bytes_j1 = run_cli("1");
    let bytes_j4 = run_cli("4");
    assert_eq!(bytes_j1, bytes_j4);
    let rendered = String::from_utf8(bytes_j1).unwrap();
    assert!(!rendered.contains("private.internal"));
    assert!(rendered.contains("[REDACTED_EMAIL]"));

    // Heterogeneous JSONL -> CSV must fail closed when a later row adds a key absent from header
    let het_in = dir.path().join("het.jsonl");
    let het_out = dir.path().join("het.csv");
    let het_policy = dir.path().join("het_policy.toml");
    fs::write(
        &het_in,
        "{\"id\":1}\n{\"id\":2,\"extra\":\"value_that_must_not_be_silently_dropped\"}\n",
    )
    .unwrap();
    fs::write(
        &het_policy,
        "version = 1\n[columns.\"het.id\"]\nstrategy = \"keep\"\n[columns.\"het.extra\"]\nstrategy = \"keep\"\n",
    )
    .unwrap();

    let het_res = mocksmith_bin()
        .args([
            "anonymize",
            het_in.to_str().unwrap(),
            "--policy",
            het_policy.to_str().unwrap(),
            "--format",
            "csv",
            "--output",
            het_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(het_res.status.code(), Some(1));
    assert!(!het_out.exists(), "partial CSV must not remain on disk");
}
