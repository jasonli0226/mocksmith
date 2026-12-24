use std::collections::HashSet;
use std::io::Write;
use std::process::Command;

use tempfile::{NamedTempFile, TempDir};

fn mocksmith_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mocksmith"))
}

#[test]
fn generate_with_distribution_from_preserves_skew_and_hides_raw_hints_in_report() {
    let mut sample_csv = NamedTempFile::with_suffix(".csv").unwrap();
    writeln!(sample_csv, "amount,tier,email").unwrap();
    for i in 0..100 {
        let amt = if i < 90 { 10 + (i % 10) } else { 950 };
        let tier = if i < 85 { "starter" } else { "enterprise" };
        writeln!(sample_csv, "{amt},{tier},secret{i}@private.example").unwrap();
    }

    let mut schema_json = NamedTempFile::with_suffix(".schema.json").unwrap();
    write!(
        schema_json,
        r#"{{
            "type": "object",
            "required": ["amount", "tier", "email"],
            "properties": {{
                "amount": {{ "type": "integer", "minimum": 10, "maximum": 1000 }},
                "tier": {{ "enum": ["starter", "enterprise"] }},
                "email": {{ "type": "string", "format": "email" }}
            }}
        }}"#
    )
    .unwrap();

    let out = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema_json.path().to_str().unwrap(),
            "--distribution-from",
            sample_csv.path().to_str().unwrap(),
            "--distribution",
            "empirical",
            "--rows",
            "400",
            "--seed",
            "99",
            "--format",
            "jsonl",
            "--validate",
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

    let stderr = String::from_utf8(out.stderr).unwrap();
    let report: serde_json::Value = serde_json::from_str(&stderr).unwrap();
    assert_eq!(report["resolved_options"]["distribution"], "empirical");
    assert_eq!(
        report["resolved_options"]["distribution_columns_matched"],
        2
    );
    assert_eq!(report["validation"]["violations"], 0);
    // Privacy gate: report JSON must NEVER leak raw categorical labels or sample emails
    assert!(!stderr.contains("enterprise"));
    assert!(!stderr.contains("starter"));
    assert!(!stderr.contains("private.example"));

    let stdout = String::from_utf8(out.stdout).unwrap();
    let mut amounts: Vec<i64> = Vec::new();
    let mut starter_count = 0usize;
    for line in stdout.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        amounts.push(rec["amount"].as_i64().unwrap());
        if rec["tier"] == "starter" {
            starter_count += 1;
        }
        assert!(!rec["email"].as_str().unwrap().contains("private.example"));
    }
    amounts.sort_unstable();
    assert!(
        amounts[amounts.len() / 2] <= 30,
        "expected skewed median <= 30, got {}",
        amounts[amounts.len() / 2]
    );
    assert!(
        starter_count >= 300,
        "expected ~85% starter (340/400), got {starter_count}"
    );
}

#[test]
fn generate_distribution_error_cases_exit_2() {
    // Double stdin rejected
    let double_stdin = mocksmith_bin()
        .args(["generate", "--schema", "-", "--distribution-from", "-"])
        .output()
        .unwrap();
    assert_eq!(double_stdin.status.code(), Some(2));

    // --distribution empirical without a sample source rejected
    let mut schema = NamedTempFile::with_suffix(".schema.json").unwrap();
    write!(
        schema,
        r#"{{"type":"object","properties":{{"a":{{"type":"integer"}}}}}}"#
    )
    .unwrap();
    let no_sample = mocksmith_bin()
        .args([
            "generate",
            "--schema",
            schema.path().to_str().unwrap(),
            "--distribution",
            "empirical",
        ])
        .output()
        .unwrap();
    assert_eq!(no_sample.status.code(), Some(2));
}

#[test]
fn inspect_emits_quantiles_for_non_pii_and_suppresses_for_pii() {
    let mut csv = NamedTempFile::with_suffix(".csv").unwrap();
    writeln!(csv, "email,amount").unwrap();
    for i in 1..=20 {
        writeln!(csv, "person{i}@secret.corp,{}", i * 10).unwrap();
    }

    let out = mocksmith_bin()
        .args(["inspect", csv.path().to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains("secret.corp"));
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let cols = parsed["files"][0]["columns"].as_array().unwrap();
    let email_col = cols.iter().find(|c| c["name"] == "email").unwrap();
    let amount_col = cols.iter().find(|c| c["name"] == "amount").unwrap();
    assert!(email_col.get("quantiles").is_none());
    assert!(amount_col["quantiles"]["p50"].as_f64().is_some());
}

#[test]
fn anonymize_fpe_cross_file_joins_and_verify_unique_warning() {
    let tmp = TempDir::new().unwrap();
    let salt_path = tmp.path().join("salt.bin");
    std::fs::write(
        &salt_path,
        (0u8..32).map(|i| i.wrapping_mul(13)).collect::<Vec<_>>(),
    )
    .unwrap();

    let policy_path = tmp.path().join("policy.toml");
    std::fs::write(
        &policy_path,
        r#"
version = 1

[defaults]
on_unmatched_column = "error"
preserve_nulls = true

[namespaces.acct]
columns = ["users.account_no"]
strategy = "fpe"
canonical_type = "string"
width = 9
preserve_format = true

[columns."orders.account_no"]
strategy = "fpe"
namespace = "acct"
preserve_format = false

[columns."orders.order_num"]
strategy = "fpe"
canonical_type = "integer"
width = 8
"#,
    )
    .unwrap();

    let users_path = tmp.path().join("users.csv");
    std::fs::write(
        &users_path,
        "account_no\n123-456-789\n000-111-222\n999-888-777\n",
    )
    .unwrap();

    let orders_path = tmp.path().join("orders.jsonl");
    std::fs::write(
        &orders_path,
        "{\"account_no\":\"999888777\",\"order_num\":1001}\n\
         {\"account_no\":\"123456789\",\"order_num\":1002}\n\
         {\"account_no\":\"000111222\",\"order_num\":1003}\n",
    )
    .unwrap();

    let out_dir = tmp.path().join("out");
    let out = mocksmith_bin()
        .args([
            "anonymize",
            users_path.to_str().unwrap(),
            orders_path.to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--salt-file",
            salt_path.to_str().unwrap(),
            "--verify-unique",
            "--out-dir",
            out_dir.to_str().unwrap(),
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
    assert_eq!(report["resolved_options"]["collisions_repaired"], 0);
    let warnings = report["warnings"].as_array().unwrap();
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().unwrap_or("").contains("--verify-unique")),
        "expected --verify-unique no-op warning for FPE-only policy: {warnings:?}"
    );

    let safe_users = std::fs::read_to_string(out_dir.join("users.csv")).unwrap();
    let safe_orders = std::fs::read_to_string(out_dir.join("orders.jsonl")).unwrap();
    assert!(!safe_users.contains("123-456-789"));
    assert!(!safe_orders.contains("123456789"));

    let user_digits: HashSet<String> = safe_users
        .lines()
        .skip(1)
        .map(|l| l.chars().filter(|c| c.is_ascii_digit()).collect())
        .collect();
    let order_digits: HashSet<String> = safe_orders
        .lines()
        .map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            v["account_no"].as_str().unwrap().to_string()
        })
        .collect();
    assert_eq!(user_digits.len(), 3);
    assert_eq!(user_digits, order_digits);
}
