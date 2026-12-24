//! `mocksmith-core`: Pure-Rust schema-driven synthetic data generator,
//! dataset inspector, and schema validator.

pub mod anonymize;
pub mod error;
pub mod generator;
pub mod io;
pub mod ir;
pub mod parsers;
pub mod semantic;
pub mod stats;
pub mod validate;

pub use anonymize::crypto::{CollisionGuard, Salt};
pub use anonymize::policy::{
    CanonicalType, ColumnRule, GeneralizePrecision, NamespaceRule, OnParseError, Policy,
    PolicyDefaults, ResolvedRule, ScrubDetector, Strategy, UnmatchedAction, validate_alias,
};
pub use anonymize::{AnonymizeOptions, Anonymizer, ColumnPlan, DatasetAnonymizeStats};
pub use error::{MocksmithError, Result};
pub use generator::relational::{
    GeneratedDataset, RelationalGenerateOptions, RelationalRunSummary, generate_relational,
    resolve_table_name_in_schema, stream_relational,
};
pub use generator::{DistributionMode, GenerateOptions, Generator, Profile, SeedSource};
#[cfg(feature = "parquet")]
pub use io::{
    ArrowSchemaRef, ParquetRecordReader, ParquetRecordWriter, create_parquet_writer,
    create_parquet_writer_from_arrow_schema, derive_output_arrow_schema,
    infer_arrow_schema_from_records, infer_from_parquet, model_to_arrow_schema,
    read_parquet_arrow_schema_from_bytes, read_parquet_arrow_schema_from_file,
    read_parquet_arrow_schema_from_shared_bytes, validate_parquet_write_options,
};
pub use io::{
    DEFAULT_PARQUET_ROW_GROUP_SIZE, MAX_PARQUET_ROW_GROUP_SIZE, MAX_STDIN_PARQUET_BYTES,
    MultiTableJsonWriter, MultiTableSqlWriter, OutputFormat, ParquetCompression,
    ParquetWriteOptions, RecordReader, RecordWriter, SqlInsertWriter, SqlWriterOptions,
    create_dynamic_writer, create_reader, create_writer, create_writer_with_sql, is_parquet_magic,
    parquet_disabled_error, sniff_data_format, sniff_data_format_bytes, validate_safe_output_stem,
};
pub use ir::{
    CompiledPattern, Constraints, FieldSchema, FieldType, ModelSchema, PiiClass, Relation,
    SchemaGraph, SemanticKind,
};
pub use parsers::infer::InferOptions;
pub use parsers::sql_ddl::{SqlDialect, SqlParseResult};
pub use parsers::{LoadSchemaOptions, LoadedSchema, SchemaInputFormat};
pub use stats::{
    ColumnStats, DatasetStats, EmpiricalCdf, GenerationHints, NumericQuantiles, RecommendedAction,
    ValueCount, WeightedCategory,
};
pub use validate::{Violation, parse_records_for_validation, validate_record};

impl SchemaGraph {
    /// Convenience helper to parse a JSON Schema string directly into a [`SchemaGraph`].
    pub fn from_json_schema_str(input: &str) -> Result<Self> {
        parsers::json_schema::parse_json_schema_str(input)
    }

    /// Convenience helper to parse an OpenAPI 3.0/3.1 document (JSON or YAML) into a [`SchemaGraph`].
    pub fn from_openapi_str(input: &str, component: Option<&str>) -> Result<Self> {
        parsers::openapi::parse_openapi_str(input, component)
    }

    /// Convenience helper to parse a SQL DDL script into a relational [`SchemaGraph`].
    pub fn from_sql_ddl_str(input: &str, dialect: SqlDialect) -> Result<SqlParseResult> {
        parsers::sql_ddl::parse_sql_ddl_str(input, dialect)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SCHEMA: &str = r#"{
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Invoice",
        "type": "object",
        "required": ["id", "email", "amount", "created_at", "status"],
        "additionalProperties": false,
        "properties": {
            "id": { "type": "string", "format": "uuid" },
            "email": { "type": "string", "format": "email" },
            "amount": { "type": "integer", "minimum": 1, "maximum": 100000 },
            "discount": { "type": ["number", "null"], "minimum": 0.0, "maximum": 0.5 },
            "created_at": { "type": "string", "format": "date-time" },
            "due_date": { "type": "string", "format": "date" },
            "status": { "enum": ["draft", "sent", "paid"] },
            "code": { "type": "string", "pattern": "^[A-Z]{3}-\\d{4}$" },
            "tags": {
                "type": "array",
                "minItems": 1,
                "maxItems": 3,
                "uniqueItems": true,
                "items": { "type": "string", "minLength": 2, "maxLength": 16 }
            },
            "ref_id": {
                "oneOf": [
                    { "type": "string", "minLength": 4, "maxLength": 12 },
                    { "type": "integer", "minimum": 100, "maximum": 999 }
                ]
            }
        }
    }"#;

    #[test]
    fn realistic_generation_is_deterministic_and_valid() {
        let s1 = SchemaGraph::from_json_schema_str(SAMPLE_SCHEMA).unwrap();
        let s2 = s1.clone();

        let opts = GenerateOptions::default()
            .seed_source(SeedSource::Seeded(42))
            .profile(Profile::Realistic);

        let mut g1 = Generator::new(s1.clone(), opts.clone()).unwrap();
        let mut g2 = Generator::new(s2, opts).unwrap();

        let r1 = g1.take_records(25).unwrap();
        let r2 = g2.take_records(25).unwrap();
        assert_eq!(r1, r2);

        for (idx, rec) in r1.iter().enumerate() {
            let viols = validate_record(rec, &s1, idx);
            assert!(
                viols.is_empty(),
                "record {idx} failed validation: {viols:?}"
            );
        }
    }

    #[test]
    fn edge_cases_and_minimal_profiles_pass_validation() {
        let schema = SchemaGraph::from_json_schema_str(SAMPLE_SCHEMA).unwrap();

        for profile in [Profile::EdgeCases, Profile::Minimal] {
            let opts = GenerateOptions::default()
                .seed_source(SeedSource::Seeded(7))
                .profile(profile);
            let mut generator = Generator::new(schema.clone(), opts).unwrap();
            let count = if profile == Profile::EdgeCases {
                generator.edge_case_suite_len()
            } else {
                5
            };
            let records = generator.take_records(count).unwrap();
            assert!(!records.is_empty());
            for (idx, rec) in records.iter().enumerate() {
                let viols = validate_record(rec, &schema, idx);
                assert!(
                    viols.is_empty(),
                    "profile {profile:?} record {idx} failed validation: {viols:?}"
                );
            }
        }
    }

    #[test]
    fn validation_errors_never_echo_raw_pii_values() {
        let schema = SchemaGraph::from_json_schema_str(SAMPLE_SCHEMA).unwrap();
        let bad_record = serde_json::json!({
            "id": "SECRET-NOT-A-UUID-999999",
            "email": "super.secret.person@private-corp.internal",
            "amount": -500,
            "created_at": "not-a-timestamp-SECRET",
            "status": "SECRET_STATUS_VALUE"
        });
        let viols = validate_record(&bad_record, &schema, 0);
        assert!(!viols.is_empty());
        let serialized = serde_json::to_string(&viols).unwrap();
        assert!(!serialized.contains("SECRET-NOT-A-UUID-999999"));
        assert!(!serialized.contains("super.secret.person@private-corp.internal"));
        assert!(!serialized.contains("not-a-timestamp-SECRET"));
        assert!(!serialized.contains("SECRET_STATUS_VALUE"));
    }

    #[test]
    fn keyed_seed_source_is_deterministic() {
        let schema = SchemaGraph::from_json_schema_str(SAMPLE_SCHEMA).unwrap();
        let key = [0xABu8; 32];
        let mut g1 = Generator::new(
            schema.clone(),
            GenerateOptions::default().seed_source(SeedSource::Keyed(key)),
        )
        .unwrap();
        let mut g2 = Generator::new(
            schema,
            GenerateOptions::default().seed_source(SeedSource::Keyed(key)),
        )
        .unwrap();
        assert_eq!(g1.take_records(10).unwrap(), g2.take_records(10).unwrap());
    }

    #[test]
    fn integer_fractional_multiple_of_passes_validator() {
        let schema_str = r#"{
            "type": "object",
            "required": ["qty"],
            "properties": {
                "qty": { "type": "integer", "minimum": 0, "maximum": 100, "multipleOf": 2.5 }
            }
        }"#;
        let schema = SchemaGraph::from_json_schema_str(schema_str).unwrap();
        for profile in [Profile::Realistic, Profile::EdgeCases, Profile::Minimal] {
            let mut generator = Generator::new(
                schema.clone(),
                GenerateOptions::default()
                    .seed_source(SeedSource::Seeded(99))
                    .profile(profile),
            )
            .unwrap();
            for (idx, rec) in generator.take_records(20).unwrap().iter().enumerate() {
                let viols = validate_record(rec, &schema, idx);
                assert!(viols.is_empty(), "profile {profile:?} failed: {viols:?}");
            }
        }
    }

    #[test]
    fn sequential_unique_enforces_uniqueness_and_errors_when_domain_exhausted() {
        let schema_str = r#"{
            "type": "object",
            "required": ["flag"],
            "properties": {
                "flag": { "type": "boolean", "x-mocksmith-unique": true }
            }
        }"#;
        let schema = SchemaGraph::from_json_schema_str(schema_str).unwrap();
        let mut generator = Generator::new(schema, GenerateOptions::default()).unwrap();
        let first_two = generator.take_records(2).unwrap();
        assert_ne!(first_two[0]["flag"], first_two[1]["flag"]);
        let third = generator.next_record();
        assert!(matches!(third, Err(MocksmithError::Generation(_))));
    }

    #[test]
    fn uri_and_hostname_formats_accept_valid_rfc_values() {
        let schema_str = r#"{
            "type": "object",
            "required": ["u", "h"],
            "properties": {
                "u": { "type": "string", "format": "uri" },
                "h": { "type": "string", "format": "hostname" }
            }
        }"#;
        let schema = SchemaGraph::from_json_schema_str(schema_str).unwrap();
        let ok1 = serde_json::json!({"u": "ftp://files.example.org/pub", "h": "localhost"});
        let ok2 = serde_json::json!({"u": "urn:isbn:0451450523", "h": "api-1.example.com"});
        assert!(validate_record(&ok1, &schema, 0).is_empty());
        assert!(validate_record(&ok2, &schema, 1).is_empty());

        let bad = serde_json::json!({"u": "not a uri", "h": "-invalid-"});
        assert_eq!(validate_record(&bad, &schema, 2).len(), 2);
    }

    #[test]
    fn infer_from_records_and_anonymize_records_round_trip() {
        let records = vec![
            serde_json::json!({"id": 1, "email": "alice@example.org", "tier": "pro"}),
            serde_json::json!({"id": 2, "email": "bob@example.org", "tier": "free"}),
        ];
        let (_graph, stats) =
            parsers::infer::infer_from_records(&records, "users", &InferOptions::default())
                .unwrap();
        assert_eq!(stats.rows_scanned, 2);
        assert!(stats.has_pii());

        let policy = Policy::from_dataset_stats(&[("users".to_string(), &stats)]).unwrap();
        let (salt, _) = Salt::from_bytes((0u8..32u8).collect(), false).unwrap();
        let mut anon = Anonymizer::new(policy, Some(salt), AnonymizeOptions::default()).unwrap();
        let (out, run_stats) = anon.anonymize_records("users", records).unwrap();
        assert_eq!(run_stats.rows_processed, 2);
        assert_eq!(run_stats.bytes_written, 0);
        assert_eq!(out.len(), 2);
        assert_ne!(out[0]["email"], "alice@example.org");
        assert_eq!(out[0]["tier"], "pro");
    }

    #[test]
    fn infer_from_records_rejects_non_object_without_leaking_values() {
        let bad = vec![serde_json::json!("SECRET_SCALAR_VALUE")];
        let err =
            parsers::infer::infer_from_records(&bad, "bad", &InferOptions::default()).unwrap_err();
        assert!(matches!(
            err,
            MocksmithError::DataParse {
                record_index: 0,
                ..
            }
        ));
        assert!(!err.to_string().contains("SECRET_SCALAR_VALUE"));
    }

    #[test]
    fn parse_records_for_validation_coerces_typed_csv() {
        let schema = SchemaGraph::from_json_schema_str(
            r#"{
                "type": "object",
                "required": ["id", "active", "score"],
                "properties": {
                    "id": { "type": "integer", "minimum": 1 },
                    "active": { "type": "boolean" },
                    "score": { "type": "number" }
                }
            }"#,
        )
        .unwrap();
        let csv_text = "id,active,score\n42,true,98.5\n";
        let records =
            parse_records_for_validation(csv_text, OutputFormat::Csv, schema.root().unwrap())
                .unwrap();
        assert_eq!(records.len(), 1);
        assert!(validate_record(&records[0], &schema, 0).is_empty());
    }

    #[test]
    fn empirical_distribution_preserves_skew_weights_and_column_reorder_invariance() {
        let mut csv_a = String::from("amount,tier,active,user_id\n");
        let mut csv_b = String::from("user_id,active,tier,amount\n");
        for i in 0..100 {
            let amount = if i < 90 {
                10 + (i % 11)
            } else {
                900 + (i - 90) * 10
            };
            let tier = if i < 80 {
                "free"
            } else if i < 95 {
                "pro"
            } else {
                "enterprise"
            };
            let active = i < 90;
            let uid = format!("550e8400-e29b-41d4-a716-44665544{:04}", i);
            csv_a.push_str(&format!("{amount},{tier},{active},{uid}\n"));
            csv_b.push_str(&format!("{uid},{active},{tier},{amount}\n"));
        }

        let (schema_a, stats_a) =
            parsers::infer::infer_from_csv(&csv_a, "a.csv", &InferOptions::default()).unwrap();
        let (_schema_b, stats_b) =
            parsers::infer::infer_from_csv(&csv_b, "b.csv", &InferOptions::default()).unwrap();

        // Column-reordering invariance: identical EmpiricalCdf knots regardless of column position
        let hints_a = stats_a.to_generation_hints();
        let hints_b = stats_b.to_generation_hints();
        assert_eq!(
            hints_a.numeric_cdfs["amount"],
            hints_b.numeric_cdfs["amount"]
        );
        assert_eq!(
            hints_a.categorical_weights["tier"],
            hints_b.categorical_weights["tier"]
        );
        assert_eq!(
            hints_a.bool_true_ratios["active"],
            hints_b.bool_true_ratios["active"]
        );

        // Privacy gate: PII column `user_id` never gets quantiles/CDFs/categorical weights
        let uid_col = stats_a
            .columns
            .iter()
            .find(|c| c.name == "user_id")
            .unwrap();
        assert!(uid_col.detected_pii.is_some());
        assert!(uid_col.quantiles.is_none());
        assert!(!hints_a.numeric_cdfs.contains_key("user_id"));
        assert!(!hints_a.categorical_weights.contains_key("user_id"));
        assert!(!hints_a.string_len_cdfs.contains_key("user_id"));

        // Privacy gate: serialized DatasetStats never leaks categorical strings
        let serialized_stats = serde_json::to_string(&stats_a).unwrap();
        assert!(!serialized_stats.contains("\"enterprise\""));
        assert!(!serialized_stats.contains("\"free\""));
        assert!(
            stats_a
                .columns
                .iter()
                .find(|c| c.name == "amount")
                .unwrap()
                .quantiles
                .is_some()
        );

        // Empirical sampling preserves skewed distribution & category weights
        let mut emp_gen = Generator::new(
            schema_a.clone(),
            GenerateOptions::default()
                .seed_source(SeedSource::Seeded(77))
                .hints(hints_a.clone())
                .distribution(DistributionMode::Empirical),
        )
        .unwrap();
        let emp_rows = emp_gen.take_records(2000).unwrap();
        let mut amounts: Vec<i64> = emp_rows
            .iter()
            .map(|r| r["amount"].as_i64().unwrap())
            .collect();
        amounts.sort_unstable();
        let median = amounts[amounts.len() / 2];
        assert!(
            (10..=25).contains(&median),
            "expected skewed empirical median near 15, got {median}"
        );
        let free_count = emp_rows.iter().filter(|r| r["tier"] == "free").count();
        let ent_count = emp_rows
            .iter()
            .filter(|r| r["tier"] == "enterprise")
            .count();
        assert!(
            (1500..=1700).contains(&free_count),
            "expected ~80% 'free' (1600), got {free_count}"
        );
        assert!(
            (60..=150).contains(&ent_count),
            "expected ~5% 'enterprise' (100), got {ent_count}"
        );
        let true_count = emp_rows
            .iter()
            .filter(|r| r["active"].as_bool() == Some(true))
            .count();
        assert!(
            (1720..=1880).contains(&true_count),
            "expected ~90% true (1800), got {true_count}"
        );

        // Uniform mode ignores empirical skew
        let mut uni_gen = Generator::new(
            schema_a.clone(),
            GenerateOptions::default()
                .seed_source(SeedSource::Seeded(77))
                .hints(hints_a.clone())
                .distribution(DistributionMode::Uniform),
        )
        .unwrap();
        let uni_rows = uni_gen.take_records(2000).unwrap();
        let mut uni_amounts: Vec<i64> = uni_rows
            .iter()
            .map(|r| r["amount"].as_i64().unwrap())
            .collect();
        uni_amounts.sort_unstable();
        let uni_median = uni_amounts[uni_amounts.len() / 2];
        assert!(
            uni_median > 300,
            "expected uniform median near ~500, got {uni_median}"
        );

        // EdgeCases and Minimal profiles ignore empirical hints identically
        for profile in [Profile::EdgeCases, Profile::Minimal] {
            let mut g_with = Generator::new(
                schema_a.clone(),
                GenerateOptions::default()
                    .profile(profile)
                    .hints(hints_a.clone()),
            )
            .unwrap();
            let mut g_without = Generator::new(
                schema_a.clone(),
                GenerateOptions::default().profile(profile),
            )
            .unwrap();
            assert_eq!(
                g_with.take_records(5).unwrap(),
                g_without.take_records(5).unwrap()
            );
        }
    }

    #[test]
    fn empirical_sampling_respects_tight_bounds_multiple_of_and_exclusive_bounds() {
        let formal_schema = SchemaGraph::from_json_schema_str(
            r#"{
                "type": "object",
                "required": ["qty", "rate"],
                "properties": {
                    "qty": { "type": "integer", "minimum": 50, "maximum": 100, "multipleOf": 7 },
                    "rate": { "type": "number", "exclusiveMinimum": 0.0, "exclusiveMaximum": 1.0, "multipleOf": 0.1 }
                }
            }"#,
        )
        .unwrap();

        let wide_samples: Vec<f64> = (0..100).map(|i| i as f64 * 10.0).collect();
        let wide_rate: Vec<f64> = (0..100).map(|i| (i as f64) * 0.05 - 1.0).collect();
        let mut hints = GenerationHints::default();
        hints.numeric_cdfs.insert(
            "qty".to_string(),
            EmpiricalCdf::from_sorted_samples(&wide_samples).unwrap(),
        );
        hints.numeric_cdfs.insert(
            "rate".to_string(),
            EmpiricalCdf::from_sorted_samples(&wide_rate).unwrap(),
        );

        let mut generator = Generator::new(
            formal_schema.clone(),
            GenerateOptions::default()
                .seed_source(SeedSource::Seeded(123))
                .hints(hints)
                .distribution(DistributionMode::Empirical),
        )
        .unwrap();

        for (idx, rec) in generator.take_records(500).unwrap().iter().enumerate() {
            let viols = validate_record(rec, &formal_schema, idx);
            assert!(
                viols.is_empty(),
                "record {idx} failed validation under tight multipleOf/exclusive bounds: {viols:?}"
            );
        }
    }

    #[test]
    fn small_sample_below_threshold_suppresses_quantiles() {
        let csv_small = "amount\n10\n20\n30\n40\n50\n";
        let (_schema, stats) =
            parsers::infer::infer_from_csv(csv_small, "small.csv", &InferOptions::default())
                .unwrap();
        let col = &stats.columns[0];
        assert!(col.quantiles.is_none());
        assert!(stats.to_generation_hints().numeric_cdfs.is_empty());
    }
}
