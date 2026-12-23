//! `mocksmith-core`: Pure-Rust schema-driven synthetic data generator,
//! dataset inspector, and schema validator.

pub mod error;
pub mod generator;
pub mod io;
pub mod ir;
pub mod parsers;
pub mod semantic;
pub mod stats;
pub mod validate;

pub use error::{MocksmithError, Result};
pub use generator::{GenerateOptions, Generator, Profile, SeedSource};
pub use io::{OutputFormat, RecordWriter, create_writer};
pub use ir::{
    CompiledPattern, Constraints, FieldSchema, FieldType, ModelSchema, PiiClass, Relation,
    SchemaGraph, SemanticKind,
};
pub use parsers::SchemaInputFormat;
pub use parsers::infer::InferOptions;
pub use stats::{ColumnStats, DatasetStats, GenerationHints, RecommendedAction, ValueCount};
pub use validate::{Violation, validate_record};

impl SchemaGraph {
    /// Convenience helper to parse a JSON Schema string directly into a [`SchemaGraph`].
    pub fn from_json_schema_str(input: &str) -> Result<Self> {
        parsers::json_schema::parse_json_schema_str(input)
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
}
