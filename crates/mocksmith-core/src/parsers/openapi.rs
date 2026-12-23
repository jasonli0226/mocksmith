use serde_json::Value;

use crate::error::{MocksmithError, Result};
use crate::ir::SchemaGraph;
use crate::parsers::json_schema::{SchemaFlavor, parse_model_node};

/// Parse a JSON or YAML document string into a [`serde_json::Value`].
pub fn parse_yaml_or_json_value(input: &str) -> Result<Value> {
    let trimmed = input.trim_start_matches('\u{feff}').trim_start();
    let json_err = if trimmed.starts_with('{') || trimmed.starts_with('[') {
        match serde_json::from_str::<Value>(trimmed) {
            Ok(val) => return Ok(val),
            Err(err) => Some(err),
        }
    } else {
        None
    };
    serde_yaml_ng::from_str::<Value>(trimmed).map_err(|yaml_err| MocksmithError::SchemaParse {
        pointer: "/".to_string(),
        message: match json_err {
            Some(je) => format!("invalid JSON/YAML syntax (JSON: {je}; YAML: {yaml_err})"),
            None => format!("invalid YAML syntax: {yaml_err}"),
        },
    })
}

/// Parse an OpenAPI 3.0 or 3.1 document (JSON or YAML) and extract the target
/// component schema from `#/components/schemas/<component>`.
pub fn parse_openapi_str(input: &str, component: Option<&str>) -> Result<SchemaGraph> {
    let root = parse_yaml_or_json_value(input)?;
    parse_openapi_value(&root, component)
}

/// Parse an already-decoded OpenAPI 3.0 / 3.1 [`Value`] into a [`SchemaGraph`].
pub fn parse_openapi_value(root: &Value, component: Option<&str>) -> Result<SchemaGraph> {
    let obj = root
        .as_object()
        .ok_or_else(|| MocksmithError::SchemaParse {
            pointer: "/".to_string(),
            message: "OpenAPI document root must be an object".to_string(),
        })?;

    if obj.contains_key("swagger") {
        return Err(MocksmithError::SchemaParse {
            pointer: "/swagger".to_string(),
            message: "Swagger 2.0 is not supported; provide an OpenAPI 3.0.x or 3.1.x document"
                .to_string(),
        });
    }

    let version =
        obj.get("openapi")
            .and_then(Value::as_str)
            .ok_or_else(|| MocksmithError::SchemaParse {
                pointer: "/openapi".to_string(),
                message: "missing or non-string 'openapi' version field (expected 3.0.x or 3.1.x)"
                    .to_string(),
            })?;

    let flavor = if version.starts_with("3.0.") {
        SchemaFlavor::OpenApi30
    } else if version.starts_with("3.1.") {
        SchemaFlavor::OpenApi31
    } else {
        return Err(MocksmithError::SchemaParse {
            pointer: "/openapi".to_string(),
            message: format!("unsupported OpenAPI version '{version}' (expected 3.0.x or 3.1.x)"),
        });
    };

    let schemas = obj
        .get("components")
        .and_then(Value::as_object)
        .and_then(|c| c.get("schemas"))
        .and_then(Value::as_object)
        .ok_or_else(|| MocksmithError::SchemaParse {
            pointer: "/components/schemas".to_string(),
            message: "OpenAPI document has no '/components/schemas' object".to_string(),
        })?;

    if schemas.is_empty() {
        return Err(MocksmithError::SchemaParse {
            pointer: "/components/schemas".to_string(),
            message: "'/components/schemas' contains no schemas".to_string(),
        });
    }

    let mut available: Vec<&str> = schemas.keys().map(String::as_str).collect();
    available.sort_unstable();

    let selected_name = match component {
        Some(name) => {
            if !schemas.contains_key(name) {
                return Err(MocksmithError::SchemaParse {
                    pointer: "/components/schemas".to_string(),
                    message: format!(
                        "component schema '{name}' not found; available schemas: {}",
                        available.join(", ")
                    ),
                });
            }
            name
        }
        None if schemas.len() == 1 => schemas
            .keys()
            .next()
            .map(String::as_str)
            .expect("checked non-empty"),
        None => {
            return Err(MocksmithError::InvalidArgument(format!(
                "OpenAPI document defines {} schemas ({}); specify one with --component <NAME>",
                available.len(),
                available.join(", ")
            )));
        }
    };

    let target = schemas
        .get(selected_name)
        .expect("selected component exists");
    let escaped = selected_name.replace('~', "~0").replace('/', "~1");
    let pointer = format!("/components/schemas/{escaped}");
    let model = parse_model_node(root, target, &pointer, selected_name, flavor)?;
    Ok(SchemaGraph::single_model(model))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generator::{GenerateOptions, Generator, Profile, SeedSource};
    use crate::ir::{FieldType, SemanticKind};
    use crate::validate::validate_record;

    const OPENAPI_30_YAML: &str = r##"
openapi: 3.0.3
info:
  title: Billing API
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
          maxLength: 30
        zip_code:
          type: string
          nullable: true
    Customer:
      type: object
      x-internal-owner: billing
      required: [id, email, score, secret, payload, address]
      properties:
        id:
          type: integer
          format: int32
          minimum: 1
          exclusiveMinimum: true
        email:
          type: string
          format: email
          example: "alice@example.com"
        score:
          type: number
          format: double
          minimum: 0
          maximum: 100
          exclusiveMaximum: true
        secret:
          type: string
          format: password
        payload:
          type: string
          format: byte
        nickname:
          type: string
          nullable: true
          default: "guest"
        address:
          $ref: "#/components/schemas/Address"
          nullable: true
          description: Optional primary address
"##;

    #[test]
    fn parses_openapi_30_yaml_with_refs_nullable_and_draft4_exclusives() {
        let graph = parse_openapi_str(OPENAPI_30_YAML, Some("Customer")).expect("valid openapi");
        let root = graph.root().unwrap();
        assert_eq!(root.name, "Customer");
        assert_eq!(root.fields["id"].constraints.exclusive_min_int, Some(1));
        assert_eq!(
            root.fields["id"].constraints.min_int,
            Some(i64::from(i32::MIN))
        );
        assert_eq!(
            root.fields["id"].constraints.max_int,
            Some(i64::from(i32::MAX))
        );
        assert_eq!(
            root.fields["score"].constraints.exclusive_max_float,
            Some(100.0)
        );
        assert_eq!(root.fields["score"].constraints.max_float, None);
        assert_eq!(
            root.fields["secret"].semantic,
            Some(SemanticKind::SecretToken)
        );
        assert!(root.fields["nickname"].nullable);
        assert!(root.fields["address"].nullable);

        // Generate & validate across all profiles
        for profile in [Profile::Realistic, Profile::EdgeCases, Profile::Minimal] {
            let mut generator = Generator::new(
                graph.clone(),
                GenerateOptions::default()
                    .seed_source(SeedSource::Seeded(11))
                    .profile(profile),
            )
            .unwrap();
            for (idx, rec) in generator.take_records(10).unwrap().iter().enumerate() {
                let viols = validate_record(rec, &graph, idx);
                assert!(
                    viols.is_empty(),
                    "profile {profile:?} record {idx}: {viols:?}"
                );
                if profile == Profile::Realistic {
                    let b64 = rec["payload"].as_str().unwrap();
                    assert!(!b64.is_empty());
                    assert!(
                        b64.chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    );
                }
            }
        }
    }

    #[test]
    fn parses_openapi_31_json_and_auto_selects_single_component() {
        let doc = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Single", "version": "1.0" },
            "components": {
                "schemas": {
                    "Event": {
                        "type": "object",
                        "required": ["id"],
                        "properties": {
                            "id": { "type": "string", "format": "uuid" },
                            "note": { "type": ["string", "null"] }
                        }
                    }
                }
            }
        }"#;
        let graph = parse_openapi_str(doc, None).expect("auto-select single schema");
        let root = graph.root().unwrap();
        assert_eq!(root.name, "Event");
        assert_eq!(root.fields["id"].ty, FieldType::Uuid);
        assert!(root.fields["note"].nullable);
    }

    #[test]
    fn rejects_ambiguous_missing_and_unsupported_openapi_constructs() {
        // Multiple schemas without --component -> InvalidArgument (exit 2)
        let err = parse_openapi_str(OPENAPI_30_YAML, None).unwrap_err();
        assert!(matches!(err, MocksmithError::InvalidArgument(_)));

        // Unknown component -> SchemaParse (exit 3)
        let err = parse_openapi_str(OPENAPI_30_YAML, Some("Missing")).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        // Swagger 2.0 -> SchemaParse (exit 3)
        let swagger = "swagger: '2.0'\ndefinitions:\n  A:\n    type: object\n";
        let err = parse_openapi_str(swagger, None).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        // discriminator -> UnsupportedKeyword (exit 3)
        let disc = r#"
openapi: 3.0.3
components:
  schemas:
    Pet:
      type: object
      discriminator:
        propertyName: petType
      properties:
        petType:
          type: string
"#;
        let err = parse_openapi_str(disc, Some("Pet")).unwrap_err();
        assert!(matches!(err, MocksmithError::UnsupportedKeyword { .. }));

        // Unknown x-mocksmith-* -> UnsupportedKeyword (exit 3)
        let typo = r#"
openapi: 3.0.3
components:
  schemas:
    A:
      type: object
      properties:
        id:
          type: string
          x-mocksmith-uniq: true
"#;
        let err = parse_openapi_str(typo, Some("A")).unwrap_err();
        assert!(matches!(err, MocksmithError::UnsupportedKeyword { .. }));

        // OpenAPI 3.1 multi-type non-null union -> UnsupportedKeyword (exit 3)
        let union = r#"{
            "openapi": "3.1.0",
            "components": {
                "schemas": {
                    "A": {
                        "type": "object",
                        "properties": {
                            "v": { "type": ["string", "number"] }
                        }
                    }
                }
            }
        }"#;
        let err = parse_openapi_str(union, Some("A")).unwrap_err();
        assert!(matches!(err, MocksmithError::UnsupportedKeyword { .. }));

        // Structural sibling alongside $ref -> UnsupportedKeyword (exit 3)
        let sibling = r##"
openapi: 3.0.3
components:
  schemas:
    Base:
      type: object
      properties:
        id: { type: string }
    Child:
      type: object
      properties:
        base:
          $ref: "#/components/schemas/Base"
          properties:
            extra: { type: string }
"##;
        let err = parse_openapi_str(sibling, Some("Child")).unwrap_err();
        assert!(matches!(err, MocksmithError::UnsupportedKeyword { .. }));
    }
}
