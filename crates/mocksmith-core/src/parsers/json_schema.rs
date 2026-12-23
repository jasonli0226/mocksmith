use indexmap::IndexMap;
use serde_json::{Map, Value};

use crate::error::{MocksmithError, Result};
use crate::ir::{
    CompiledPattern, Constraints, FieldSchema, FieldType, ModelSchema, PiiClass, SchemaGraph,
};
use crate::semantic::{infer_semantic_from_name, semantic_from_format};

const MAX_REF_DEPTH: usize = 32;

/// Explicit supported JSON Schema Draft 7 / 2020-12 keyword kernel.
/// Any keyword outside this list triggers a hard [`MocksmithError::UnsupportedKeyword`].
const SUPPORTED_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$defs",
    "definitions",
    "$ref",
    "$comment",
    "title",
    "description",
    "default",
    "examples",
    "readOnly",
    "writeOnly",
    "deprecated",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "enum",
    "const",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "minLength",
    "maxLength",
    "pattern",
    "minItems",
    "maxItems",
    "uniqueItems",
    "format",
    "allOf",
    "oneOf",
    "anyOf",
    "x-mocksmith-unique",
];

/// Parse a JSON Schema string into a structural [`SchemaGraph`].
pub fn parse_json_schema_str(input: &str) -> Result<SchemaGraph> {
    let root: Value = serde_json::from_str(input).map_err(|err| MocksmithError::SchemaParse {
        pointer: "/".to_string(),
        message: format!("invalid JSON syntax: {err}"),
    })?;
    parse_json_schema_value(&root)
}

/// Parse a parsed JSON Schema [`Value`] into a structural [`SchemaGraph`].
pub fn parse_json_schema_value(root: &Value) -> Result<SchemaGraph> {
    let obj = root
        .as_object()
        .ok_or_else(|| MocksmithError::SchemaParse {
            pointer: "/".to_string(),
            message: "root JSON Schema must be a JSON object".to_string(),
        })?;

    let root_name = obj
        .get("title")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Root")
        .to_string();

    let field = parse_field(root, root, "/", Some(&root_name), 0)?;
    let model = match field.ty {
        FieldType::Object(mut m) => {
            if m.name.is_empty() {
                m.name = root_name;
            }
            m
        }
        other => {
            return Err(MocksmithError::SchemaParse {
                pointer: "/".to_string(),
                message: format!(
                    "top-level schema must resolve to an object model, got '{}'",
                    other.display_name()
                ),
            });
        }
    };

    Ok(SchemaGraph::single_model(model))
}

fn check_supported_keywords(obj: &Map<String, Value>, pointer: &str) -> Result<()> {
    for (key, val) in obj {
        if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
            return Err(MocksmithError::UnsupportedKeyword {
                pointer: pointer.to_string(),
                keyword: key.clone(),
            });
        }
        if key == "additionalProperties" && !val.is_boolean() {
            return Err(MocksmithError::UnsupportedKeyword {
                pointer: join_pointer(pointer, "additionalProperties"),
                keyword: "additionalProperties (schema-valued)".to_string(),
            });
        }
    }
    Ok(())
}

fn parse_field(
    root: &Value,
    node: &Value,
    pointer: &str,
    field_name: Option<&str>,
    depth: usize,
) -> Result<FieldSchema> {
    if depth > MAX_REF_DEPTH {
        return Err(MocksmithError::CyclicRef {
            pointer: pointer.to_string(),
            reference: "<max depth exceeded>".to_string(),
        });
    }

    let obj = node
        .as_object()
        .ok_or_else(|| MocksmithError::SchemaParse {
            pointer: pointer.to_string(),
            message: "schema node must be a JSON object".to_string(),
        })?;

    check_supported_keywords(obj, pointer)?;

    // Resolve local $ref first
    if let Some(ref_val) = obj.get("$ref") {
        let reference = ref_val
            .as_str()
            .ok_or_else(|| MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "$ref"),
                message: "$ref must be a string".to_string(),
            })?;
        let target = resolve_local_ref(root, reference, pointer)?;
        if depth + 1 > MAX_REF_DEPTH {
            return Err(MocksmithError::CyclicRef {
                pointer: pointer.to_string(),
                reference: reference.to_string(),
            });
        }
        return parse_field(root, target, reference, field_name, depth + 1);
    }

    // Handle `allOf` (object property & required merging)
    if let Some(all_of_val) = obj.get("allOf") {
        let items = all_of_val
            .as_array()
            .ok_or_else(|| MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "allOf"),
                message: "allOf must be an array".to_string(),
            })?;
        if items.is_empty() {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "allOf"),
                message: "allOf must not be empty".to_string(),
            });
        }
        let mut merged = ModelSchema::new(field_name.unwrap_or("Object"));
        for (idx, item) in items.iter().enumerate() {
            let sub_ptr = format!("{}/allOf/{idx}", pointer.trim_end_matches('/'));
            let sub = parse_field(root, item, &sub_ptr, field_name, depth + 1)?;
            match sub.ty {
                FieldType::Object(sub_model) => {
                    for (k, v) in sub_model.fields {
                        merged.fields.insert(k, v);
                    }
                    for req in sub_model.required {
                        if !merged.required.contains(&req) {
                            merged.required.push(req);
                        }
                    }
                    merged.additional_properties &= sub_model.additional_properties;
                }
                other => {
                    return Err(MocksmithError::SchemaParse {
                        pointer: sub_ptr,
                        message: format!(
                            "allOf currently supports merging object schemas only, got '{}'",
                            other.display_name()
                        ),
                    });
                }
            }
        }
        // Also merge sibling properties if present alongside allOf
        if let Some(props) = obj.get("properties").and_then(Value::as_object) {
            for (k, v) in props {
                let sub_ptr = join_pointer(&join_pointer(pointer, "properties"), k);
                let parsed = parse_field(root, v, &sub_ptr, Some(k), depth + 1)?;
                merged.fields.insert(k.clone(), parsed);
            }
        }
        if let Some(reqs) = obj.get("required").and_then(Value::as_array) {
            for r in reqs {
                if let Some(s) = r.as_str() {
                    if !merged.required.iter().any(|x| x == s) {
                        merged.required.push(s.to_string());
                    }
                }
            }
        }
        return Ok(FieldSchema::new(FieldType::Object(merged)));
    }

    // Handle `oneOf` and `anyOf` distinctly
    if let Some(one_of_val) = obj.get("oneOf") {
        return parse_combinator(root, one_of_val, pointer, "oneOf", field_name, depth, true);
    }
    if let Some(any_of_val) = obj.get("anyOf") {
        return parse_combinator(root, any_of_val, pointer, "anyOf", field_name, depth, false);
    }

    // Handle `const`
    if let Some(const_val) = obj.get("const") {
        let mut field = FieldSchema::new(FieldType::Const(const_val.clone()));
        field.nullable = const_val.is_null();
        field.default_value = obj.get("default").cloned();
        return Ok(field);
    }

    // Handle `enum`
    if let Some(enum_val) = obj.get("enum") {
        let items = enum_val
            .as_array()
            .ok_or_else(|| MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "enum"),
                message: "enum must be an array".to_string(),
            })?;
        if items.is_empty() {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "enum"),
                message: "enum must not be empty".to_string(),
            });
        }
        let nullable = items.iter().any(Value::is_null);
        let mut field = FieldSchema::new(FieldType::Enum(items.clone()));
        field.nullable = nullable;
        field.default_value = obj.get("default").cloned();
        return Ok(field);
    }

    let (primary_type, nullable) = extract_type_and_nullable(obj, pointer)?;
    let constraints = parse_constraints(obj, pointer)?;
    let format_semantic = constraints.format.as_deref().and_then(semantic_from_format);
    let name_semantic = field_name.and_then(infer_semantic_from_name);

    let ty = match primary_type.as_str() {
        "null" => FieldType::Null,
        "boolean" => FieldType::Bool,
        "integer" => FieldType::Integer,
        "number" => FieldType::Float,
        "string" => match constraints.format.as_deref() {
            Some("uuid") => FieldType::Uuid,
            Some("date") => FieldType::Date,
            Some("date-time") => FieldType::DateTime,
            _ => FieldType::String,
        },
        "array" => {
            let items_schema = match obj.get("items") {
                Some(items_node) => {
                    let sub_ptr = join_pointer(pointer, "items");
                    parse_field(root, items_node, &sub_ptr, None, depth + 1)?
                }
                None => FieldSchema::new(FieldType::String),
            };
            FieldType::Array(Box::new(items_schema))
        }
        "object" => {
            let mut model = ModelSchema::new(
                obj.get("title")
                    .and_then(Value::as_str)
                    .or(field_name)
                    .unwrap_or("Object"),
            );
            model.additional_properties = obj
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(true);

            if let Some(reqs) = obj.get("required") {
                let arr = reqs.as_array().ok_or_else(|| MocksmithError::SchemaParse {
                    pointer: join_pointer(pointer, "required"),
                    message: "required must be an array of strings".to_string(),
                })?;
                for r in arr {
                    let s = r.as_str().ok_or_else(|| MocksmithError::SchemaParse {
                        pointer: join_pointer(pointer, "required"),
                        message: "required entries must be strings".to_string(),
                    })?;
                    model.required.push(s.to_string());
                }
            }

            if let Some(props) = obj.get("properties") {
                let map = props
                    .as_object()
                    .ok_or_else(|| MocksmithError::SchemaParse {
                        pointer: join_pointer(pointer, "properties"),
                        message: "properties must be an object".to_string(),
                    })?;
                let mut fields = IndexMap::with_capacity(map.len());
                for (prop_name, prop_schema) in map {
                    let sub_ptr = join_pointer(&join_pointer(pointer, "properties"), prop_name);
                    let parsed =
                        parse_field(root, prop_schema, &sub_ptr, Some(prop_name), depth + 1)?;
                    fields.insert(prop_name.clone(), parsed);
                }
                model.fields = fields;
            }
            FieldType::Object(model)
        }
        other => {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "type"),
                message: format!("unknown JSON Schema type '{other}'"),
            });
        }
    };

    // Only apply semantic heuristics when compatible with the structural type.
    let semantic = match &ty {
        FieldType::String | FieldType::Uuid | FieldType::Date | FieldType::DateTime => {
            format_semantic.or(name_semantic)
        }
        FieldType::Integer => {
            if matches!(name_semantic, Some(crate::ir::SemanticKind::Identifier)) {
                name_semantic
            } else {
                None
            }
        }
        _ => None,
    };

    let pii_class = semantic
        .map(|s| s.default_pii_class())
        .unwrap_or(PiiClass::None);

    Ok(FieldSchema {
        ty,
        nullable: nullable || matches!(primary_type.as_str(), "null"),
        semantic,
        pii_class,
        constraints,
        default_value: obj.get("default").cloned(),
    })
}

fn parse_combinator(
    root: &Value,
    val: &Value,
    pointer: &str,
    keyword: &str,
    field_name: Option<&str>,
    depth: usize,
    is_one_of: bool,
) -> Result<FieldSchema> {
    let items = val.as_array().ok_or_else(|| MocksmithError::SchemaParse {
        pointer: join_pointer(pointer, keyword),
        message: format!("{keyword} must be an array"),
    })?;
    if items.is_empty() {
        return Err(MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, keyword),
            message: format!("{keyword} must not be empty"),
        });
    }

    let mut variants = Vec::with_capacity(items.len());
    let mut has_null = false;
    for (idx, item) in items.iter().enumerate() {
        let sub_ptr = format!("{}/{keyword}/{idx}", pointer.trim_end_matches('/'));
        let parsed = parse_field(root, item, &sub_ptr, field_name, depth + 1)?;
        if matches!(parsed.ty, FieldType::Null) {
            has_null = true;
        } else {
            variants.push(parsed);
        }
    }

    // Simplify `[T, null]` into nullable `T`
    if has_null && variants.len() == 1 {
        let mut single = variants.pop().expect("single variant");
        single.nullable = true;
        return Ok(single);
    }

    if has_null {
        variants.push(FieldSchema::new(FieldType::Null));
    }

    let ty = if is_one_of {
        FieldType::OneOf(variants)
    } else {
        FieldType::AnyOf(variants)
    };
    let mut field = FieldSchema::new(ty);
    field.nullable = has_null;
    Ok(field)
}

fn extract_type_and_nullable(obj: &Map<String, Value>, pointer: &str) -> Result<(String, bool)> {
    match obj.get("type") {
        Some(Value::String(s)) => Ok((s.clone(), s == "null")),
        Some(Value::Array(arr)) => {
            let mut non_null = Vec::new();
            let mut nullable = false;
            for item in arr {
                let s = item.as_str().ok_or_else(|| MocksmithError::SchemaParse {
                    pointer: join_pointer(pointer, "type"),
                    message: "type array elements must be strings".to_string(),
                })?;
                if s == "null" {
                    nullable = true;
                } else {
                    non_null.push(s.to_string());
                }
            }
            if non_null.len() == 1 {
                Ok((non_null.remove(0), nullable))
            } else if non_null.is_empty() && nullable {
                Ok(("null".to_string(), true))
            } else {
                Err(MocksmithError::UnsupportedKeyword {
                    pointer: join_pointer(pointer, "type"),
                    keyword: "type (multi-type union beyond nullable)".to_string(),
                })
            }
        }
        Some(_) => Err(MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "type"),
            message: "type must be a string or array of strings".to_string(),
        }),
        None => {
            // Infer implicit type when `properties` or `items` are present
            if obj.contains_key("properties") {
                Ok(("object".to_string(), false))
            } else if obj.contains_key("items") {
                Ok(("array".to_string(), false))
            } else {
                Ok(("string".to_string(), false))
            }
        }
    }
}

fn parse_constraints(obj: &Map<String, Value>, pointer: &str) -> Result<Constraints> {
    let mut c = Constraints::default();

    if let Some(v) = obj.get("minimum") {
        if let Some(i) = v.as_i64() {
            c.min_int = Some(i);
        }
        if let Some(f) = v.as_f64() {
            c.min_float = Some(f);
        } else {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "minimum"),
                message: "minimum must be numeric".to_string(),
            });
        }
    }
    if let Some(v) = obj.get("maximum") {
        if let Some(i) = v.as_i64() {
            c.max_int = Some(i);
        }
        if let Some(f) = v.as_f64() {
            c.max_float = Some(f);
        } else {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "maximum"),
                message: "maximum must be numeric".to_string(),
            });
        }
    }
    if let Some(v) = obj.get("exclusiveMinimum") {
        if let Some(i) = v.as_i64() {
            c.exclusive_min_int = Some(i);
        }
        if let Some(f) = v.as_f64() {
            c.exclusive_min_float = Some(f);
        } else {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "exclusiveMinimum"),
                message: "exclusiveMinimum must be numeric (Draft 7+ numeric form)".to_string(),
            });
        }
    }
    if let Some(v) = obj.get("exclusiveMaximum") {
        if let Some(i) = v.as_i64() {
            c.exclusive_max_int = Some(i);
        }
        if let Some(f) = v.as_f64() {
            c.exclusive_max_float = Some(f);
        } else {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "exclusiveMaximum"),
                message: "exclusiveMaximum must be numeric (Draft 7+ numeric form)".to_string(),
            });
        }
    }
    if let Some(v) = obj.get("multipleOf") {
        let f = v.as_f64().ok_or_else(|| MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "multipleOf"),
            message: "multipleOf must be a positive number".to_string(),
        })?;
        if f <= 0.0 {
            return Err(MocksmithError::SchemaParse {
                pointer: join_pointer(pointer, "multipleOf"),
                message: "multipleOf must be strictly positive".to_string(),
            });
        }
        c.multiple_of = Some(f);
    }

    if let Some(v) = obj.get("minLength") {
        c.min_len = Some(parse_usize(v, &join_pointer(pointer, "minLength"))?);
    }
    if let Some(v) = obj.get("maxLength") {
        c.max_len = Some(parse_usize(v, &join_pointer(pointer, "maxLength"))?);
    }
    if let (Some(min), Some(max)) = (c.min_len, c.max_len) {
        if min > max {
            return Err(MocksmithError::SchemaParse {
                pointer: pointer.to_string(),
                message: "minLength cannot exceed maxLength".to_string(),
            });
        }
    }

    if let Some(v) = obj.get("minItems") {
        c.min_items = Some(parse_usize(v, &join_pointer(pointer, "minItems"))?);
    }
    if let Some(v) = obj.get("maxItems") {
        c.max_items = Some(parse_usize(v, &join_pointer(pointer, "maxItems"))?);
    }
    if let Some(v) = obj.get("uniqueItems") {
        c.unique_items = v.as_bool().ok_or_else(|| MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "uniqueItems"),
            message: "uniqueItems must be a boolean".to_string(),
        })?;
    }

    if let Some(v) = obj.get("pattern") {
        let pat = v.as_str().ok_or_else(|| MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "pattern"),
            message: "pattern must be a string".to_string(),
        })?;
        c.pattern = Some(CompiledPattern::compile(
            pat,
            &join_pointer(pointer, "pattern"),
        )?);
    }

    if let Some(v) = obj.get("format") {
        let fmt = v.as_str().ok_or_else(|| MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "format"),
            message: "format must be a string".to_string(),
        })?;
        c.format = Some(fmt.to_string());
    }

    if let Some(v) = obj.get("x-mocksmith-unique") {
        c.unique = v.as_bool().ok_or_else(|| MocksmithError::SchemaParse {
            pointer: join_pointer(pointer, "x-mocksmith-unique"),
            message: "x-mocksmith-unique must be a boolean".to_string(),
        })?;
    }

    Ok(c)
}

fn parse_usize(val: &Value, pointer: &str) -> Result<usize> {
    let n = val.as_u64().ok_or_else(|| MocksmithError::SchemaParse {
        pointer: pointer.to_string(),
        message: "expected non-negative integer".to_string(),
    })?;
    usize::try_from(n).map_err(|_| MocksmithError::SchemaParse {
        pointer: pointer.to_string(),
        message: "integer overflows platform usize".to_string(),
    })
}

fn resolve_local_ref<'a>(root: &'a Value, reference: &str, pointer: &str) -> Result<&'a Value> {
    if !reference.starts_with("#/") {
        return Err(MocksmithError::UnsupportedKeyword {
            pointer: join_pointer(pointer, "$ref"),
            keyword: format!("$ref (non-local reference '{reference}')"),
        });
    }
    let json_pointer = &reference[1..]; // strip leading '#'
    root.pointer(json_pointer)
        .ok_or_else(|| MocksmithError::UnresolvedRef {
            pointer: join_pointer(pointer, "$ref"),
            reference: reference.to_string(),
        })
}

fn join_pointer(base: &str, segment: &str) -> String {
    let escaped = segment.replace('~', "~0").replace('/', "~1");
    if base == "/" {
        format!("/{escaped}")
    } else {
        format!("{base}/{escaped}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::SemanticKind;

    #[test]
    fn parses_nested_object_refs_and_formats() {
        let schema = r##"{
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "User",
            "type": "object",
            "required": ["id", "email", "address"],
            "$defs": {
                "Address": {
                    "type": "object",
                    "required": ["city"],
                    "properties": {
                        "city": { "type": "string", "minLength": 2, "maxLength": 40 },
                        "zip_code": { "type": ["string", "null"] }
                    }
                }
            },
            "properties": {
                "id": { "type": "string", "format": "uuid" },
                "email": { "type": "string", "format": "email" },
                "age": { "type": "integer", "minimum": 18, "maximum": 120 },
                "address": { "$ref": "#/$defs/Address" }
            }
        }"##;

        let graph = parse_json_schema_str(schema).expect("valid schema");
        let root = graph.root().expect("root model");
        assert_eq!(root.name, "User");
        assert_eq!(root.fields["id"].ty, FieldType::Uuid);
        assert_eq!(root.fields["email"].semantic, Some(SemanticKind::Email));
        assert_eq!(root.fields["age"].constraints.min_int, Some(18));
        match &root.fields["address"].ty {
            FieldType::Object(addr) => {
                assert!(addr.fields["zip_code"].nullable);
                assert_eq!(addr.fields["city"].constraints.min_len, Some(2));
            }
            other => panic!("expected object, got {other:?}"),
        }
    }

    #[test]
    fn hard_errors_on_unsupported_keywords() {
        let schema = r##"{
            "type": "object",
            "properties": { "a": { "type": "string" } },
            "if": { "properties": { "a": { "const": "x" } } },
            "then": { "required": ["a"] }
        }"##;
        let err = parse_json_schema_str(schema).unwrap_err();
        assert!(matches!(err, MocksmithError::UnsupportedKeyword { .. }));
    }

    #[test]
    fn distinguishes_one_of_and_any_of() {
        let schema = r##"{
            "type": "object",
            "properties": {
                "a": { "oneOf": [{ "type": "string" }, { "type": "integer" }] },
                "b": { "anyOf": [{ "type": "string" }, { "type": "boolean" }] }
            }
        }"##;
        let graph = parse_json_schema_str(schema).unwrap();
        let root = graph.root().unwrap();
        assert!(matches!(root.fields["a"].ty, FieldType::OneOf(_)));
        assert!(matches!(root.fields["b"].ty, FieldType::AnyOf(_)));
    }

    #[test]
    fn rejects_invalid_regex_at_parse_time() {
        let schema = r##"{
            "type": "object",
            "properties": {
                "code": { "type": "string", "pattern": "[unclosed" }
            }
        }"##;
        let err = parse_json_schema_str(schema).unwrap_err();
        assert!(matches!(err, MocksmithError::InvalidRegex { .. }));
    }

    #[test]
    fn merges_all_of_object_schemas() {
        let schema = r##"{
            "type": "object",
            "allOf": [
                {
                    "type": "object",
                    "required": ["id"],
                    "properties": { "id": { "type": "string", "format": "uuid" } }
                },
                {
                    "type": "object",
                    "required": ["email"],
                    "properties": { "email": { "type": "string", "format": "email" } }
                }
            ]
        }"##;
        let graph = parse_json_schema_str(schema).unwrap();
        let root = graph.root().unwrap();
        assert!(root.fields.contains_key("id"));
        assert!(root.fields.contains_key("email"));
        assert!(root.is_required("id"));
        assert!(root.is_required("email"));
    }

    #[test]
    fn detects_cyclic_ref() {
        let schema = r##"{
            "type": "object",
            "$defs": {
                "Node": {
                    "type": "object",
                    "properties": {
                        "next": { "$ref": "#/$defs/Node" }
                    }
                }
            },
            "properties": {
                "head": { "$ref": "#/$defs/Node" }
            }
        }"##;
        let err = parse_json_schema_str(schema).unwrap_err();
        assert!(matches!(err, MocksmithError::CyclicRef { .. }));
    }

    #[test]
    fn rejects_unresolved_local_ref() {
        let schema = r##"{
            "type": "object",
            "properties": {
                "missing": { "$ref": "#/$defs/DoesNotExist" }
            }
        }"##;
        let err = parse_json_schema_str(schema).unwrap_err();
        assert!(matches!(err, MocksmithError::UnresolvedRef { .. }));
    }
}
