use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};
use sqlparser::ast::{
    AlterTableOperation, BinaryOperator, CharacterLength, ColumnDef, ColumnOption, DataType,
    EnumMember, ExactNumberInfo, Expr, GeneratedAs, ObjectName, Statement, TableConstraint,
    UnaryOperator, UserDefinedTypeRepresentation, Value as SqlValue,
};
use sqlparser::dialect::{Dialect, GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;

use crate::error::{MocksmithError, Result};
use crate::ir::{
    Constraints, FieldSchema, FieldType, ModelSchema, PiiClass, Relation, SchemaGraph, SemanticKind,
};
use crate::semantic::infer_semantic_from_name;

/// SQL dialect controlling both DDL parsing and SQL `INSERT` quoting/escaping.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SqlDialect {
    #[default]
    Generic,
    Postgres,
    Mysql,
    Sqlite,
}

impl SqlDialect {
    fn parser_dialect(self) -> Box<dyn Dialect> {
        match self {
            Self::Generic => Box::new(GenericDialect {}),
            Self::Postgres => Box::new(PostgreSqlDialect {}),
            Self::Mysql => Box::new(MySqlDialect {}),
            Self::Sqlite => Box::new(SQLiteDialect {}),
        }
    }
}

/// Output of parsing a SQL DDL script into a relational [`SchemaGraph`].
#[derive(Debug, Clone)]
pub struct SqlParseResult {
    pub graph: SchemaGraph,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingFk {
    from_table_key: String,
    from_cols: Vec<String>,
    to_table_raw: String,
    to_cols: Vec<String>,
}

/// Parse a SQL DDL script into a structural relational [`SchemaGraph`].
pub fn parse_sql_ddl_str(input: &str, dialect: SqlDialect) -> Result<SqlParseResult> {
    let dialect_impl = dialect.parser_dialect();
    let statements = Parser::parse_sql(dialect_impl.as_ref(), input).map_err(|err| {
        MocksmithError::SchemaParse {
            pointer: "/sql".to_string(),
            message: format!("invalid SQL DDL syntax: {err}"),
        }
    })?;

    let mut custom_enums: HashMap<String, Vec<Value>> = HashMap::new();
    let mut models: IndexMap<String, ModelSchema> = IndexMap::new();
    // Case-insensitive table lookup: lowercase name -> canonical declared name
    let mut table_lookup: HashMap<String, String> = HashMap::new();
    // Per-table case-insensitive column lookup: table canonical -> (lower col -> canonical col)
    let mut col_lookup: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut pending_fks: Vec<PendingFk> = Vec::new();
    let mut deferred_alters: Vec<(ObjectName, Vec<AlterTableOperation>)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // Pass 1: register CREATE TYPE ... AS ENUM and CREATE TABLE statements
    for stmt in statements {
        match stmt {
            Statement::CreateType {
                name,
                representation: UserDefinedTypeRepresentation::Enum { labels },
            } => {
                let type_name = normalize_object_name(&name)?;
                let lower = type_name.to_ascii_lowercase();
                let values: Vec<Value> = labels
                    .into_iter()
                    .map(|ident| Value::String(ident.value))
                    .collect();
                if values.is_empty() {
                    return Err(MocksmithError::SchemaParse {
                        pointer: format!("/types/{type_name}"),
                        message: "ENUM type must have at least one label".to_string(),
                    });
                }
                // Also register unqualified short name if schema-qualified (e.g., public.status)
                if let Some((_, short)) = lower.rsplit_once('.') {
                    if custom_enums.contains_key(short) {
                        warnings.push(format!(
                            "enum type '{type_name}': unqualified short name '{short}' already registered; keeping earlier definition (reference schema-qualified name explicitly)"
                        ));
                    } else {
                        custom_enums.insert(short.to_string(), values.clone());
                    }
                }
                custom_enums.insert(lower, values);
            }
            Statement::CreateTable(ct) => {
                let table_name = normalize_object_name(&ct.name)?;
                let lower = table_name.to_ascii_lowercase();
                if let Some(existing) = table_lookup.insert(lower, table_name.clone()) {
                    return Err(MocksmithError::SchemaParse {
                        pointer: format!("/tables/{table_name}"),
                        message: format!(
                            "duplicate or case-colliding table name '{table_name}' (conflicts with '{existing}')"
                        ),
                    });
                }

                let mut model = ModelSchema::new(table_name.clone());
                let mut table_cols: HashMap<String, String> = HashMap::new();
                let mut col_checks: Vec<Expr> = Vec::new();

                for col in &ct.columns {
                    let col_name = col.name.value.clone();
                    if col_name.is_empty() {
                        return Err(MocksmithError::SchemaParse {
                            pointer: format!("/tables/{table_name}"),
                            message: "column name cannot be empty".to_string(),
                        });
                    }
                    let col_lower = col_name.to_ascii_lowercase();
                    if let Some(existing) = table_cols.insert(col_lower, col_name.clone()) {
                        return Err(MocksmithError::SchemaParse {
                            pointer: format!("/tables/{table_name}/{col_name}"),
                            message: format!(
                                "duplicate or case-colliding column '{col_name}' in table '{table_name}' (conflicts with '{existing}')"
                            ),
                        });
                    }

                    let field = build_column_field(
                        &table_name,
                        col,
                        &custom_enums,
                        &mut model,
                        &mut pending_fks,
                        &mut col_checks,
                        &mut warnings,
                    )?;
                    model.fields.insert(col_name, field);
                }

                // Apply table-level constraints
                for constraint in &ct.constraints {
                    apply_table_constraint(
                        &table_name,
                        constraint,
                        &mut model,
                        &table_cols,
                        &mut pending_fks,
                        &mut warnings,
                    )?;
                }

                // Apply deferred column-level CHECK constraints
                for expr in col_checks {
                    apply_check_expr(&table_name, &expr, &mut model, &table_cols, &mut warnings);
                }

                // SQLite INTEGER PRIMARY KEY implies rowid auto-increment
                if dialect == SqlDialect::Sqlite && model.primary_key.len() == 1 {
                    let pk_col = model.primary_key[0].clone();
                    if let Some(field) = model.fields.get_mut(&pk_col) {
                        if matches!(field.ty, FieldType::Integer)
                            && !field.constraints.auto_increment
                        {
                            field.constraints.auto_increment = true;
                            field.constraints.unique = true;
                            field.nullable = false;
                        }
                    }
                }

                // Populate `required` with all non-nullable columns
                model.required = model
                    .fields
                    .iter()
                    .filter(|(_, f)| !f.nullable)
                    .map(|(k, _)| k.clone())
                    .collect();

                col_lookup.insert(table_name.clone(), table_cols);
                models.insert(table_name, model);
            }
            Statement::AlterTable {
                name, operations, ..
            } => {
                deferred_alters.push((name, operations));
            }
            Statement::CreateIndex(_)
            | Statement::Drop { .. }
            | Statement::CreateSchema { .. }
            | Statement::SetVariable { .. }
            | Statement::Comment { .. }
            | Statement::CreateExtension { .. }
            | Statement::StartTransaction { .. }
            | Statement::Commit { .. }
            | Statement::Use(_)
            | Statement::Pragma { .. } => {}
            _ => {}
        }
    }

    if models.is_empty() {
        return Err(MocksmithError::SchemaParse {
            pointer: "/sql".to_string(),
            message: "SQL DDL contains no CREATE TABLE statements".to_string(),
        });
    }

    // Pass 2: apply ALTER TABLE ADD CONSTRAINT statements
    for (name, operations) in deferred_alters {
        let raw_name = normalize_object_name(&name)?;
        let table_name = resolve_table_name(&raw_name, &table_lookup)?;
        let table_cols = col_lookup
            .get(&table_name)
            .expect("table exists in col_lookup")
            .clone();
        let model = models.get_mut(&table_name).expect("table exists in models");
        for op in operations {
            match op {
                AlterTableOperation::AddConstraint(constraint) => {
                    apply_table_constraint(
                        &table_name,
                        &constraint,
                        model,
                        &table_cols,
                        &mut pending_fks,
                        &mut warnings,
                    )?;
                }
                other => {
                    warnings.push(format!(
                        "table '{table_name}': skipped unsupported ALTER TABLE operation ({other})"
                    ));
                }
            }
        }
        // Recompute `required` in case ALTER TABLE added PRIMARY KEY
        model.required = model
            .fields
            .iter()
            .filter(|(_, f)| !f.nullable)
            .map(|(k, _)| k.clone())
            .collect();
    }

    // Pass 3: resolve and validate foreign keys
    let mut relations: Vec<Relation> = Vec::with_capacity(pending_fks.len());
    let mut assigned_fk_cols: HashMap<String, HashSet<String>> = HashMap::new();

    for fk in pending_fks {
        let to_table = resolve_table_name(&fk.to_table_raw, &table_lookup)?;
        let from_cols_map = col_lookup
            .get(&fk.from_table_key)
            .expect("from table exists");
        let to_cols_map = col_lookup.get(&to_table).expect("to table exists");

        let mut resolved_from = Vec::with_capacity(fk.from_cols.len());
        for col in &fk.from_cols {
            let resolved = resolve_col_name(&fk.from_table_key, col, from_cols_map)?;
            resolved_from.push(resolved);
        }

        let resolved_to = if fk.to_cols.is_empty() {
            let target_model = models.get(&to_table).expect("to table exists");
            if target_model.primary_key.is_empty() {
                return Err(MocksmithError::SchemaParse {
                    pointer: format!("/tables/{}/foreign_key", fk.from_table_key),
                    message: format!(
                        "foreign key references '{to_table}' without explicit columns, but '{to_table}' has no PRIMARY KEY"
                    ),
                });
            }
            target_model.primary_key.clone()
        } else {
            let mut out = Vec::with_capacity(fk.to_cols.len());
            for col in &fk.to_cols {
                out.push(resolve_col_name(&to_table, col, to_cols_map)?);
            }
            out
        };

        let rel = Relation::composite(
            fk.from_table_key.clone(),
            resolved_from.clone(),
            to_table.clone(),
            resolved_to.clone(),
        )?;

        // Reject overlapping FKs assigning multiple relations to the same child column
        let used = assigned_fk_cols.entry(rel.from_model.clone()).or_default();
        for col in &rel.from_fields {
            if !used.insert(col.clone()) {
                return Err(MocksmithError::SchemaParse {
                    pointer: format!("/tables/{}/{col}", rel.from_model),
                    message: format!(
                        "column '{}.{}' participates in multiple overlapping foreign keys",
                        rel.from_model, col
                    ),
                });
            }
        }

        // Reject circular column self-dependency in self-referential FK
        if rel.is_self_referential() {
            for col in &rel.from_fields {
                if rel.to_fields.iter().any(|t| t == col) {
                    return Err(MocksmithError::SchemaParse {
                        pointer: format!("/tables/{}/{col}", rel.from_model),
                        message: format!(
                            "self-referential foreign key on '{}' cannot reference column '{col}' from itself",
                            rel.from_model
                        ),
                    });
                }
            }
        }

        relations.push(rel);
    }

    let root_model = models
        .keys()
        .next()
        .cloned()
        .expect("checked models non-empty");
    let graph = SchemaGraph {
        root_model,
        models,
        relations,
    };

    // Fail early on cyclic multi-table FK graphs
    let _ = graph.topological_order()?;

    Ok(SqlParseResult { graph, warnings })
}

fn normalize_object_name(name: &ObjectName) -> Result<String> {
    let parts: Vec<&str> = name.0.iter().map(|ident| ident.value.as_str()).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return Err(MocksmithError::SchemaParse {
            pointer: "/sql".to_string(),
            message: "empty SQL object name".to_string(),
        });
    }
    if parts.iter().any(|p| p.contains('.')) {
        return Err(MocksmithError::SchemaParse {
            pointer: "/sql".to_string(),
            message: format!(
                "SQL identifier '{}' contains a literal '.' inside a single identifier segment, which is unsupported",
                parts.join(".")
            ),
        });
    }
    Ok(parts.join("."))
}

fn resolve_table_name(raw: &str, table_lookup: &HashMap<String, String>) -> Result<String> {
    let lower = raw.to_ascii_lowercase();
    if let Some(found) = table_lookup.get(&lower) {
        return Ok(found.clone());
    }
    // Unqualified fallback if target exists under a single schema prefix (e.g. `public.users`)
    if !lower.contains('.') {
        let suffix = format!(".{lower}");
        let matches: Vec<&String> = table_lookup
            .iter()
            .filter(|(k, _)| k.ends_with(&suffix))
            .map(|(_, v)| v)
            .collect();
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    }
    Err(MocksmithError::SchemaParse {
        pointer: "/relations".to_string(),
        message: format!("foreign key or ALTER TABLE references unknown table '{raw}'"),
    })
}

fn resolve_col_name(
    table_name: &str,
    raw: &str,
    col_map: &HashMap<String, String>,
) -> Result<String> {
    let lower = raw.to_ascii_lowercase();
    col_map
        .get(&lower)
        .cloned()
        .ok_or_else(|| MocksmithError::SchemaParse {
            pointer: format!("/tables/{table_name}"),
            message: format!("unknown column '{raw}' in table '{table_name}'"),
        })
}

#[allow(clippy::too_many_arguments)]
fn build_column_field(
    table_name: &str,
    col: &ColumnDef,
    custom_enums: &HashMap<String, Vec<Value>>,
    model: &mut ModelSchema,
    pending_fks: &mut Vec<PendingFk>,
    col_checks: &mut Vec<Expr>,
    warnings: &mut Vec<String>,
) -> Result<FieldSchema> {
    let col_name = &col.name.value;
    let (ty, mut constraints, mut nullable) =
        map_sql_data_type(table_name, col_name, &col.data_type, custom_enums, warnings)?;

    let mut default_value: Option<Value> = None;

    for opt_def in &col.options {
        match &opt_def.option {
            ColumnOption::NotNull => nullable = false,
            ColumnOption::Null => nullable = true,
            ColumnOption::Unique { is_primary, .. } => {
                if *is_primary {
                    if !model.primary_key.contains(col_name) {
                        model.primary_key.push(col_name.clone());
                    }
                    nullable = false;
                    constraints.unique = true;
                } else {
                    constraints.unique = true;
                }
            }
            ColumnOption::Default(expr) => {
                if let Some(val) = sql_expr_to_json_literal(expr) {
                    default_value = Some(val);
                }
            }
            ColumnOption::Generated {
                generated_as,
                generation_expr,
                ..
            } => {
                if generation_expr.is_none()
                    && matches!(generated_as, GeneratedAs::Always | GeneratedAs::ByDefault)
                    && matches!(ty, FieldType::Integer)
                {
                    constraints.auto_increment = true;
                    constraints.unique = true;
                    nullable = false;
                } else if generation_expr.is_some() {
                    warnings.push(format!(
                        "column '{table_name}.{col_name}': expression-based GENERATED column treated as a regular column (not auto-increment)"
                    ));
                }
            }
            ColumnOption::DialectSpecific(tokens) => {
                let upper: String = tokens
                    .iter()
                    .map(|t| t.to_string().to_ascii_uppercase())
                    .collect::<Vec<_>>()
                    .join(" ");
                if (upper.contains("AUTO_INCREMENT") || upper.contains("AUTOINCREMENT"))
                    && matches!(ty, FieldType::Integer)
                {
                    constraints.auto_increment = true;
                    constraints.unique = true;
                    nullable = false;
                }
            }
            ColumnOption::Check(expr) => {
                col_checks.push(expr.clone());
            }
            ColumnOption::ForeignKey {
                foreign_table,
                referred_columns,
                ..
            } => {
                let to_table_raw = normalize_object_name(foreign_table)?;
                let to_cols = referred_columns.iter().map(|i| i.value.clone()).collect();
                pending_fks.push(PendingFk {
                    from_table_key: table_name.to_string(),
                    from_cols: vec![col_name.clone()],
                    to_table_raw,
                    to_cols,
                });
            }
            _ => {}
        }
    }

    let name_semantic = infer_semantic_from_name(col_name);
    let semantic = match &ty {
        FieldType::Uuid => Some(SemanticKind::Uuid),
        FieldType::Date => Some(SemanticKind::Date),
        FieldType::DateTime => Some(SemanticKind::DateTime),
        FieldType::String => {
            if constraints.pattern.is_some() {
                None
            } else {
                name_semantic
            }
        }
        FieldType::Integer => {
            if matches!(name_semantic, Some(SemanticKind::Identifier)) {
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
        nullable,
        semantic,
        pii_class,
        constraints,
        default_value,
    })
}

fn map_sql_data_type(
    table_name: &str,
    col_name: &str,
    data_type: &DataType,
    custom_enums: &HashMap<String, Vec<Value>>,
    warnings: &mut Vec<String>,
) -> Result<(FieldType, Constraints, bool)> {
    let mut c = Constraints::default();
    let pointer = format!("/tables/{table_name}/{col_name}");

    match data_type {
        DataType::TinyInt(_) => {
            c.min_int = Some(i64::from(i8::MIN));
            c.max_int = Some(i64::from(i8::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::UnsignedTinyInt(_) => {
            c.min_int = Some(0);
            c.max_int = Some(i64::from(u8::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::SmallInt(_) | DataType::Int2(_) => {
            c.min_int = Some(i64::from(i16::MIN));
            c.max_int = Some(i64::from(i16::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::UnsignedSmallInt(_) | DataType::UnsignedInt2(_) => {
            c.min_int = Some(0);
            c.max_int = Some(i64::from(u16::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::MediumInt(_) => {
            c.min_int = Some(-8_388_608);
            c.max_int = Some(8_388_607);
            Ok((FieldType::Integer, c, true))
        }
        DataType::UnsignedMediumInt(_) => {
            c.min_int = Some(0);
            c.max_int = Some(16_777_215);
            Ok((FieldType::Integer, c, true))
        }
        DataType::Int(_) | DataType::Integer(_) | DataType::Int4(_) => {
            c.min_int = Some(i64::from(i32::MIN));
            c.max_int = Some(i64::from(i32::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::UnsignedInt(_) | DataType::UnsignedInteger(_) | DataType::UnsignedInt4(_) => {
            c.min_int = Some(0);
            c.max_int = Some(i64::from(u32::MAX));
            Ok((FieldType::Integer, c, true))
        }
        DataType::BigInt(_) | DataType::Int8(_) => Ok((FieldType::Integer, c, true)),
        DataType::UnsignedBigInt(_) | DataType::UnsignedInt8(_) => {
            c.min_int = Some(0);
            c.max_int = Some(i64::MAX);
            warnings.push(format!(
                "column '{table_name}.{col_name}': UNSIGNED BIGINT clamped to [0, {}] (signed 64-bit IR bound)",
                i64::MAX
            ));
            Ok((FieldType::Integer, c, true))
        }
        DataType::Float(_)
        | DataType::Float4
        | DataType::Float8
        | DataType::Real
        | DataType::Double
        | DataType::DoublePrecision => Ok((FieldType::Float, c, true)),
        DataType::Decimal(info) | DataType::Numeric(info) | DataType::Dec(info) => {
            let (precision, scale) = extract_decimal_precision_scale(info);
            let int_digits = precision.saturating_sub(scale);
            let raw_max = if int_digits >= 12 {
                1e12_f64
            } else {
                let pow_int = 10_f64.powi(i32::from(int_digits));
                let step = 10_f64.powi(-i32::from(scale));
                (pow_int - step).max(0.0)
            };
            c.min_float = Some(-raw_max);
            c.max_float = Some(raw_max);
            c.decimal_scale = Some(scale);
            Ok((FieldType::Float, c, true))
        }
        DataType::Boolean | DataType::Bool => Ok((FieldType::Bool, c, true)),
        DataType::Varchar(len)
        | DataType::CharVarying(len)
        | DataType::CharacterVarying(len)
        | DataType::Nvarchar(len)
        | DataType::Char(len)
        | DataType::Character(len) => {
            if let Some(CharacterLength::IntegerLength { length, .. }) = len {
                c.max_len = Some(*length as usize);
            }
            Ok((FieldType::String, c, true))
        }
        DataType::Text
        | DataType::TinyText
        | DataType::MediumText
        | DataType::LongText
        | DataType::Clob(_)
        | DataType::String(_) => Ok((FieldType::String, c, true)),
        DataType::Uuid => Ok((FieldType::Uuid, c, true)),
        DataType::Date => Ok((FieldType::Date, c, true)),
        DataType::Timestamp(_, _) | DataType::Datetime(_) => Ok((FieldType::DateTime, c, true)),
        DataType::Time(_, _) => {
            c.format = Some("time".to_string());
            Ok((FieldType::String, c, true))
        }
        DataType::JSON | DataType::JSONB => {
            Ok((FieldType::Object(ModelSchema::new(col_name)), c, true))
        }
        DataType::Enum(values, _) => {
            let variants: Vec<Value> = values
                .iter()
                .map(|m| match m {
                    EnumMember::Name(s) | EnumMember::NamedValue(s, _) => Value::String(s.clone()),
                })
                .collect();
            if variants.is_empty() {
                return Err(MocksmithError::SchemaParse {
                    pointer,
                    message: "inline ENUM must have at least one value".to_string(),
                });
            }
            Ok((FieldType::Enum(variants), c, true))
        }
        DataType::Custom(obj_name, _) => {
            let raw = normalize_object_name(obj_name)?;
            let lower = raw.to_ascii_lowercase();
            match lower.as_str() {
                "serial" | "serial4" => {
                    c.auto_increment = true;
                    c.unique = true;
                    c.min_int = Some(1);
                    c.max_int = Some(i64::from(i32::MAX));
                    Ok((FieldType::Integer, c, false))
                }
                "smallserial" | "serial2" => {
                    c.auto_increment = true;
                    c.unique = true;
                    c.min_int = Some(1);
                    c.max_int = Some(i64::from(i16::MAX));
                    Ok((FieldType::Integer, c, false))
                }
                "bigserial" | "serial8" => {
                    c.auto_increment = true;
                    c.unique = true;
                    c.min_int = Some(1);
                    c.max_int = Some(i64::MAX);
                    Ok((FieldType::Integer, c, false))
                }
                "timestamptz" => Ok((FieldType::DateTime, c, true)),
                "jsonb" => Ok((FieldType::Object(ModelSchema::new(col_name)), c, true)),
                "tinytext" | "mediumtext" | "longtext" | "citext" => {
                    Ok((FieldType::String, c, true))
                }
                _ => {
                    if let Some(variants) = custom_enums.get(&lower) {
                        Ok((FieldType::Enum(variants.clone()), c, true))
                    } else {
                        Err(MocksmithError::SchemaParse {
                            pointer,
                            message: format!(
                                "unsupported SQL column type '{raw}' on '{table_name}.{col_name}'"
                            ),
                        })
                    }
                }
            }
        }
        other => Err(MocksmithError::SchemaParse {
            pointer,
            message: format!("unsupported SQL column type '{other}' on '{table_name}.{col_name}'"),
        }),
    }
}

fn extract_decimal_precision_scale(info: &ExactNumberInfo) -> (u8, u8) {
    match info {
        ExactNumberInfo::None => (10, 2),
        ExactNumberInfo::Precision(p) => ((*p).min(38) as u8, 0),
        ExactNumberInfo::PrecisionAndScale(p, s) => {
            let prec = (*p).min(38) as u8;
            let scale = (*s).min(u64::from(prec)) as u8;
            (prec, scale)
        }
    }
}

fn apply_table_constraint(
    table_name: &str,
    constraint: &TableConstraint,
    model: &mut ModelSchema,
    table_cols: &HashMap<String, String>,
    pending_fks: &mut Vec<PendingFk>,
    warnings: &mut Vec<String>,
) -> Result<()> {
    match constraint {
        TableConstraint::PrimaryKey { columns, .. } => {
            let mut pk_cols = Vec::with_capacity(columns.len());
            for ident in columns {
                let resolved = resolve_col_name(table_name, &ident.value, table_cols)?;
                if let Some(field) = model.fields.get_mut(&resolved) {
                    field.nullable = false;
                }
                pk_cols.push(resolved);
            }
            if pk_cols.len() == 1 {
                if let Some(field) = model.fields.get_mut(&pk_cols[0]) {
                    field.constraints.unique = true;
                }
            }
            model.primary_key = pk_cols;
        }
        TableConstraint::Unique { columns, .. } => {
            let mut cols = Vec::with_capacity(columns.len());
            for ident in columns {
                cols.push(resolve_col_name(table_name, &ident.value, table_cols)?);
            }
            if cols.len() == 1 {
                if let Some(field) = model.fields.get_mut(&cols[0]) {
                    field.constraints.unique = true;
                }
            } else if cols.len() > 1 {
                model.unique_constraints.push(cols);
            }
        }
        TableConstraint::ForeignKey {
            columns,
            foreign_table,
            referred_columns,
            ..
        } => {
            let from_cols = columns.iter().map(|i| i.value.clone()).collect();
            let to_table_raw = normalize_object_name(foreign_table)?;
            let to_cols = referred_columns.iter().map(|i| i.value.clone()).collect();
            pending_fks.push(PendingFk {
                from_table_key: table_name.to_string(),
                from_cols,
                to_table_raw,
                to_cols,
            });
        }
        TableConstraint::Check { expr, .. } => {
            apply_check_expr(table_name, expr, model, table_cols, warnings);
        }
        _ => {}
    }
    Ok(())
}

fn apply_check_expr(
    table_name: &str,
    expr: &Expr,
    model: &mut ModelSchema,
    table_cols: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) {
    match expr {
        Expr::Nested(inner) => apply_check_expr(table_name, inner, model, table_cols, warnings),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            apply_check_expr(table_name, left, model, table_cols, warnings);
            apply_check_expr(table_name, right, model, table_cols, warnings);
        }
        Expr::Between {
            expr: target,
            negated: false,
            low,
            high,
        } => {
            if let (Some(col), Some(lo), Some(hi)) = (
                expr_column_name(target, table_cols),
                expr_to_number(low),
                expr_to_number(high),
            ) {
                if let Some(field) = model.fields.get_mut(&col) {
                    if matches!(field.ty, FieldType::Integer | FieldType::Float) {
                        tighten_min(&field.ty, &mut field.constraints, lo, false);
                        tighten_max(&field.ty, &mut field.constraints, hi, false);
                        return;
                    }
                    warnings.push(format!(
                        "table '{table_name}': skipped numeric CHECK BETWEEN on non-numeric column '{col}'"
                    ));
                    return;
                }
            }
            warnings.push(format!(
                "table '{table_name}': skipped unsupported CHECK expression"
            ));
        }
        Expr::InList {
            expr: target,
            list,
            negated: false,
        } => {
            if let Some(col) = expr_column_name(target, table_cols) {
                let literals: Option<Vec<Value>> =
                    list.iter().map(sql_expr_to_json_literal).collect();
                if let Some(vals) = literals {
                    if !vals.is_empty() {
                        if let Some(field) = model.fields.get_mut(&col) {
                            let had_bounds = field.constraints.min_int.is_some()
                                || field.constraints.max_int.is_some()
                                || field.constraints.min_float.is_some()
                                || field.constraints.max_float.is_some()
                                || field.constraints.pattern.is_some();
                            if had_bounds {
                                warnings.push(format!(
                                    "table '{table_name}': CHECK IN on column '{col}' overrides earlier numeric/pattern bounds"
                                ));
                            }
                            field.ty = FieldType::Enum(vals);
                            field.semantic = None;
                            field.pii_class = PiiClass::None;
                            if let Some(def) = &field.default_value {
                                if !crate::validate::validate_field(def, field, "/").is_empty() {
                                    warnings.push(format!(
                                        "table '{table_name}': DEFAULT on column '{col}' is not in CHECK IN set; clearing default"
                                    ));
                                    field.default_value = None;
                                }
                            }
                            return;
                        }
                    }
                }
            }
            warnings.push(format!(
                "table '{table_name}': skipped unsupported CHECK IN expression"
            ));
        }
        Expr::BinaryOp { left, op, right } => {
            match apply_comparison_check(left, op, right, model, table_cols) {
                CheckApplyOutcome::Applied => return,
                CheckApplyOutcome::NonNumericColumn(col) => {
                    warnings.push(format!(
                        "table '{table_name}': skipped numeric CHECK comparison on non-numeric column '{col}'"
                    ));
                    return;
                }
                CheckApplyOutcome::Unsupported => {}
            }
            warnings.push(format!(
                "table '{table_name}': skipped unsupported CHECK expression"
            ));
        }
        _ => {
            warnings.push(format!(
                "table '{table_name}': skipped unsupported CHECK expression"
            ));
        }
    }
}

enum CheckApplyOutcome {
    Applied,
    NonNumericColumn(String),
    Unsupported,
}

fn apply_comparison_check(
    left: &Expr,
    op: &BinaryOperator,
    right: &Expr,
    model: &mut ModelSchema,
    table_cols: &HashMap<String, String>,
) -> CheckApplyOutcome {
    let normalized = if let (Some(col), Some(num)) =
        (expr_column_name(left, table_cols), expr_to_number(right))
    {
        Some((col, op.clone(), num))
    } else if let (Some(num), Some(col)) =
        (expr_to_number(left), expr_column_name(right, table_cols))
    {
        let flipped = match op {
            BinaryOperator::Gt => BinaryOperator::Lt,
            BinaryOperator::GtEq => BinaryOperator::LtEq,
            BinaryOperator::Lt => BinaryOperator::Gt,
            BinaryOperator::LtEq => BinaryOperator::GtEq,
            _ => return CheckApplyOutcome::Unsupported,
        };
        Some((col, flipped, num))
    } else {
        None
    };

    let Some((col, op, num)) = normalized else {
        return CheckApplyOutcome::Unsupported;
    };
    let Some(field) = model.fields.get_mut(&col) else {
        return CheckApplyOutcome::Unsupported;
    };
    if !matches!(field.ty, FieldType::Integer | FieldType::Float) {
        return CheckApplyOutcome::NonNumericColumn(col);
    }

    match op {
        BinaryOperator::GtEq => {
            tighten_min(&field.ty, &mut field.constraints, num, false);
            CheckApplyOutcome::Applied
        }
        BinaryOperator::Gt => {
            tighten_min(&field.ty, &mut field.constraints, num, true);
            CheckApplyOutcome::Applied
        }
        BinaryOperator::LtEq => {
            tighten_max(&field.ty, &mut field.constraints, num, false);
            CheckApplyOutcome::Applied
        }
        BinaryOperator::Lt => {
            tighten_max(&field.ty, &mut field.constraints, num, true);
            CheckApplyOutcome::Applied
        }
        _ => CheckApplyOutcome::Unsupported,
    }
}

#[derive(Debug, Clone, Copy)]
enum NumericBound {
    Int(i64),
    Float(f64),
}

fn tighten_min(ty: &FieldType, c: &mut Constraints, bound: NumericBound, exclusive: bool) {
    match (ty, bound) {
        (FieldType::Integer, NumericBound::Int(i)) => {
            if exclusive {
                c.exclusive_min_int = Some(c.exclusive_min_int.map_or(i, |prev| prev.max(i)));
            } else {
                c.min_int = Some(c.min_int.map_or(i, |prev| prev.max(i)));
            }
        }
        (FieldType::Integer, NumericBound::Float(f)) => {
            let i = f.ceil() as i64;
            if exclusive && (f.fract()).abs() < f64::EPSILON {
                c.exclusive_min_int = Some(c.exclusive_min_int.map_or(i, |prev| prev.max(i)));
            } else {
                c.min_int = Some(c.min_int.map_or(i, |prev| prev.max(i)));
            }
        }
        (FieldType::Float, NumericBound::Int(i)) => {
            let f = i as f64;
            if exclusive {
                c.exclusive_min_float = Some(c.exclusive_min_float.map_or(f, |p| p.max(f)));
            } else {
                c.min_float = Some(c.min_float.map_or(f, |p| p.max(f)));
            }
        }
        (FieldType::Float, NumericBound::Float(f)) => {
            if exclusive {
                c.exclusive_min_float = Some(c.exclusive_min_float.map_or(f, |p| p.max(f)));
            } else {
                c.min_float = Some(c.min_float.map_or(f, |p| p.max(f)));
            }
        }
        _ => {}
    }
}

fn tighten_max(ty: &FieldType, c: &mut Constraints, bound: NumericBound, exclusive: bool) {
    match (ty, bound) {
        (FieldType::Integer, NumericBound::Int(i)) => {
            if exclusive {
                c.exclusive_max_int = Some(c.exclusive_max_int.map_or(i, |prev| prev.min(i)));
            } else {
                c.max_int = Some(c.max_int.map_or(i, |prev| prev.min(i)));
            }
        }
        (FieldType::Integer, NumericBound::Float(f)) => {
            let i = f.floor() as i64;
            if exclusive && (f.fract()).abs() < f64::EPSILON {
                c.exclusive_max_int = Some(c.exclusive_max_int.map_or(i, |prev| prev.min(i)));
            } else {
                c.max_int = Some(c.max_int.map_or(i, |prev| prev.min(i)));
            }
        }
        (FieldType::Float, NumericBound::Int(i)) => {
            let f = i as f64;
            if exclusive {
                c.exclusive_max_float = Some(c.exclusive_max_float.map_or(f, |p| p.min(f)));
            } else {
                c.max_float = Some(c.max_float.map_or(f, |p| p.min(f)));
            }
        }
        (FieldType::Float, NumericBound::Float(f)) => {
            if exclusive {
                c.exclusive_max_float = Some(c.exclusive_max_float.map_or(f, |p| p.min(f)));
            } else {
                c.max_float = Some(c.max_float.map_or(f, |p| p.min(f)));
            }
        }
        _ => {}
    }
}

fn expr_column_name(expr: &Expr, table_cols: &HashMap<String, String>) -> Option<String> {
    match expr {
        Expr::Identifier(ident) => table_cols.get(&ident.value.to_ascii_lowercase()).cloned(),
        Expr::CompoundIdentifier(parts) => parts
            .last()
            .and_then(|ident| table_cols.get(&ident.value.to_ascii_lowercase()).cloned()),
        _ => None,
    }
}

fn expr_to_number(expr: &Expr) -> Option<NumericBound> {
    match expr {
        Expr::Value(SqlValue::Number(s, _)) => {
            if let Ok(i) = s.parse::<i64>() {
                Some(NumericBound::Int(i))
            } else {
                s.parse::<f64>().ok().map(NumericBound::Float)
            }
        }
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => match expr_to_number(inner)? {
            NumericBound::Int(i) => i.checked_neg().map(NumericBound::Int),
            NumericBound::Float(f) => Some(NumericBound::Float(-f)),
        },
        Expr::UnaryOp {
            op: UnaryOperator::Plus,
            expr: inner,
        } => expr_to_number(inner),
        _ => None,
    }
}

fn sql_expr_to_json_literal(expr: &Expr) -> Option<Value> {
    match expr {
        Expr::Value(SqlValue::Number(s, _)) => {
            if let Ok(i) = s.parse::<i64>() {
                Some(Value::Number(Number::from(i)))
            } else {
                s.parse::<f64>()
                    .ok()
                    .and_then(Number::from_f64)
                    .map(Value::Number)
            }
        }
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => match expr_to_number(inner)? {
            NumericBound::Int(i) => i.checked_neg().map(|n| Value::Number(Number::from(n))),
            NumericBound::Float(f) => Number::from_f64(-f).map(Value::Number),
        },
        Expr::Value(SqlValue::SingleQuotedString(s) | SqlValue::DoubleQuotedString(s)) => {
            Some(Value::String(s.clone()))
        }
        Expr::Value(SqlValue::Boolean(b)) => Some(Value::Bool(*b)),
        Expr::Value(SqlValue::Null) => Some(Value::Null),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_postgres_ddl_with_enums_serial_fks_and_alter_table() {
        let ddl = r#"
            CREATE TYPE order_status AS ENUM ('pending', 'paid', 'cancelled');

            CREATE TABLE orders (
                id BIGSERIAL PRIMARY KEY,
                user_id INTEGER NOT NULL,
                status order_status NOT NULL DEFAULT 'pending',
                total NUMERIC(10, 2) NOT NULL CHECK (total >= 0 AND total <= 99999),
                metadata JSONB,
                created_at TIMESTAMPTZ NOT NULL
            );

            CREATE TABLE users (
                id SERIAL PRIMARY KEY,
                email VARCHAR(120) NOT NULL UNIQUE,
                age INTEGER CHECK (age BETWEEN 18 AND 120),
                manager_id INTEGER REFERENCES users(id)
            );

            ALTER TABLE orders
                ADD CONSTRAINT fk_orders_user FOREIGN KEY (user_id) REFERENCES users(id);

            CREATE INDEX idx_orders_user_id ON orders(user_id);
        "#;

        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Postgres).expect("valid postgres ddl");
        assert!(parsed.warnings.is_empty());
        assert_eq!(parsed.graph.models.len(), 2);

        let order = parsed.graph.topological_order().unwrap();
        assert_eq!(order, vec!["users", "orders"]);

        let users = &parsed.graph.models["users"];
        assert!(users.fields["id"].constraints.auto_increment);
        assert_eq!(users.fields["email"].constraints.max_len, Some(120));
        assert!(users.fields["email"].constraints.unique);
        assert_eq!(users.fields["age"].constraints.min_int, Some(18));
        assert_eq!(users.fields["age"].constraints.max_int, Some(120));
        assert!(users.fields["manager_id"].nullable);

        let orders = &parsed.graph.models["orders"];
        assert!(matches!(orders.fields["status"].ty, FieldType::Enum(_)));
        assert_eq!(
            orders.fields["status"].default_value,
            Some(Value::String("pending".into()))
        );
        assert_eq!(orders.fields["total"].constraints.decimal_scale, Some(2));
        assert_eq!(orders.fields["total"].constraints.min_float, Some(0.0));
        assert_eq!(orders.fields["total"].constraints.max_float, Some(99999.0));
    }

    #[test]
    fn parses_mysql_unsigned_bigint_with_warning_and_inline_enum() {
        let ddl = r#"
            CREATE TABLE `accounts` (
                `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
                `tier` ENUM('free', 'pro') NOT NULL,
                `balance` DECIMAL(8, 3) NOT NULL,
                PRIMARY KEY (`id`)
            );
        "#;
        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Mysql).expect("valid mysql ddl");
        assert_eq!(parsed.warnings.len(), 1);
        assert!(parsed.warnings[0].contains("UNSIGNED BIGINT"));

        let acc = &parsed.graph.models["accounts"];
        assert!(acc.fields["id"].constraints.auto_increment);
        assert_eq!(acc.fields["id"].constraints.min_int, Some(0));
        assert_eq!(acc.fields["id"].constraints.max_int, Some(i64::MAX));
        assert_eq!(acc.fields["balance"].constraints.decimal_scale, Some(3));
        assert!(matches!(acc.fields["tier"].ty, FieldType::Enum(_)));
    }

    #[test]
    fn parses_composite_pk_unique_and_fk_and_warns_on_complex_check() {
        let ddl = r#"
            CREATE TABLE tenants_users (
                tenant_id INT NOT NULL,
                user_id INT NOT NULL,
                start_day INT NOT NULL,
                end_day INT NOT NULL,
                PRIMARY KEY (tenant_id, user_id),
                CHECK (end_day >= start_day)
            );
            CREATE TABLE audit_logs (
                id INT PRIMARY KEY,
                tenant_id INT NOT NULL,
                user_id INT NOT NULL,
                code VARCHAR(16) NOT NULL,
                UNIQUE (tenant_id, code),
                FOREIGN KEY (tenant_id, user_id) REFERENCES tenants_users(tenant_id, user_id)
            );
        "#;
        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Generic).expect("valid composite ddl");
        assert_eq!(parsed.warnings.len(), 1);
        assert_eq!(
            parsed.graph.models["tenants_users"].primary_key,
            vec!["tenant_id", "user_id"]
        );
        assert!(
            !parsed.graph.models["tenants_users"].fields["tenant_id"]
                .constraints
                .unique
        );
        assert_eq!(
            parsed.graph.models["audit_logs"].unique_constraints,
            vec![vec!["tenant_id".to_string(), "code".to_string()]]
        );
        assert_eq!(parsed.graph.relations.len(), 1);
        assert_eq!(
            parsed.graph.relations[0].from_fields,
            vec!["tenant_id", "user_id"]
        );
    }

    #[test]
    fn rejects_cycles_unsupported_types_case_collisions_and_unknown_fk_targets() {
        let cyclic = r#"
            CREATE TABLE a (id INT PRIMARY KEY, b_id INT REFERENCES b(id));
            CREATE TABLE b (id INT PRIMARY KEY, a_id INT REFERENCES a(id));
        "#;
        let err = parse_sql_ddl_str(cyclic, SqlDialect::Generic).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        let unsupported = r#"
            CREATE TABLE files (id INT PRIMARY KEY, raw BYTEA NOT NULL);
        "#;
        let err = parse_sql_ddl_str(unsupported, SqlDialect::Postgres).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        let case_clash = r#"
            CREATE TABLE "Users" (id INT PRIMARY KEY);
            CREATE TABLE users (id INT PRIMARY KEY);
        "#;
        let err = parse_sql_ddl_str(case_clash, SqlDialect::Postgres).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        let bad_fk = r#"
            CREATE TABLE child (id INT PRIMARY KEY, parent_id INT REFERENCES missing(id));
        "#;
        let err = parse_sql_ddl_str(bad_fk, SqlDialect::Generic).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));

        // Literal dot inside a single quoted identifier segment fails closed
        let dotted = r#"CREATE TABLE "my.table" (id INT PRIMARY KEY);"#;
        let err = parse_sql_ddl_str(dotted, SqlDialect::Postgres).unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));
    }

    #[test]
    fn computed_generated_column_is_not_auto_increment_and_check_bounds_are_type_scoped() {
        let ddl = r#"
            CREATE TABLE line_items (
                id INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                qty INT NOT NULL CHECK (qty >= 1 AND qty <= 100),
                total INT GENERATED ALWAYS AS (qty * 10) STORED,
                status VARCHAR(16) NOT NULL DEFAULT 'invalid' CHECK (status IN ('open', 'closed')),
                run_at TIME NOT NULL
            );
        "#;
        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Postgres).expect("valid ddl");
        let tbl = &parsed.graph.models["line_items"];
        assert!(tbl.fields["id"].constraints.auto_increment);
        assert!(!tbl.fields["total"].constraints.auto_increment);
        // Integer CHECK sets *_int bounds only (not noisy *_float bounds)
        assert_eq!(tbl.fields["qty"].constraints.min_int, Some(1));
        assert_eq!(tbl.fields["qty"].constraints.min_float, None);
        // Invalid DEFAULT cleared after CHECK IN
        assert_eq!(tbl.fields["status"].default_value, None);
        assert_eq!(
            tbl.fields["run_at"].constraints.format.as_deref(),
            Some("time")
        );
        assert!(parsed.warnings.len() >= 2);
        // Validate strict TIME range (00:00:00-23:59:59)
        let bad_time = serde_json::json!({
            "id": 1, "qty": 2, "total": 20, "status": "open", "run_at": "99:99:99"
        });
        assert!(!crate::validate::validate_record(&bad_time, &parsed.graph, 0).is_empty());
        let ok_time = serde_json::json!({
            "id": 1, "qty": 2, "total": 20, "status": "open", "run_at": "23:59:59"
        });
        assert!(crate::validate::validate_record(&ok_time, &parsed.graph, 0).is_empty());
    }
}
