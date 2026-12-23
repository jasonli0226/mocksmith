use std::fmt;
use std::sync::Arc;

use indexmap::IndexMap;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use crate::error::{MocksmithError, Result};

/// Top-level purely structural schema graph.
///
/// Empirical dataset statistics (such as `null_ratio` or cardinality) live
/// separately in [`crate::stats::DatasetStats`] so schema identity stays clean.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SchemaGraph {
    pub root_model: String,
    pub models: IndexMap<String, ModelSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<Relation>,
}

impl SchemaGraph {
    pub fn single_model(model: ModelSchema) -> Self {
        let root_model = model.name.clone();
        let mut models = IndexMap::new();
        models.insert(root_model.clone(), model);
        Self {
            root_model,
            models,
            relations: Vec::new(),
        }
    }

    pub fn root(&self) -> Result<&ModelSchema> {
        self.models
            .get(&self.root_model)
            .ok_or_else(|| MocksmithError::SchemaParse {
                pointer: "/".to_string(),
                message: format!("root model '{}' not found in schema graph", self.root_model),
            })
    }
}

/// Structural definition of a record/object/table model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSchema {
    pub name: String,
    pub fields: IndexMap<String, FieldSchema>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub primary_key: Vec<String>,
    #[serde(default = "default_true")]
    pub additional_properties: bool,
}

fn default_true() -> bool {
    true
}

impl ModelSchema {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            fields: IndexMap::new(),
            required: Vec::new(),
            primary_key: Vec::new(),
            additional_properties: true,
        }
    }

    pub fn is_required(&self, field_name: &str) -> bool {
        self.required.iter().any(|r| r == field_name)
    }
}

/// Foreign-key relation between two models (used in Phase 3 relational generation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    pub from_model: String,
    pub from_field: String,
    pub to_model: String,
    pub to_field: String,
}

/// Purely structural field specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldSchema {
    pub ty: FieldType,
    #[serde(default)]
    pub nullable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic: Option<SemanticKind>,
    #[serde(default)]
    pub pii_class: PiiClass,
    #[serde(default)]
    pub constraints: Constraints,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_value: Option<Value>,
}

impl FieldSchema {
    pub fn new(ty: FieldType) -> Self {
        Self {
            ty,
            nullable: false,
            semantic: None,
            pii_class: PiiClass::None,
            constraints: Constraints::default(),
            default_value: None,
        }
    }
}

/// Structural field types. Explicitly distinguishes `OneOf` (exact match) from `AnyOf`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum FieldType {
    Null,
    Bool,
    Integer,
    Float,
    String,
    Date,
    DateTime,
    Uuid,
    Enum(Vec<Value>),
    Const(Value),
    Array(Box<FieldSchema>),
    Object(ModelSchema),
    OneOf(Vec<FieldSchema>),
    AnyOf(Vec<FieldSchema>),
}

impl FieldType {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool => "boolean",
            Self::Integer => "integer",
            Self::Float => "number",
            Self::String => "string",
            Self::Date => "date",
            Self::DateTime => "date-time",
            Self::Uuid => "uuid",
            Self::Enum(_) => "enum",
            Self::Const(_) => "const",
            Self::Array(_) => "array",
            Self::Object(_) => "object",
            Self::OneOf(_) => "oneOf",
            Self::AnyOf(_) => "anyOf",
        }
    }
}

/// Semantic meaning used by realistic generators and PII detectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemanticKind {
    Email,
    FullName,
    FirstName,
    LastName,
    Username,
    Phone,
    Uuid,
    IpV4,
    IpV6,
    Url,
    Hostname,
    Company,
    City,
    Country,
    PostalCode,
    StreetAddress,
    Date,
    DateTime,
    CreditCard,
    Ssn,
    SecretToken,
    Currency,
    Identifier,
}

impl SemanticKind {
    pub fn default_pii_class(self) -> PiiClass {
        match self {
            Self::Email
            | Self::FullName
            | Self::FirstName
            | Self::LastName
            | Self::Username
            | Self::Phone
            | Self::StreetAddress
            | Self::IpV4
            | Self::IpV6
            | Self::Identifier
            | Self::Uuid => PiiClass::DirectIdentifier,
            Self::City | Self::Country | Self::PostalCode | Self::Company => {
                PiiClass::QuasiIdentifier
            }
            Self::CreditCard | Self::Ssn | Self::SecretToken => PiiClass::Sensitive,
            Self::Url | Self::Hostname | Self::Date | Self::DateTime | Self::Currency => {
                PiiClass::None
            }
        }
    }

    pub fn is_pii(self) -> bool {
        !matches!(self.default_pii_class(), PiiClass::None)
    }

    /// Stable snake_case name matching JSON serialization (for human & machine output).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Email => "email",
            Self::FullName => "full_name",
            Self::FirstName => "first_name",
            Self::LastName => "last_name",
            Self::Username => "username",
            Self::Phone => "phone",
            Self::Uuid => "uuid",
            Self::IpV4 => "ip_v4",
            Self::IpV6 => "ip_v6",
            Self::Url => "url",
            Self::Hostname => "hostname",
            Self::Company => "company",
            Self::City => "city",
            Self::Country => "country",
            Self::PostalCode => "postal_code",
            Self::StreetAddress => "street_address",
            Self::Date => "date",
            Self::DateTime => "date_time",
            Self::CreditCard => "credit_card",
            Self::Ssn => "ssn",
            Self::SecretToken => "secret_token",
            Self::Currency => "currency",
            Self::Identifier => "identifier",
        }
    }
}

/// Privacy classification of a field.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiClass {
    #[default]
    None,
    DirectIdentifier,
    QuasiIdentifier,
    Sensitive,
}

/// Precompiled regex cached inside [`Constraints`] to avoid per-row recompilation.
#[derive(Clone)]
pub struct CompiledPattern {
    source: String,
    regex: Arc<Regex>,
}

impl CompiledPattern {
    pub fn compile(source: impl Into<String>, pointer: &str) -> Result<Self> {
        let source = source.into();
        let regex = Regex::new(&source).map_err(|err| MocksmithError::InvalidRegex {
            pointer: pointer.to_string(),
            message: err.to_string(),
        })?;
        Ok(Self {
            source,
            regex: Arc::new(regex),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.source
    }

    pub fn regex(&self) -> &Regex {
        &self.regex
    }

    pub fn is_match(&self, input: &str) -> bool {
        self.regex.is_match(input)
    }
}

impl fmt::Debug for CompiledPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("CompiledPattern")
            .field(&self.source)
            .finish()
    }
}

impl PartialEq for CompiledPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source == other.source
    }
}

impl Serialize for CompiledPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for CompiledPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let source = String::deserialize(deserializer)?;
        let regex = Regex::new(&source).map_err(serde::de::Error::custom)?;
        Ok(Self {
            source,
            regex: Arc::new(regex),
        })
    }
}

/// Validation & generation constraints on a field.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Constraints {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_int: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_int: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_min_int: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_max_int: Option<i64>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_float: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_float: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_min_float: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_max_float: Option<f64>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiple_of: Option<f64>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_len: Option<usize>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_items: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_items: Option<usize>,
    #[serde(default)]
    pub unique_items: bool,

    #[serde(default)]
    pub unique: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<CompiledPattern>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

impl Constraints {
    /// Effective inclusive integer bounds `[low, high]`.
    pub fn effective_int_bounds(&self) -> (i64, i64) {
        let low = match (self.min_int, self.exclusive_min_int) {
            (Some(a), Some(b)) => a.max(b.saturating_add(1)),
            (Some(a), None) => a,
            (None, Some(b)) => b.saturating_add(1),
            (None, None) => 0,
        };
        let high = match (self.max_int, self.exclusive_max_int) {
            (Some(a), Some(b)) => a.min(b.saturating_sub(1)),
            (Some(a), None) => a,
            (None, Some(b)) => b.saturating_sub(1),
            (None, None) => low.saturating_add(10_000),
        };
        if low <= high { (low, high) } else { (low, low) }
    }

    /// Effective float bounds `(low, high)` honoring inclusive/exclusive bounds.
    pub fn effective_float_bounds(&self) -> (f64, f64) {
        let low = match (self.min_float, self.exclusive_min_float) {
            (Some(a), Some(b)) => a.max(b + 1e-6),
            (Some(a), None) => a,
            (None, Some(b)) => b + 1e-6,
            (None, None) => 0.0,
        };
        let high = match (self.max_float, self.exclusive_max_float) {
            (Some(a), Some(b)) => a.min(b - 1e-6),
            (Some(a), None) => a,
            (None, Some(b)) => b - 1e-6,
            (None, None) => low + 1_000.0,
        };
        if low <= high { (low, high) } else { (low, low) }
    }
}
