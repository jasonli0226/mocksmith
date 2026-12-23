use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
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

    pub fn is_multi_model(&self) -> bool {
        self.models.len() > 1
    }

    /// Return all model names in deterministic topological order (parents before children).
    ///
    /// Self-referential relations (`from_model == to_model`) are allowed and excluded from
    /// ordering edges. Ties break strictly by declaration order in `self.models`.
    /// Multi-table cycles fail with [`MocksmithError::SchemaParse`].
    pub fn topological_order(&self) -> Result<Vec<String>> {
        let model_names: Vec<String> = self.models.keys().cloned().collect();
        let index_of: HashMap<&str, usize> = model_names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), i))
            .collect();

        let n = model_names.len();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut in_degree = vec![0usize; n];
        let mut seen_edges: HashSet<(usize, usize)> = HashSet::new();

        for rel in &self.relations {
            let Some(&from_idx) = index_of.get(rel.from_model.as_str()) else {
                return Err(MocksmithError::SchemaParse {
                    pointer: "/relations".to_string(),
                    message: format!(
                        "relation references unknown child table '{}'",
                        rel.from_model
                    ),
                });
            };
            let Some(&to_idx) = index_of.get(rel.to_model.as_str()) else {
                return Err(MocksmithError::SchemaParse {
                    pointer: "/relations".to_string(),
                    message: format!(
                        "relation references unknown parent table '{}'",
                        rel.to_model
                    ),
                });
            };
            if from_idx == to_idx {
                continue;
            }
            // Edge direction: parent (to_idx) -> child (from_idx)
            if seen_edges.insert((to_idx, from_idx)) {
                adj[to_idx].push(from_idx);
                in_degree[from_idx] += 1;
            }
        }

        for neighbors in &mut adj {
            neighbors.sort_unstable();
        }

        let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
        for (idx, &deg) in in_degree.iter().enumerate() {
            if deg == 0 {
                ready.push(Reverse(idx));
            }
        }

        let mut order = Vec::with_capacity(n);
        while let Some(Reverse(u)) = ready.pop() {
            order.push(model_names[u].clone());
            for &v in &adj[u] {
                in_degree[v] -= 1;
                if in_degree[v] == 0 {
                    ready.push(Reverse(v));
                }
            }
        }

        if order.len() < n {
            let cycle = find_cycle_path(&model_names, &adj, &in_degree);
            return Err(MocksmithError::SchemaParse {
                pointer: "/relations".to_string(),
                message: format!("cyclic foreign-key dependency detected: {cycle}"),
            });
        }

        Ok(order)
    }

    /// Return the topological order restricted to `target` and all of its transitive parent tables.
    pub fn ancestors_and_self(&self, target: &str) -> Result<Vec<String>> {
        if !self.models.contains_key(target) {
            return Err(MocksmithError::InvalidArgument(format!(
                "table '{target}' not found in schema"
            )));
        }
        let full_order = self.topological_order()?;
        let mut needed: HashSet<&str> = HashSet::new();
        let mut stack = vec![target];
        needed.insert(target);

        while let Some(curr) = stack.pop() {
            for rel in &self.relations {
                if rel.from_model == curr
                    && rel.to_model != curr
                    && needed.insert(rel.to_model.as_str())
                {
                    stack.push(rel.to_model.as_str());
                }
            }
        }

        Ok(full_order
            .into_iter()
            .filter(|name| needed.contains(name.as_str()))
            .collect())
    }
}

fn find_cycle_path(model_names: &[String], adj: &[Vec<usize>], in_degree: &[usize]) -> String {
    // Remaining nodes with in_degree > 0 form at least one directed cycle (parent -> child).
    // Reverse edges so child -> parent reads naturally in error output.
    let n = model_names.len();
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (u, neighbors) in adj.iter().enumerate() {
        if in_degree[u] == 0 {
            continue;
        }
        for &v in neighbors {
            if in_degree[v] > 0 {
                rev[v].push(u);
            }
        }
    }
    for list in &mut rev {
        list.sort_unstable();
    }

    let mut state = vec![0u8; n]; // 0 = unvisited, 1 = visiting, 2 = done
    let mut stack: Vec<usize> = Vec::new();

    fn dfs(
        u: usize,
        rev: &[Vec<usize>],
        state: &mut [u8],
        stack: &mut Vec<usize>,
    ) -> Option<Vec<usize>> {
        state[u] = 1;
        stack.push(u);
        for &v in &rev[u] {
            if state[v] == 1 {
                if let Some(pos) = stack.iter().position(|&x| x == v) {
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(v);
                    return Some(cycle);
                }
            } else if state[v] == 0 {
                if let Some(cycle) = dfs(v, rev, state, stack) {
                    return Some(cycle);
                }
            }
        }
        stack.pop();
        state[u] = 2;
        None
    }

    for start in 0..n {
        if in_degree[start] > 0 && state[start] == 0 {
            if let Some(cycle) = dfs(start, &rev, &mut state, &mut stack) {
                return cycle
                    .into_iter()
                    .map(|idx| model_names[idx].as_str())
                    .collect::<Vec<_>>()
                    .join(" -> ");
            }
        }
    }

    model_names
        .iter()
        .enumerate()
        .filter(|(i, _)| in_degree[*i] > 0)
        .map(|(_, name)| name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unique_constraints: Vec<Vec<String>>,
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
            unique_constraints: Vec::new(),
            additional_properties: true,
        }
    }

    pub fn is_required(&self, field_name: &str) -> bool {
        self.required.iter().any(|r| r == field_name)
    }
}

/// Foreign-key relation between two models (supports single-column and composite FKs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relation {
    pub from_model: String,
    pub from_fields: Vec<String>,
    pub to_model: String,
    pub to_fields: Vec<String>,
}

impl Relation {
    pub fn single(
        from_model: impl Into<String>,
        from_field: impl Into<String>,
        to_model: impl Into<String>,
        to_field: impl Into<String>,
    ) -> Self {
        Self {
            from_model: from_model.into(),
            from_fields: vec![from_field.into()],
            to_model: to_model.into(),
            to_fields: vec![to_field.into()],
        }
    }

    pub fn composite(
        from_model: impl Into<String>,
        from_fields: Vec<String>,
        to_model: impl Into<String>,
        to_fields: Vec<String>,
    ) -> Result<Self> {
        if from_fields.is_empty() || from_fields.len() != to_fields.len() {
            return Err(MocksmithError::SchemaParse {
                pointer: "/relations".to_string(),
                message: format!(
                    "foreign key column arity mismatch: {} child column(s) vs {} parent column(s)",
                    from_fields.len(),
                    to_fields.len()
                ),
            });
        }
        Ok(Self {
            from_model: from_model.into(),
            from_fields,
            to_model: to_model.into(),
            to_fields,
        })
    }

    pub fn is_self_referential(&self) -> bool {
        self.from_model == self.to_model
    }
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

    #[serde(default)]
    pub auto_increment: bool,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimal_scale: Option<u8>,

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topological_order_places_parents_before_children_deterministically() {
        let mut models = IndexMap::new();
        models.insert("order_items".into(), ModelSchema::new("order_items"));
        models.insert("orders".into(), ModelSchema::new("orders"));
        models.insert("users".into(), ModelSchema::new("users"));
        models.insert("products".into(), ModelSchema::new("products"));

        let graph = SchemaGraph {
            root_model: "order_items".into(),
            models,
            relations: vec![
                Relation::single("orders", "user_id", "users", "id"),
                Relation::single("order_items", "order_id", "orders", "id"),
                Relation::single("order_items", "product_id", "products", "id"),
                Relation::single("users", "manager_id", "users", "id"), // self-FK allowed
            ],
        };

        let order = graph.topological_order().expect("acyclic");
        assert_eq!(order, vec!["users", "orders", "products", "order_items"]);

        let anc = graph.ancestors_and_self("orders").expect("ancestors");
        assert_eq!(anc, vec!["users", "orders"]);
    }

    #[test]
    fn topological_order_rejects_multi_table_cycles() {
        let mut models = IndexMap::new();
        models.insert("a".into(), ModelSchema::new("a"));
        models.insert("b".into(), ModelSchema::new("b"));

        let graph = SchemaGraph {
            root_model: "a".into(),
            models,
            relations: vec![
                Relation::single("a", "b_id", "b", "id"),
                Relation::single("b", "a_id", "a", "id"),
            ],
        };

        let err = graph.topological_order().unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));
        assert!(err.to_string().contains("cyclic foreign-key"));
    }

    #[test]
    fn composite_relation_rejects_arity_mismatch() {
        let err = Relation::composite(
            "child",
            vec!["a".into(), "b".into()],
            "parent",
            vec!["x".into()],
        )
        .unwrap_err();
        assert!(matches!(err, MocksmithError::SchemaParse { .. }));
    }
}
