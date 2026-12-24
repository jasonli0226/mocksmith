use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::error::{MocksmithError, Result};
use crate::generator::{
    DistributionMode, MockRng, Profile, SeedSource, auto_increment_value, disambiguate_unique,
    edge_cases, realistic,
};
use crate::ir::{ModelSchema, Relation, SchemaGraph};
use crate::stats::GenerationHints;
use crate::validate::{Violation, validate_model};

const MAX_SAMPLE_VIOLATIONS: usize = 20;

/// Configuration options for streaming or buffered multi-table relational generation.
#[derive(Debug, Clone)]
pub struct RelationalGenerateOptions {
    pub seed_source: SeedSource,
    pub profile: Profile,
    /// Default rows per table (`None` => `10` for `Realistic`/`Minimal`, or `edge_cases::suite_len` per table for `EdgeCases`).
    pub default_rows: Option<usize>,
    /// Per-table row overrides (keys resolved case-insensitively against schema tables).
    pub table_rows: IndexMap<String, usize>,
    /// Total row cap summed across all generated tables (`0` disables cap).
    pub max_total_rows: usize,
    /// Optional single table to emit (ancestors are still generated into key pools only).
    pub target_table: Option<String>,
    /// Run inline schema + PK/UNIQUE + FK referential integrity validation during streaming.
    pub validate: bool,
    /// Optional per-table empirical generation hints (non-FK columns under `Profile::Realistic`).
    pub table_hints: IndexMap<String, GenerationHints>,
    /// Distribution mode controlling whether `table_hints` are applied under `Profile::Realistic`.
    pub distribution: DistributionMode,
}

impl RelationalGenerateOptions {
    pub fn set_table_row(&mut self, table: impl Into<String>, rows: usize) {
        self.table_rows.insert(table.into(), rows);
    }

    pub fn set_table_hints(&mut self, table: impl Into<String>, hints: GenerationHints) {
        self.table_hints.insert(table.into(), hints);
    }
}

impl Default for RelationalGenerateOptions {
    fn default() -> Self {
        Self {
            seed_source: SeedSource::default(),
            profile: Profile::Realistic,
            default_rows: None,
            table_rows: IndexMap::new(),
            max_total_rows: 1_000_000,
            target_table: None,
            validate: false,
            table_hints: IndexMap::new(),
            distribution: DistributionMode::Auto,
        }
    }
}

/// Summary returned after streaming relational generation finishes.
#[derive(Debug, Clone)]
pub struct RelationalRunSummary {
    /// All tables processed (in topological parent-before-child order).
    pub processed_order: Vec<String>,
    /// Tables actually emitted to the callback (equals `processed_order` unless `target_table` was set).
    pub emitted_order: Vec<String>,
    /// Resolved row count per processed table.
    pub rows_per_table: IndexMap<String, usize>,
    /// Total rows emitted to the callback.
    pub total_rows_emitted: usize,
    /// Total validation violations observed (when `options.validate == true`).
    pub violation_count: usize,
    /// Up to 20 sample violations (privacy-safe, never echoing raw values).
    pub sample_violations: Vec<Violation>,
}

/// In-memory multi-table dataset returned by [`generate_relational`].
#[derive(Debug, Clone)]
pub struct GeneratedDataset {
    pub table_order: Vec<String>,
    pub tables: IndexMap<String, Vec<Value>>,
    pub summary: RelationalRunSummary,
}

#[derive(Debug, Default)]
struct KeyPoolEntry {
    tuples: Vec<Vec<Value>>,
    encoded: HashSet<String>,
}

impl KeyPoolEntry {
    fn push(&mut self, tuple: Vec<Value>) {
        if let Ok(key) = serde_json::to_string(&tuple) {
            self.encoded.insert(key);
        }
        self.tuples.push(tuple);
    }

    fn contains(&self, tuple: &[Value]) -> bool {
        serde_json::to_string(tuple)
            .map(|k| self.encoded.contains(&k))
            .unwrap_or(false)
    }
}

type KeyPoolKey = (String, Vec<String>);

/// Resolve a table name case-insensitively against a [`SchemaGraph`].
pub fn resolve_table_name_in_schema(schema: &SchemaGraph, raw: &str) -> Result<String> {
    if schema.models.contains_key(raw) {
        return Ok(raw.to_string());
    }
    let lower = raw.to_ascii_lowercase();
    for key in schema.models.keys() {
        if key.to_ascii_lowercase() == lower {
            return Ok(key.clone());
        }
    }
    let available: Vec<&str> = schema.models.keys().map(String::as_str).collect();
    Err(MocksmithError::InvalidArgument(format!(
        "unknown table '{raw}'; available tables: {}",
        available.join(", ")
    )))
}

/// Stream relational records table-by-table in deterministic topological parent-before-child order.
///
/// Only column tuples actually referenced by downstream (or self) foreign keys are retained in
/// memory across tables; non-referenced columns and finalized rows are dropped as soon as
/// `on_row` returns.
pub fn stream_relational<F>(
    schema: &SchemaGraph,
    options: &RelationalGenerateOptions,
    mut on_row: F,
) -> Result<RelationalRunSummary>
where
    F: FnMut(&str, usize, &Value) -> Result<()>,
{
    // 1. Resolve target table & per-table row overrides upfront (exit 2 on bad args)
    let resolved_target = match &options.target_table {
        Some(t) => Some(resolve_table_name_in_schema(schema, t)?),
        None => None,
    };

    let mut resolved_overrides: HashMap<String, usize> = HashMap::new();
    for (raw_table, &count) in &options.table_rows {
        let canonical = resolve_table_name_in_schema(schema, raw_table)?;
        resolved_overrides.insert(canonical, count);
    }

    let processed_order = match &resolved_target {
        Some(target) => schema.ancestors_and_self(target)?,
        None => schema.topological_order()?,
    };
    let emitted_order = match &resolved_target {
        Some(target) => vec![target.clone()],
        None => processed_order.clone(),
    };

    // 2. Resolve row counts per table and enforce upfront total-row cap & non-null parent check
    let mut rows_per_table: IndexMap<String, usize> = IndexMap::new();
    let mut total_generated_rows: usize = 0;
    for table_name in &processed_order {
        let model = &schema.models[table_name];
        let count = if let Some(&override_n) = resolved_overrides.get(table_name) {
            override_n
        } else {
            match options.default_rows {
                Some(n) => n,
                None if options.profile == Profile::EdgeCases => edge_cases::suite_len(model),
                None => 10,
            }
        };
        total_generated_rows = total_generated_rows.saturating_add(count);
        rows_per_table.insert(table_name.clone(), count);
    }

    if options.max_total_rows > 0 && total_generated_rows > options.max_total_rows {
        return Err(MocksmithError::InvalidArgument(format!(
            "requested {total_generated_rows} total rows across {} table(s) exceeds --max-rows cap ({}); pass a higher --max-rows or --max-rows 0",
            processed_order.len(),
            options.max_total_rows
        )));
    }

    let processed_set: HashSet<&str> = processed_order.iter().map(String::as_str).collect();
    for rel in &schema.relations {
        if rel.is_self_referential() || !processed_set.contains(rel.from_model.as_str()) {
            continue;
        }
        let child_rows = rows_per_table.get(&rel.from_model).copied().unwrap_or(0);
        let parent_rows = rows_per_table.get(&rel.to_model).copied().unwrap_or(0);
        if child_rows > 0 && parent_rows == 0 {
            let child_model = &schema.models[&rel.from_model];
            let has_not_null_fk = rel.from_fields.iter().any(|col| {
                child_model
                    .fields
                    .get(col)
                    .is_some_and(|field| !field.nullable)
            });
            if has_not_null_fk {
                return Err(MocksmithError::InvalidArgument(format!(
                    "table '{}' has {} row(s) with a NOT NULL foreign key referencing '{}', which has 0 rows",
                    rel.from_model, child_rows, rel.to_model
                )));
            }
        }
    }

    // 3. Precompute which (table, to_fields) key tuples must be cached for downstream/self FKs
    let mut tracked_keys_by_table: HashMap<String, Vec<Vec<String>>> = HashMap::new();
    for rel in &schema.relations {
        if !processed_set.contains(rel.from_model.as_str()) {
            continue;
        }
        let entry = tracked_keys_by_table
            .entry(rel.to_model.clone())
            .or_default();
        if !entry.contains(&rel.to_fields) {
            entry.push(rel.to_fields.clone());
        }
    }

    let mut key_pool: HashMap<KeyPoolKey, KeyPoolEntry> = HashMap::new();
    let mut total_rows_emitted = 0usize;
    let mut violation_count = 0usize;
    let mut sample_violations: Vec<Violation> = Vec::new();

    // 4. Generate each table in topological order
    for table_name in &processed_order {
        let model = &schema.models[table_name];
        let row_count = rows_per_table[table_name];
        let emit_this_table = resolved_target
            .as_deref()
            .is_none_or(|target| target == table_name.as_str());

        let table_rels: Vec<&Relation> = schema
            .relations
            .iter()
            .filter(|r| r.from_model == *table_name)
            .collect();

        let table_seed = derive_table_seed(options.seed_source, table_name);
        let mut rng = MockRng::from_source(table_seed);

        let table_hints = if options.distribution != DistributionMode::Uniform {
            options.table_hints.get(table_name)
        } else {
            None
        };
        let mut table_ctx = TableGenContext::new(
            table_name,
            model,
            &table_rels,
            &key_pool,
            table_hints,
            &mut rng,
        );

        let tracked_for_this_table = tracked_keys_by_table
            .get(table_name)
            .cloned()
            .unwrap_or_default();

        for row_idx in 0..row_count {
            let full_map = table_ctx.generate_row(row_idx, options.profile, &key_pool, &mut rng)?;

            // Phase C.1: Record referenced parent key tuples for self & child tables
            for key_cols in &tracked_for_this_table {
                let tuple: Vec<Value> = key_cols
                    .iter()
                    .map(|c| full_map.get(c).cloned().unwrap_or(Value::Null))
                    .collect();
                key_pool
                    .entry((table_name.clone(), key_cols.clone()))
                    .or_default()
                    .push(tuple);
            }

            // Build final emitted object (Profile::Minimal emits required columns only if non-empty)
            let record = if options.profile == Profile::Minimal && !model.required.is_empty() {
                let mut minimal_map = Map::with_capacity(model.required.len());
                for (k, v) in &full_map {
                    if model.is_required(k) {
                        minimal_map.insert(k.clone(), v.clone());
                    }
                }
                Value::Object(minimal_map)
            } else {
                Value::Object(full_map)
            };

            // Phase C.2: Inline validation (structural + uniqueness + FK integrity)
            if options.validate {
                let viols = table_ctx.validate_row(&record, row_idx, &key_pool);
                violation_count += viols.len();
                for v in viols {
                    if sample_violations.len() < MAX_SAMPLE_VIOLATIONS {
                        sample_violations.push(v);
                    }
                }
            }

            // Phase C.3: Stream to caller if this table is emitted
            if emit_this_table {
                on_row(table_name, row_idx, &record)?;
                total_rows_emitted += 1;
            }
        }
    }

    Ok(RelationalRunSummary {
        processed_order,
        emitted_order,
        rows_per_table,
        total_rows_emitted,
        violation_count,
        sample_violations,
    })
}

/// Convenience wrapper over [`stream_relational`] that collects generated rows into memory.
pub fn generate_relational(
    schema: &SchemaGraph,
    options: &RelationalGenerateOptions,
) -> Result<GeneratedDataset> {
    let mut tables: IndexMap<String, Vec<Value>> = IndexMap::new();
    let summary = stream_relational(schema, options, |table, _idx, rec| {
        tables
            .entry(table.to_string())
            .or_default()
            .push(rec.clone());
        Ok(())
    })?;
    // Ensure emitted tables with 0 rows still have an empty Vec entry in topological order
    let mut ordered_tables: IndexMap<String, Vec<Value>> = IndexMap::new();
    for t in &summary.emitted_order {
        let rows = tables.shift_remove(t).unwrap_or_default();
        ordered_tables.insert(t.clone(), rows);
    }
    Ok(GeneratedDataset {
        table_order: summary.emitted_order.clone(),
        tables: ordered_tables,
        summary,
    })
}

fn derive_table_seed(base: SeedSource, table_name: &str) -> SeedSource {
    match base {
        SeedSource::Seeded(s) => {
            let mut hasher = Sha256::new();
            hasher.update(b"mocksmith-v1-table-seed\0");
            hasher.update(s.to_le_bytes());
            hasher.update(table_name.as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 8];
            bytes.copy_from_slice(&digest[..8]);
            SeedSource::Seeded(u64::from_le_bytes(bytes))
        }
        SeedSource::Keyed(k) => {
            let mut hasher = Sha256::new();
            hasher.update(b"mocksmith-v1-table-key\0");
            hasher.update(k);
            hasher.update(table_name.as_bytes());
            let digest = hasher.finalize();
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&digest);
            SeedSource::Keyed(bytes)
        }
    }
}

struct TableGenContext<'a> {
    table_name: &'a str,
    model: &'a ModelSchema,
    relations: Vec<&'a Relation>,
    fk_cols: HashSet<String>,
    non_fk_unique_groups: Vec<Vec<String>>,
    fk_unique_groups: Vec<Vec<String>>,
    all_unique_groups: Vec<Vec<String>>,
    seen_non_fk_tuples: Vec<HashSet<String>>,
    seen_fk_tuples: Vec<HashSet<String>>,
    seen_val_tuples: Vec<HashSet<String>>,
    /// Pre-shuffled without-replacement parent row index queues for 1-to-1 unique non-self FKs.
    unique_fk_pools: HashMap<usize, Vec<usize>>,
    /// Columns targeted by a self-referential FK on this table (must stay immutable once populated).
    self_fk_target_cols: HashSet<String>,
    hints: Option<&'a GenerationHints>,
}

impl<'a> TableGenContext<'a> {
    fn new(
        table_name: &'a str,
        model: &'a ModelSchema,
        relations: &[&'a Relation],
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
        hints: Option<&'a GenerationHints>,
        rng: &mut MockRng,
    ) -> Self {
        // Order non-self FKs before self-referential FKs so any self-FK whose `to_fields`
        // come from a non-self FK (e.g. `id REFERENCES parent(id), parent_id REFERENCES self(id)`)
        // always sees finalized `to_fields` on row 0.
        let mut ordered_relations: Vec<&'a Relation> = Vec::with_capacity(relations.len());
        for rel in relations {
            if !rel.is_self_referential() {
                ordered_relations.push(*rel);
            }
        }
        for rel in relations {
            if rel.is_self_referential() {
                ordered_relations.push(*rel);
            }
        }

        let mut fk_cols = HashSet::new();
        let mut self_fk_target_cols = HashSet::new();
        for rel in &ordered_relations {
            for col in &rel.from_fields {
                fk_cols.insert(col.clone());
            }
            if rel.is_self_referential() {
                for col in &rel.to_fields {
                    self_fk_target_cols.insert(col.clone());
                }
            }
        }

        let mut all_unique_groups: Vec<Vec<String>> = Vec::new();
        for (col_name, field) in &model.fields {
            if field.constraints.unique {
                all_unique_groups.push(vec![col_name.clone()]);
            }
        }
        if model.primary_key.len() > 1 && !all_unique_groups.contains(&model.primary_key) {
            all_unique_groups.push(model.primary_key.clone());
        }
        for uc in &model.unique_constraints {
            if !uc.is_empty() && !all_unique_groups.contains(uc) {
                all_unique_groups.push(uc.clone());
            }
        }

        let mut non_fk_unique_groups = Vec::new();
        let mut fk_unique_groups = Vec::new();
        for group in &all_unique_groups {
            if group.iter().any(|c| fk_cols.contains(c)) {
                fk_unique_groups.push(group.clone());
            } else {
                non_fk_unique_groups.push(group.clone());
            }
        }

        // Identify 1-to-1 unique non-self FKs where a unique group consists solely of this FK's columns
        let mut unique_fk_pools = HashMap::new();
        for (rel_idx, rel) in ordered_relations.iter().enumerate() {
            if rel.is_self_referential() {
                continue;
            }
            let rel_set: HashSet<&str> = rel.from_fields.iter().map(String::as_str).collect();
            let is_unique_fk = fk_unique_groups
                .iter()
                .any(|g| !g.is_empty() && g.iter().all(|c| rel_set.contains(c.as_str())));
            if is_unique_fk {
                let parent_len = key_pool
                    .get(&(rel.to_model.clone(), rel.to_fields.clone()))
                    .map(|e| e.tuples.len())
                    .unwrap_or(0);
                let mut indices: Vec<usize> = (0..parent_len).collect();
                // Deterministic Fisher-Yates shuffle
                for i in (1..indices.len()).rev() {
                    let j = rng.range_usize(0, i);
                    indices.swap(i, j);
                }
                indices.reverse(); // so pop() takes in shuffled order
                unique_fk_pools.insert(rel_idx, indices);
            }
        }

        let seen_non_fk_tuples = vec![HashSet::new(); non_fk_unique_groups.len()];
        let seen_fk_tuples = vec![HashSet::new(); fk_unique_groups.len()];
        let seen_val_tuples = vec![HashSet::new(); all_unique_groups.len()];

        Self {
            table_name,
            model,
            relations: ordered_relations,
            fk_cols,
            non_fk_unique_groups,
            fk_unique_groups,
            all_unique_groups,
            seen_non_fk_tuples,
            seen_fk_tuples,
            seen_val_tuples,
            unique_fk_pools,
            self_fk_target_cols,
            hints,
        }
    }

    fn generate_row(
        &mut self,
        row_idx: usize,
        profile: Profile,
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
        rng: &mut MockRng,
    ) -> Result<Map<String, Value>> {
        // Phase A: Generate non-FK columns and satisfy all non-FK uniqueness constraints.
        let mut map = self.generate_non_fk_columns(row_idx, profile, rng)?;

        // Phase B: Resolve all FK relations and satisfy FK-involving uniqueness constraints.
        self.resolve_fk_columns(&mut map, row_idx, profile, key_pool, rng)?;

        Ok(map)
    }

    fn generate_non_fk_columns(
        &mut self,
        row_idx: usize,
        profile: Profile,
        rng: &mut MockRng,
    ) -> Result<Map<String, Value>> {
        let mut map = Map::with_capacity(self.model.fields.len());

        // First generate every non-FK column once
        for (name, field) in &self.model.fields {
            if self.fk_cols.contains(name) {
                continue;
            }
            let val = generate_single_column_value(name, field, row_idx, profile, self.hints, rng)?;
            map.insert(name.clone(), val);
        }

        // Enforce every non-FK unique group (single-column unique & composite non-FK PK/UNIQUE)
        for group_idx in 0..self.non_fk_unique_groups.len() {
            let group = self.non_fk_unique_groups[group_idx].clone();
            let mut attempts = 0usize;
            loop {
                if tuple_has_null(&map, &group) {
                    break;
                }
                let encoded = encode_tuple(&map, &group);
                if self.seen_non_fk_tuples[group_idx].insert(encoded) {
                    break;
                }
                attempts += 1;
                if attempts <= 32 {
                    for col in &group {
                        let field = &self.model.fields[col];
                        if !field.constraints.auto_increment {
                            let val = generate_single_column_value(
                                col,
                                field,
                                row_idx,
                                Profile::Realistic,
                                self.hints,
                                rng,
                            )?;
                            map.insert(col.clone(), val);
                        }
                    }
                    continue;
                }

                // Fallback deterministic disambiguation on the last non-auto-increment column
                let target_col = group
                    .iter()
                    .rev()
                    .find(|c| !self.model.fields[*c].constraints.auto_increment)
                    .cloned();
                let mut resolved = false;
                if let Some(col) = target_col {
                    let field = &self.model.fields[&col];
                    let base_val = map[&col].clone();
                    let base_seq = self.seen_non_fk_tuples[group_idx].len();
                    for offset in 0..2048usize {
                        let Some(candidate) =
                            disambiguate_unique(&base_val, field, base_seq + offset)
                        else {
                            break;
                        };
                        map.insert(col.clone(), candidate);
                        let encoded2 = encode_tuple(&map, &group);
                        if self.seen_non_fk_tuples[group_idx].insert(encoded2) {
                            resolved = true;
                            break;
                        }
                    }
                }
                if !resolved {
                    return Err(MocksmithError::Generation(format!(
                        "could not satisfy unique constraint ({}) on table '{}' after exhausting domain",
                        group.join(", "),
                        self.table_name
                    )));
                }
                break;
            }
        }

        Ok(map)
    }

    fn resolve_fk_columns(
        &mut self,
        map: &mut Map<String, Value>,
        row_idx: usize,
        profile: Profile,
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
        rng: &mut MockRng,
    ) -> Result<()> {
        if self.relations.is_empty() {
            return Ok(());
        }

        // Case 1: No FK-involving composite/unique constraints (or handled directly by 1-to-1 queues)
        if self.fk_unique_groups.is_empty() {
            for rel_idx in 0..self.relations.len() {
                self.assign_relation(rel_idx, map, row_idx, profile, key_pool, rng)?;
            }
            return Ok(());
        }

        // Case 2: Has FK-involving unique constraints (1-to-1 unique FK, join-table composite PK, etc.)
        // First assign any 1-to-1 pre-shuffled unique FKs once (each pop is already unique).
        let mut non_queue_rels = Vec::new();
        for rel_idx in 0..self.relations.len() {
            if self.unique_fk_pools.contains_key(&rel_idx) {
                self.assign_relation(rel_idx, map, row_idx, profile, key_pool, rng)?;
            } else {
                non_queue_rels.push(rel_idx);
            }
        }

        // Collect non-FK columns that participate in mixed FK+non-FK unique groups (e.g. UNIQUE(user_id, code))
        // and are safe to resample without mutating auto_increment, single-column non-FK unique, or self-FK targets.
        let mut non_fk_in_non_fk_unique: HashSet<&str> = HashSet::new();
        for g in &self.non_fk_unique_groups {
            for col in g {
                non_fk_in_non_fk_unique.insert(col.as_str());
            }
        }
        let mut resamplable_mixed_cols: Vec<String> = Vec::new();
        for g in &self.fk_unique_groups {
            for col in g {
                if !self.fk_cols.contains(col)
                    && !self.self_fk_target_cols.contains(col)
                    && !non_fk_in_non_fk_unique.contains(col.as_str())
                    && !self.model.fields[col].constraints.auto_increment
                    && !resamplable_mixed_cols.contains(col)
                {
                    resamplable_mixed_cols.push(col.clone());
                }
            }
        }

        let mut attempts = 0usize;
        loop {
            for &rel_idx in &non_queue_rels {
                let sample_profile = if attempts == 0 {
                    profile
                } else {
                    Profile::Realistic
                };
                self.assign_relation(rel_idx, map, row_idx, sample_profile, key_pool, rng)?;
            }
            if attempts > 0 {
                for col in &resamplable_mixed_cols {
                    let field = &self.model.fields[col];
                    let val = generate_single_column_value(
                        col,
                        field,
                        row_idx,
                        Profile::Realistic,
                        self.hints,
                        rng,
                    )?;
                    map.insert(col.clone(), val);
                }
            }

            if self.all_fk_unique_groups_available(map) {
                self.commit_fk_unique_groups(map);
                return Ok(());
            }

            attempts += 1;
            if attempts > 32 {
                break;
            }
        }

        // Deterministic disambiguation on mixed non-FK columns (e.g., UNIQUE(user_id, token))
        if let Some(col) = resamplable_mixed_cols.last() {
            let field = &self.model.fields[col];
            let base_val = map[col].clone();
            for offset in 0..2048usize {
                let Some(candidate) = disambiguate_unique(&base_val, field, row_idx + offset + 1)
                else {
                    break;
                };
                map.insert(col.clone(), candidate);
                if self.all_fk_unique_groups_available(map) {
                    self.commit_fk_unique_groups(map);
                    return Ok(());
                }
            }
        }

        // Deterministic cartesian enumeration fallback for join-table composite PK/UNIQUE
        if self.try_enumerate_unused_fk_combination(&non_queue_rels, map, key_pool) {
            self.commit_fk_unique_groups(map);
            return Ok(());
        }

        Err(MocksmithError::Generation(format!(
            "could not satisfy unique foreign-key constraint on table '{}' (row {row_idx}): parent key combinations exhausted",
            self.table_name
        )))
    }

    fn assign_relation(
        &mut self,
        rel_idx: usize,
        map: &mut Map<String, Value>,
        row_idx: usize,
        profile: Profile,
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
        rng: &mut MockRng,
    ) -> Result<()> {
        let rel = self.relations[rel_idx];
        let all_nullable = rel
            .from_fields
            .iter()
            .all(|col| self.model.fields.get(col).is_some_and(|f| f.nullable));

        if rel.is_self_referential() {
            let self_pool = key_pool
                .get(&(rel.to_model.clone(), rel.to_fields.clone()))
                .map(|e| e.tuples.as_slice())
                .unwrap_or(&[]);

            if all_nullable {
                let emit_null = if row_idx == 0 || self_pool.is_empty() {
                    true
                } else {
                    match profile {
                        Profile::Minimal => true,
                        Profile::EdgeCases => false,
                        Profile::Realistic => rng.chance(0.15),
                    }
                };
                if emit_null {
                    for col in &rel.from_fields {
                        map.insert(col.clone(), Value::Null);
                    }
                    return Ok(());
                }
                let chosen = match profile {
                    Profile::EdgeCases => &self_pool[(row_idx - 1) % self_pool.len()],
                    _ => rng.choose(self_pool),
                };
                for (from_col, val) in rel.from_fields.iter().zip(chosen.iter()) {
                    map.insert(from_col.clone(), val.clone());
                }
                return Ok(());
            }

            // Non-nullable self-FK: row 0 references its own Phase-A finalized to_fields
            if row_idx == 0 || self_pool.is_empty() {
                let self_vals: Vec<Value> = rel
                    .to_fields
                    .iter()
                    .map(|c| map.get(c).cloned().unwrap_or(Value::Null))
                    .collect();
                for (from_col, val) in rel.from_fields.iter().zip(self_vals) {
                    map.insert(from_col.clone(), val);
                }
            } else {
                let chosen = match profile {
                    Profile::Minimal => &self_pool[0],
                    Profile::EdgeCases => &self_pool[(row_idx - 1) % self_pool.len()],
                    Profile::Realistic => rng.choose(self_pool),
                };
                for (from_col, val) in rel.from_fields.iter().zip(chosen.iter()) {
                    map.insert(from_col.clone(), val.clone());
                }
            }
            return Ok(());
        }

        // Non-self FK
        let parent_pool = key_pool
            .get(&(rel.to_model.clone(), rel.to_fields.clone()))
            .map(|e| e.tuples.as_slice())
            .unwrap_or(&[]);

        let emit_null = if all_nullable && parent_pool.is_empty() {
            true
        } else if all_nullable {
            match profile {
                Profile::Minimal => true,
                Profile::EdgeCases => row_idx == 0,
                Profile::Realistic => rng.chance(0.10),
            }
        } else {
            false
        };

        if emit_null {
            for col in &rel.from_fields {
                map.insert(col.clone(), Value::Null);
            }
            return Ok(());
        }

        if parent_pool.is_empty() {
            return Err(MocksmithError::Generation(format!(
                "table '{}' cannot satisfy NOT NULL foreign key referencing empty parent table '{}'",
                self.table_name, rel.to_model
            )));
        }

        if let Some(queue) = self.unique_fk_pools.get_mut(&rel_idx) {
            let Some(parent_idx) = queue.pop() else {
                return Err(MocksmithError::Generation(format!(
                    "table '{}' exhausted unique foreign key values referencing '{}' ({} parent row(s) available)",
                    self.table_name,
                    rel.to_model,
                    parent_pool.len()
                )));
            };
            let chosen = &parent_pool[parent_idx];
            for (from_col, val) in rel.from_fields.iter().zip(chosen.iter()) {
                map.insert(from_col.clone(), val.clone());
            }
            return Ok(());
        }

        let chosen = match profile {
            Profile::Minimal => &parent_pool[0],
            Profile::EdgeCases => &parent_pool[row_idx % parent_pool.len()],
            Profile::Realistic => rng.choose(parent_pool),
        };
        for (from_col, val) in rel.from_fields.iter().zip(chosen.iter()) {
            map.insert(from_col.clone(), val.clone());
        }
        Ok(())
    }

    fn all_fk_unique_groups_available(&self, map: &Map<String, Value>) -> bool {
        for (idx, group) in self.fk_unique_groups.iter().enumerate() {
            if tuple_has_null(map, group) {
                continue;
            }
            let encoded = encode_tuple(map, group);
            if self.seen_fk_tuples[idx].contains(&encoded) {
                return false;
            }
        }
        true
    }

    fn commit_fk_unique_groups(&mut self, map: &Map<String, Value>) {
        for (idx, group) in self.fk_unique_groups.iter().enumerate() {
            if tuple_has_null(map, group) {
                continue;
            }
            let encoded = encode_tuple(map, group);
            self.seen_fk_tuples[idx].insert(encoded);
        }
    }

    fn try_enumerate_unused_fk_combination(
        &self,
        rel_indices: &[usize],
        map: &mut Map<String, Value>,
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
    ) -> bool {
        if rel_indices.is_empty() {
            return false;
        }
        // Gather parent pools for each non-queue non-self relation
        let mut pools: Vec<(usize, &[Vec<Value>])> = Vec::with_capacity(rel_indices.len());
        for &ridx in rel_indices {
            let rel = self.relations[ridx];
            if rel.is_self_referential() {
                continue;
            }
            let pool = key_pool
                .get(&(rel.to_model.clone(), rel.to_fields.clone()))
                .map(|e| e.tuples.as_slice())
                .unwrap_or(&[]);
            if pool.is_empty() {
                return false;
            }
            pools.push((ridx, pool));
        }
        if pools.is_empty() {
            return false;
        }

        // Bounded deterministic odometer scan (up to 65_536 combinations)
        let mut cursors = vec![0usize; pools.len()];
        for _ in 0..65_536usize {
            for (pos, &(ridx, pool)) in pools.iter().enumerate() {
                let rel = self.relations[ridx];
                let tuple = &pool[cursors[pos]];
                for (from_col, val) in rel.from_fields.iter().zip(tuple.iter()) {
                    map.insert(from_col.clone(), val.clone());
                }
            }
            if self.all_fk_unique_groups_available(map) {
                return true;
            }
            // Increment odometer
            let mut carry = true;
            for pos in (0..pools.len()).rev() {
                cursors[pos] += 1;
                if cursors[pos] < pools[pos].1.len() {
                    carry = false;
                    break;
                }
                cursors[pos] = 0;
            }
            if carry {
                break;
            }
        }
        false
    }

    fn validate_row(
        &mut self,
        record: &Value,
        row_idx: usize,
        key_pool: &HashMap<KeyPoolKey, KeyPoolEntry>,
    ) -> Vec<Violation> {
        let base_ptr = format!("/{}", self.table_name);
        let mut viols = validate_model(record, self.model, row_idx, &base_ptr);

        let Some(obj) = record.as_object() else {
            return viols;
        };

        // Check PK and UNIQUE constraints
        for (idx, group) in self.all_unique_groups.iter().enumerate() {
            if group.iter().any(|c| !obj.contains_key(c)) || tuple_has_null(obj, group) {
                continue;
            }
            let encoded = encode_tuple(obj, group);
            if !self.seen_val_tuples[idx].insert(encoded) {
                viols.push(Violation {
                    record_index: row_idx,
                    pointer: format!("{base_ptr}/{}", group.join(",")),
                    rule: "unique".to_string(),
                    message: format!(
                        "duplicate key value violates unique constraint ({}) on table '{}'",
                        group.join(", "),
                        self.table_name
                    ),
                });
            }
        }

        // Check FK referential integrity (full-tuple nullability)
        for rel in &self.relations {
            let vals: Vec<Value> = rel
                .from_fields
                .iter()
                .map(|c| obj.get(c).cloned().unwrap_or(Value::Null))
                .collect();
            let null_count = vals.iter().filter(|v| v.is_null()).count();
            if null_count == vals.len() {
                continue;
            }
            if null_count > 0 {
                viols.push(Violation {
                    record_index: row_idx,
                    pointer: format!("{base_ptr}/{}", rel.from_fields.join(",")),
                    rule: "foreign_key".to_string(),
                    message: format!(
                        "partial-null composite foreign key on '{}.({})' violates full-tuple nullability",
                        self.table_name,
                        rel.from_fields.join(", ")
                    ),
                });
                continue;
            }
            let exists = key_pool
                .get(&(rel.to_model.clone(), rel.to_fields.clone()))
                .is_some_and(|entry| entry.contains(&vals));
            if !exists {
                viols.push(Violation {
                    record_index: row_idx,
                    pointer: format!("{base_ptr}/{}", rel.from_fields.join(",")),
                    rule: "foreign_key".to_string(),
                    message: format!(
                        "foreign key '{}.({})' references missing key in '{}.({})'",
                        self.table_name,
                        rel.from_fields.join(", "),
                        rel.to_model,
                        rel.to_fields.join(", ")
                    ),
                });
            }
        }

        viols
    }
}

fn generate_single_column_value(
    name: &str,
    field: &crate::ir::FieldSchema,
    row_idx: usize,
    profile: Profile,
    table_hints: Option<&GenerationHints>,
    rng: &mut MockRng,
) -> Result<Value> {
    if field.constraints.auto_increment && matches!(field.ty, crate::ir::FieldType::Integer) {
        return auto_increment_value(name, field, row_idx);
    }
    match profile {
        Profile::Realistic => {
            let field_hint = table_hints.map(|h| realistic::FieldHint {
                null_ratio: h.null_ratios.get(name).copied(),
                numeric_cdf: h.numeric_cdfs.get(name),
                categorical_weights: h.categorical_weights.get(name).map(Vec::as_slice),
                bool_true_ratio: h.bool_true_ratios.get(name).copied(),
                string_len_cdf: h.string_len_cdfs.get(name),
            });
            realistic::generate_field_with_hint(rng, field, !field.nullable, field_hint.as_ref())
        }
        Profile::EdgeCases => {
            let cands = edge_cases::edge_candidates(field);
            Ok(cands[row_idx % cands.len()].clone())
        }
        Profile::Minimal => Ok(edge_cases::minimal_value(field)),
    }
}

fn tuple_has_null(map: &Map<String, Value>, cols: &[String]) -> bool {
    cols.iter().any(|c| map.get(c).is_none_or(Value::is_null))
}

fn encode_tuple(map: &Map<String, Value>, cols: &[String]) -> String {
    let vals: Vec<&Value> = cols
        .iter()
        .map(|c| map.get(c).unwrap_or(&Value::Null))
        .collect();
    serde_json::to_string(&vals).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::sql_ddl::{SqlDialect, parse_sql_ddl_str};

    const RELATIONAL_DDL: &str = r#"
        CREATE TABLE users (
            id SERIAL PRIMARY KEY,
            email VARCHAR(64) NOT NULL UNIQUE,
            manager_id INTEGER REFERENCES users(id)
        );
        CREATE TABLE roles (
            id SERIAL PRIMARY KEY,
            name VARCHAR(32) NOT NULL UNIQUE
        );
        CREATE TABLE user_profiles (
            id SERIAL PRIMARY KEY,
            user_id INTEGER NOT NULL UNIQUE REFERENCES users(id),
            bio TEXT
        );
        CREATE TABLE user_roles (
            user_id INTEGER NOT NULL REFERENCES users(id),
            role_id INTEGER NOT NULL REFERENCES roles(id),
            PRIMARY KEY (user_id, role_id)
        );
    "#;

    #[test]
    fn generates_valid_relational_dataset_with_1to1_join_table_and_self_fk() {
        let parsed = parse_sql_ddl_str(RELATIONAL_DDL, SqlDialect::Postgres).unwrap();
        let mut table_rows = IndexMap::new();
        table_rows.insert("users".into(), 5);
        table_rows.insert("roles".into(), 3);
        table_rows.insert("user_profiles".into(), 5);
        table_rows.insert("user_roles".into(), 12); // max 5*3 = 15

        let opts = RelationalGenerateOptions {
            seed_source: SeedSource::Seeded(7),
            profile: Profile::Realistic,
            default_rows: Some(5),
            table_rows,
            max_total_rows: 1000,
            target_table: None,
            validate: true,
            ..Default::default()
        };

        let ds = generate_relational(&parsed.graph, &opts).expect("valid relational dataset");
        assert_eq!(
            ds.summary.violation_count, 0,
            "{:?}",
            ds.summary.sample_violations
        );
        assert_eq!(ds.tables["users"].len(), 5);
        assert_eq!(ds.tables["user_profiles"].len(), 5);
        assert_eq!(ds.tables["user_roles"].len(), 12);

        // Verify auto-increment sequential IDs 1..=5
        let user_ids: Vec<i64> = ds.tables["users"]
            .iter()
            .map(|r| r["id"].as_i64().unwrap())
            .collect();
        assert_eq!(user_ids, vec![1, 2, 3, 4, 5]);

        // Verify self-FK row 0 is NULL and all non-null manager_ids point to earlier user IDs
        assert!(ds.tables["users"][0]["manager_id"].is_null());
        for (idx, row) in ds.tables["users"].iter().enumerate().skip(1) {
            if let Some(mgr) = row["manager_id"].as_i64() {
                assert!(mgr >= 1 && mgr <= idx as i64);
            }
        }

        // Verify 1-to-1 unique FK on user_profiles covers distinct user_ids
        let prof_uids: HashSet<i64> = ds.tables["user_profiles"]
            .iter()
            .map(|r| r["user_id"].as_i64().unwrap())
            .collect();
        assert_eq!(prof_uids.len(), 5);

        // Verify join-table composite PK has 12 unique (user_id, role_id) pairs
        let pairs: HashSet<(i64, i64)> = ds.tables["user_roles"]
            .iter()
            .map(|r| {
                (
                    r["user_id"].as_i64().unwrap(),
                    r["role_id"].as_i64().unwrap(),
                )
            })
            .collect();
        assert_eq!(pairs.len(), 12);
    }

    #[test]
    fn changing_child_rows_does_not_perturb_parent_table() {
        let parsed = parse_sql_ddl_str(RELATIONAL_DDL, SqlDialect::Postgres).unwrap();
        let mut tr1 = IndexMap::new();
        tr1.insert("users".into(), 4);
        tr1.insert("roles".into(), 2);
        tr1.insert("user_profiles".into(), 4);
        tr1.insert("user_roles".into(), 3);

        let mut tr2 = tr1.clone();
        tr2.insert("user_roles".into(), 6);

        let ds1 = generate_relational(
            &parsed.graph,
            &RelationalGenerateOptions {
                seed_source: SeedSource::Seeded(99),
                table_rows: tr1,
                ..Default::default()
            },
        )
        .unwrap();
        let ds2 = generate_relational(
            &parsed.graph,
            &RelationalGenerateOptions {
                seed_source: SeedSource::Seeded(99),
                table_rows: tr2,
                ..Default::default()
            },
        )
        .unwrap();

        assert_eq!(ds1.tables["users"], ds2.tables["users"]);
        assert_eq!(ds1.tables["roles"], ds2.tables["roles"]);
    }

    #[test]
    fn enforces_composite_fk_non_null_self_fk_and_profiles() {
        let ddl = r#"
            CREATE TABLE org_nodes (
                id SERIAL PRIMARY KEY,
                parent_id INTEGER NOT NULL REFERENCES org_nodes(id),
                label VARCHAR(16) NOT NULL DEFAULT 'root'
            );
            CREATE TABLE tenant_users (
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, user_id)
            );
            CREATE TABLE sessions (
                id SERIAL PRIMARY KEY,
                tenant_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                FOREIGN KEY (tenant_id, user_id) REFERENCES tenant_users(tenant_id, user_id)
            );
        "#;
        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Postgres).unwrap();
        for profile in [Profile::Realistic, Profile::Minimal, Profile::EdgeCases] {
            let opts = RelationalGenerateOptions {
                seed_source: SeedSource::Seeded(5),
                profile,
                default_rows: Some(4),
                validate: true,
                ..Default::default()
            };
            let ds = generate_relational(&parsed.graph, &opts).unwrap();
            assert_eq!(
                ds.summary.violation_count, 0,
                "profile {profile:?}: {:?}",
                ds.summary.sample_violations
            );
            // Row 0 non-null self-FK points to itself (id == 1)
            assert_eq!(
                ds.tables["org_nodes"][0]["parent_id"],
                ds.tables["org_nodes"][0]["id"]
            );
            if profile == Profile::Minimal {
                assert_eq!(
                    ds.tables["org_nodes"][0]["label"],
                    Value::String("root".into())
                );
            }
        }
    }

    #[test]
    fn rejects_empty_parent_with_exit_2_and_exhausted_unique_fk_with_generation_err() {
        let parsed = parse_sql_ddl_str(RELATIONAL_DDL, SqlDialect::Postgres).unwrap();

        // Empty parent with NOT NULL child FK -> InvalidArgument (exit 2)
        let mut empty_parent = IndexMap::new();
        empty_parent.insert("users".into(), 0);
        empty_parent.insert("user_profiles".into(), 2);
        let err = generate_relational(
            &parsed.graph,
            &RelationalGenerateOptions {
                table_rows: empty_parent,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, MocksmithError::InvalidArgument(_)));

        // More 1-to-1 profiles than users -> Generation error
        let mut too_many = IndexMap::new();
        too_many.insert("users".into(), 2);
        too_many.insert("roles".into(), 2);
        too_many.insert("user_profiles".into(), 3);
        too_many.insert("user_roles".into(), 2);
        let err = generate_relational(
            &parsed.graph,
            &RelationalGenerateOptions {
                table_rows: too_many,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, MocksmithError::Generation(_)));
    }

    #[test]
    fn self_fk_targeting_fk_column_and_mixed_fk_unique_group_succeed() {
        let ddl = r#"
            CREATE TABLE base_entities (
                id SERIAL PRIMARY KEY
            );
            CREATE TABLE hierarchy (
                id INTEGER PRIMARY KEY REFERENCES base_entities(id),
                parent_id INTEGER NOT NULL REFERENCES hierarchy(id)
            );
            CREATE TABLE scoped_tokens (
                id SERIAL PRIMARY KEY,
                entity_id INTEGER NOT NULL REFERENCES base_entities(id),
                code VARCHAR(6) NOT NULL,
                UNIQUE (entity_id, code)
            );
        "#;
        let parsed = parse_sql_ddl_str(ddl, SqlDialect::Postgres).unwrap();
        let mut table_rows = IndexMap::new();
        table_rows.insert("base_entities".into(), 1);
        table_rows.insert("hierarchy".into(), 1);
        table_rows.insert("scoped_tokens".into(), 5);

        let ds = generate_relational(
            &parsed.graph,
            &RelationalGenerateOptions {
                seed_source: SeedSource::Seeded(42),
                profile: Profile::Realistic,
                table_rows,
                validate: true,
                ..Default::default()
            },
        )
        .expect("self-FK on FK column and mixed UNIQUE(fk, col) must succeed");

        assert_eq!(
            ds.summary.violation_count, 0,
            "{:?}",
            ds.summary.sample_violations
        );
        assert_eq!(ds.tables["hierarchy"][0]["id"], Value::Number(1.into()));
        assert_eq!(
            ds.tables["hierarchy"][0]["parent_id"],
            Value::Number(1.into())
        );
        assert_eq!(ds.tables["scoped_tokens"].len(), 5);
        let codes: HashSet<&str> = ds.tables["scoped_tokens"]
            .iter()
            .map(|r| r["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes.len(), 5);
    }
}
