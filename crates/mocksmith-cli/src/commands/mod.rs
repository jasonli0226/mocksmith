pub mod anonymize;
pub mod generate;
pub mod inspect;
pub mod validate;

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::Path;

use mocksmith_core::{MocksmithError, Result, SchemaInputFormat, SqlDialect, validate_alias};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CliSchemaType {
    #[default]
    Auto,
    JsonSchema,
    #[value(name = "openapi")]
    OpenApi,
    Sql,
    Csv,
    Json,
    Jsonl,
}

impl From<CliSchemaType> for SchemaInputFormat {
    fn from(value: CliSchemaType) -> Self {
        match value {
            CliSchemaType::Auto => Self::Auto,
            CliSchemaType::JsonSchema => Self::JsonSchema,
            CliSchemaType::OpenApi => Self::OpenApi,
            CliSchemaType::Sql => Self::Sql,
            CliSchemaType::Csv => Self::Csv,
            CliSchemaType::Json => Self::Json,
            CliSchemaType::Jsonl => Self::Jsonl,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CliSqlDialect {
    #[default]
    Generic,
    Postgres,
    Mysql,
    Sqlite,
}

impl From<CliSqlDialect> for SqlDialect {
    fn from(value: CliSqlDialect) -> Self {
        match value {
            CliSqlDialect::Generic => Self::Generic,
            CliSqlDialect::Postgres => Self::Postgres,
            CliSqlDialect::Mysql => Self::Mysql,
            CliSqlDialect::Sqlite => Self::Sqlite,
        }
    }
}

/// An input path paired with its validated dataset alias.
#[derive(Debug, Clone)]
pub struct ResolvedInput {
    pub path: String,
    pub alias: String,
}

/// Resolve and strictly validate dataset aliases across `<INPUT...>` and `--alias NAME=PATH`.
///
/// Enforces:
/// - At most one `stdin` (`-`) across `<INPUT...>`.
/// - Every `--alias NAME=PATH` must bind a `PATH` present in `<INPUT...>`.
/// - Aliases must be non-empty and contain neither `.` nor `*` (including derived stems).
/// - No duplicate aliases and no `.parquet` inputs in Phase 2.
pub fn resolve_input_aliases(
    inputs: &[String],
    alias_args: &[String],
) -> Result<Vec<ResolvedInput>> {
    let stdin_count = inputs.iter().filter(|i| i.as_str() == "-").count();
    if stdin_count > 1 {
        return Err(MocksmithError::InvalidArgument(
            "stdin ('-') may only be specified once".to_string(),
        ));
    }

    let input_set: HashSet<&str> = inputs.iter().map(String::as_str).collect();
    let mut path_to_alias: HashMap<String, String> = HashMap::new();

    for spec in alias_args {
        let Some((name, path)) = spec.split_once('=') else {
            return Err(MocksmithError::InvalidArgument(format!(
                "invalid --alias '{spec}': expected format NAME=PATH"
            )));
        };
        validate_alias(name)?;
        if path.is_empty() {
            return Err(MocksmithError::InvalidArgument(format!(
                "invalid --alias '{spec}': path cannot be empty"
            )));
        }
        if !input_set.contains(path) {
            return Err(MocksmithError::InvalidArgument(format!(
                "--alias '{spec}' references path '{path}' which is not listed in <INPUT...>"
            )));
        }
        if path_to_alias
            .insert(path.to_string(), name.to_string())
            .is_some()
        {
            return Err(MocksmithError::InvalidArgument(format!(
                "multiple --alias entries specified for input path '{path}'"
            )));
        }
    }

    let mut seen_aliases: HashSet<String> = HashSet::new();
    let mut resolved = Vec::with_capacity(inputs.len());

    for input in inputs {
        if input != "-"
            && Path::new(input)
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
        {
            return Err(MocksmithError::InvalidArgument(format!(
                "unsupported input '{input}': Parquet support is planned for Phase 3"
            )));
        }

        let alias = if let Some(explicit) = path_to_alias.get(input) {
            explicit.clone()
        } else if input == "-" {
            "stdin".to_string()
        } else {
            let stem = Path::new(input)
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    MocksmithError::InvalidArgument(format!(
                        "could not derive dataset alias from path '{input}'; pass --alias NAME=PATH"
                    ))
                })?;
            validate_alias(stem)?;
            stem.to_string()
        };

        if !seen_aliases.insert(alias.clone()) {
            return Err(MocksmithError::InvalidArgument(format!(
                "duplicate dataset alias '{alias}'; disambiguate inputs using --alias NAME=PATH"
            )));
        }

        resolved.push(ResolvedInput {
            path: input.clone(),
            alias,
        });
    }

    Ok(resolved)
}

pub fn read_text_input(path: &str) -> Result<(String, Option<&Path>)> {
    if path == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
        Ok((buf, None))
    } else {
        let p = Path::new(path);
        let content = std::fs::read_to_string(p).map_err(|e| {
            MocksmithError::Io(std::io::Error::new(
                e.kind(),
                format!("failed to read '{}': {e}", p.display()),
            ))
        })?;
        Ok((content, Some(p)))
    }
}

pub fn create_sibling_temp(dest: &Path) -> Result<tempfile::NamedTempFile> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    tempfile::Builder::new()
        .prefix(".mocksmith-tmp-")
        .tempfile_in(parent)
        .map_err(MocksmithError::Io)
}
