pub mod anonymize;
pub mod generate;
pub mod inspect;
pub mod validate;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use mocksmith_core::{
    MAX_PARQUET_ROW_GROUP_SIZE, MAX_STDIN_PARQUET_BYTES, MocksmithError, ParquetCompression,
    ParquetWriteOptions, Result, SchemaInputFormat, SqlDialect, is_parquet_magic, validate_alias,
};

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
    Parquet,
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
            CliSchemaType::Parquet => Self::Parquet,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CliParquetCompression {
    #[default]
    Snappy,
    Zstd,
    Gzip,
    None,
}

impl From<CliParquetCompression> for ParquetCompression {
    fn from(value: CliParquetCompression) -> Self {
        match value {
            CliParquetCompression::Snappy => Self::Snappy,
            CliParquetCompression::Zstd => Self::Zstd,
            CliParquetCompression::Gzip => Self::Gzip,
            CliParquetCompression::None => Self::None,
        }
    }
}

/// Build and validate [`ParquetWriteOptions`] (exit code 2 on out-of-range row-group size).
pub fn build_parquet_write_options(
    compression: CliParquetCompression,
    row_group_size: usize,
) -> Result<ParquetWriteOptions> {
    if row_group_size == 0 || row_group_size > MAX_PARQUET_ROW_GROUP_SIZE {
        return Err(MocksmithError::InvalidArgument(format!(
            "--parquet-row-group-size must be between 1 and {MAX_PARQUET_ROW_GROUP_SIZE} (got {row_group_size})"
        )));
    }
    Ok(ParquetWriteOptions {
        compression: compression.into(),
        row_group_size,
        ..ParquetWriteOptions::default()
    })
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

/// Byte-level input source preventing binary Parquet streams from hitting UTF-8 text readers.
#[derive(Debug)]
pub enum InputSource {
    File(PathBuf),
    Stdin(Vec<u8>),
}

/// Open a CLI input argument (`-` buffers stdin bytes; file paths stay lazy for streaming).
///
/// Enforces [`MAX_STDIN_PARQUET_BYTES`] at read/allocation time for binary Parquet stdin streams.
pub fn open_input_source(path: &str) -> Result<InputSource> {
    if path == "-" {
        let mut stdin = std::io::stdin();
        let mut head = Vec::with_capacity(4);
        stdin.by_ref().take(4).read_to_end(&mut head)?;
        if is_parquet_magic(&head) {
            let mut buf = head;
            let remaining_cap = (MAX_STDIN_PARQUET_BYTES as u64).saturating_sub(buf.len() as u64);
            stdin
                .by_ref()
                .take(remaining_cap + 1)
                .read_to_end(&mut buf)?;
            if buf.len() > MAX_STDIN_PARQUET_BYTES {
                return Err(MocksmithError::InvalidArgument(format!(
                    "stdin Parquet input exceeds {MAX_STDIN_PARQUET_BYTES} byte limit; pass a file path instead for O(batch) streaming"
                )));
            }
            Ok(InputSource::Stdin(buf))
        } else {
            let mut buf = head;
            stdin.read_to_end(&mut buf)?;
            Ok(InputSource::Stdin(buf))
        }
    } else {
        Ok(InputSource::File(PathBuf::from(path)))
    }
}

/// Detect whether `source` is a binary Parquet dataset (via explicit format flag, `.parquet`
/// extension, or `PAR1` 4-byte magic header).
pub fn is_parquet_source(source: &InputSource, explicit_parquet: bool) -> Result<bool> {
    if explicit_parquet {
        return Ok(true);
    }
    match source {
        InputSource::File(p) => {
            if p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("parquet"))
            {
                return Ok(true);
            }
            let mut f = File::open(p).map_err(|e| {
                MocksmithError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to read '{}': {e}", p.display()),
                ))
            })?;
            let mut magic = [0u8; 4];
            let n = f.read(&mut magic)?;
            Ok(n == 4 && is_parquet_magic(&magic))
        }
        InputSource::Stdin(bytes) => Ok(is_parquet_magic(bytes)),
    }
}

/// Decode a non-Parquet [`InputSource`] into UTF-8 text.
pub fn input_source_into_text(source: InputSource) -> Result<(String, Option<PathBuf>)> {
    match source {
        InputSource::Stdin(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| MocksmithError::DataParse {
                record_index: 0,
                message: "stdin input is not valid UTF-8".to_string(),
            })?;
            Ok((text, None))
        }
        InputSource::File(p) => {
            let content = std::fs::read_to_string(&p).map_err(|e| {
                MocksmithError::Io(std::io::Error::new(
                    e.kind(),
                    format!("failed to read '{}': {e}", p.display()),
                ))
            })?;
            Ok((content, Some(p)))
        }
    }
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
