pub mod generate;
pub mod inspect;
pub mod validate;

use std::io::Read;
use std::path::Path;

use mocksmith_core::{MocksmithError, Result, SchemaInputFormat};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum CliSchemaType {
    #[default]
    Auto,
    JsonSchema,
    Csv,
    Json,
    Jsonl,
}

impl From<CliSchemaType> for SchemaInputFormat {
    fn from(value: CliSchemaType) -> Self {
        match value {
            CliSchemaType::Auto => Self::Auto,
            CliSchemaType::JsonSchema => Self::JsonSchema,
            CliSchemaType::Csv => Self::Csv,
            CliSchemaType::Json => Self::Json,
            CliSchemaType::Jsonl => Self::Jsonl,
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
