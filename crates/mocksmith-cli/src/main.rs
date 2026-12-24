mod commands;
mod report;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

use mocksmith_core::MocksmithError;

#[derive(Debug, Parser)]
#[command(
    name = "mocksmith",
    version,
    about = "Schema-driven synthetic data generator, inspector, validator, and dataset anonymizer."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate deterministic synthetic records from a schema or sample dataset.
    Generate(commands::generate::GenerateArgs),
    /// Inspect dataset schema, stats, and PII columns without leaking raw values.
    Inspect(commands::inspect::InspectArgs),
    /// Validate JSON, JSONL, or CSV records against a JSON Schema.
    Validate(commands::validate::ValidateArgs),
    /// Anonymize datasets using a fail-closed TOML policy or best-effort auto mode.
    Anonymize(commands::anonymize::AnonymizeArgs),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitStatus {
    Ok = 0,
    PiiDetected = 4,
    ValidationFailed = 5,
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            let code = if err.use_stderr() { 2 } else { 0 };
            let _ = err.print();
            return ExitCode::from(code);
        }
    };

    let result = match cli.command {
        Commands::Generate(args) => commands::generate::run(args),
        Commands::Inspect(args) => commands::inspect::run(args),
        Commands::Validate(args) => commands::validate::run(args),
        Commands::Anonymize(args) => commands::anonymize::run(args),
    };

    match result {
        Ok(status) => ExitCode::from(status as u8),
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(error_exit_code(&err))
        }
    }
}

fn error_exit_code(err: &MocksmithError) -> u8 {
    match err {
        MocksmithError::InvalidArgument(_)
        | MocksmithError::ByteLimitExceeded { .. }
        | MocksmithError::Policy(_) => 2,
        MocksmithError::SchemaParse { .. }
        | MocksmithError::UnsupportedKeyword { .. }
        | MocksmithError::UnresolvedRef { .. }
        | MocksmithError::CyclicRef { .. }
        | MocksmithError::InvalidRegex { .. } => 3,
        MocksmithError::ValidationFailed { .. } => 5,
        MocksmithError::Io(_)
        | MocksmithError::Anonymize { .. }
        | MocksmithError::Generation(_)
        | MocksmithError::DataParse { .. }
        | MocksmithError::Csv(_)
        | MocksmithError::Json(_) => 1,
    }
}
