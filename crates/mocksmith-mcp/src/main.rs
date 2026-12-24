mod protocol;
mod sandbox;
mod tools;

use std::io::{BufReader, BufWriter};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

use crate::sandbox::PathSandbox;
use crate::tools::{
    DEFAULT_MAX_INLINE_BYTES, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_ROWS, HARD_MAX_INLINE_BYTES,
    HARD_MAX_INPUT_BYTES, HARD_MAX_ROWS, ServerConfig,
};

#[derive(Debug, Parser)]
#[command(
    name = "mocksmith-mcp",
    version,
    about = "Stdio JSON-RPC 2.0 Model Context Protocol (MCP) server for mocksmith."
)]
struct Cli {
    /// Repeatable allowlisted directory root for filesystem reads (default: none — reads denied).
    #[arg(long = "allow-dir", value_name = "DIR")]
    allow_dirs: Vec<PathBuf>,

    /// Repeatable allowlisted directory root for filesystem writes (default: none — writes denied).
    #[arg(long = "allow-write-dir", value_name = "DIR")]
    allow_write_dirs: Vec<PathBuf>,

    /// Maximum generated rows per tool call (default: 10000, ceiling: 100000).
    #[arg(long = "max-rows", default_value_t = DEFAULT_MAX_ROWS)]
    max_rows: usize,

    /// Maximum inline response payload bytes for generate_fixtures (default: 262144, ceiling: 4194304).
    #[arg(long = "max-inline-bytes", default_value_t = DEFAULT_MAX_INLINE_BYTES)]
    max_inline_bytes: usize,

    /// Maximum bytes read from an allowlisted text file (default: 33554432 = 32 MiB, ceiling: 268435456 = 256 MiB).
    #[arg(long = "max-input-bytes", default_value_t = DEFAULT_MAX_INPUT_BYTES)]
    max_input_bytes: usize,
}

fn build_config(cli: Cli) -> Result<ServerConfig, String> {
    if cli.max_rows == 0 || cli.max_rows > HARD_MAX_ROWS {
        return Err(format!(
            "--max-rows must be between 1 and {HARD_MAX_ROWS} (got {})",
            cli.max_rows
        ));
    }
    if cli.max_inline_bytes == 0 || cli.max_inline_bytes > HARD_MAX_INLINE_BYTES {
        return Err(format!(
            "--max-inline-bytes must be between 1 and {HARD_MAX_INLINE_BYTES} (got {})",
            cli.max_inline_bytes
        ));
    }
    if cli.max_input_bytes == 0 || cli.max_input_bytes > HARD_MAX_INPUT_BYTES {
        return Err(format!(
            "--max-input-bytes must be between 1 and {HARD_MAX_INPUT_BYTES} (got {})",
            cli.max_input_bytes
        ));
    }
    let sandbox = PathSandbox::new(&cli.allow_dirs, &cli.allow_write_dirs, cli.max_input_bytes)?;
    Ok(ServerConfig {
        sandbox,
        max_rows: cli.max_rows,
        max_inline_bytes: cli.max_inline_bytes,
    })
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let config = match build_config(cli) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());

    if let Err(err) = protocol::run_stdio_loop(reader, writer, &config) {
        eprintln!("error: stdio transport failure: {err}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
