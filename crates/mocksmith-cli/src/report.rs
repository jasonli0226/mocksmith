use std::fs::File;
use std::io::Write;
use std::path::Path;

use serde::Serialize;

use mocksmith_core::{Result, Violation};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ReportFormat {
    #[default]
    None,
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandReport {
    pub report_version: &'static str,
    pub command: &'static str,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_options: Option<serde_json::Value>,
    pub metrics: ReportMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation: Option<ValidationSummary>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReportMetrics {
    pub rows_emitted: u64,
    pub bytes_written: u64,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ValidationSummary {
    pub enabled: bool,
    pub violations: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_violations: Vec<Violation>,
}

impl CommandReport {
    pub fn write(&self, format: ReportFormat, report_file: Option<&Path>) -> Result<()> {
        if format == ReportFormat::None && report_file.is_none() {
            return Ok(());
        }
        let effective = if format == ReportFormat::None {
            ReportFormat::Json
        } else {
            format
        };

        let rendered = match effective {
            ReportFormat::None => return Ok(()),
            ReportFormat::Json => format!("{}\n", serde_json::to_string_pretty(self)?),
            ReportFormat::Text => {
                let mut lines = vec![format!(
                    "[mocksmith] command={} status={} rows={} bytes={} duration={}ms",
                    self.command,
                    self.status,
                    self.metrics.rows_emitted,
                    self.metrics.bytes_written,
                    self.metrics.duration_ms
                )];
                if let Some(val) = &self.validation {
                    if val.enabled {
                        lines.push(format!(
                            "[mocksmith] validation violations={}",
                            val.violations
                        ));
                    }
                }
                for w in &self.warnings {
                    lines.push(format!("[mocksmith] warning: {w}"));
                }
                format!("{}\n", lines.join("\n"))
            }
        };

        if let Some(path) = report_file {
            let mut f = File::create(path)?;
            f.write_all(rendered.as_bytes())?;
        } else {
            let mut stderr = std::io::stderr();
            stderr.write_all(rendered.as_bytes())?;
        }
        Ok(())
    }
}
