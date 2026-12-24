from __future__ import annotations

from typing import Any, Literal, TypedDict

__version__: str

class MocksmithError(Exception): ...
class InvalidArgumentError(MocksmithError): ...
class SchemaError(MocksmithError): ...
class PolicyError(MocksmithError): ...

class ValidationError(MocksmithError):
    violations: list[Violation]

class AnonymizeError(MocksmithError): ...
class GenerationError(MocksmithError): ...
class DataParseError(MocksmithError): ...
class IoError(MocksmithError): ...

class Violation(TypedDict):
    record_index: int
    pointer: str
    rule: str
    message: str

class ValueCount(TypedDict):
    value: str
    count: int

class NumericQuantiles(TypedDict):
    p05: float
    p25: float
    p50: float
    p75: float
    p95: float

class _ColumnStatsRequired(TypedDict):
    name: str
    inferred_type: str
    nullable: bool
    null_count: int
    null_ratio: float
    distinct_count: int
    distinct_ratio: float
    detected_pii: str | None
    pii_class: str
    confidence: float
    recommended_action: str

class ColumnStats(_ColumnStatsRequired, total=False):
    min: float
    max: float
    min_len: int
    max_len: int
    quantiles: NumericQuantiles
    top_values: list[ValueCount]

class InspectResult(TypedDict):
    path: str
    format: str
    rows_scanned: int
    has_pii: bool
    columns: list[ColumnStats]

class ValidationResult(TypedDict):
    valid: bool
    records_checked: int
    violation_count: int
    truncated: bool
    violations: list[Violation]

class RelationalSummary(TypedDict):
    processed_order: list[str]
    emitted_order: list[str]
    rows_per_table: dict[str, int]
    total_rows_emitted: int
    violation_count: int
    sample_violations: list[Violation]

class RelationalResult(TypedDict):
    table_order: list[str]
    tables: dict[str, list[dict[str, Any]]]
    warnings: list[str]
    summary: RelationalSummary

class SqlGenerateResult(TypedDict):
    sql: str
    warnings: list[str]
    summary: RelationalSummary

class AnonymizeStats(TypedDict):
    rows_processed: int
    bytes_written: int
    collisions_repaired: int

class _ColumnPlanRequired(TypedDict):
    column: str
    strategy: str
    unique: bool
    bijective: bool

class ColumnPlan(_ColumnPlanRequired, total=False):
    namespace: str
    semantic: str

class AnonymizerRecordsResult(TypedDict):
    records: list[dict[str, Any]]
    stats: AnonymizeStats

class AnonymizeRecordsResult(TypedDict):
    records: list[dict[str, Any]]
    stats: AnonymizeStats
    warnings: list[str]

class AnonymizerTextResult(TypedDict):
    output: str
    stats: AnonymizeStats

class AnonymizeTextResult(TypedDict):
    output: str
    stats: AnonymizeStats
    warnings: list[str]

SchemaType = Literal["auto", "json-schema", "openapi", "sql", "csv", "json", "jsonl"]
ValidateSchemaType = Literal["auto", "json-schema", "openapi"]
DataFormat = Literal["auto", "csv", "json", "jsonl"]
Profile = Literal["realistic", "edge-cases", "minimal"]
DistributionMode = Literal["auto", "empirical", "uniform"]
SqlDialect = Literal["generic", "postgres", "mysql", "sqlite"]

class Anonymizer:
    def __init__(
        self,
        policy_toml: str,
        *,
        salt: bytes | str | None = None,
        allow_weak_salt: bool = False,
        verify_unique: bool = False,
        jobs: int | None = None,
    ) -> None: ...
    @property
    def warnings(self) -> list[str]: ...
    @property
    def total_collisions_repaired(self) -> int: ...
    def plan_columns(self, alias: str, columns: list[str]) -> list[ColumnPlan]: ...
    def anonymize_records(
        self, alias: str, records: list[dict[str, Any]]
    ) -> AnonymizerRecordsResult: ...
    def anonymize_text(
        self,
        alias: str,
        content: str,
        *,
        input_format: DataFormat = "auto",
        output_format: DataFormat | None = None,
    ) -> AnonymizerTextResult: ...

def generate(
    schema: str,
    *,
    schema_type: SchemaType = "auto",
    component: str | None = None,
    rows: int | None = None,
    max_rows: int = 1_000_000,
    seed: int = 42,
    profile: Profile = "realistic",
    distribution: DistributionMode = "auto",
    validate: bool = False,
) -> list[dict[str, Any]]: ...

def generate_relational(
    ddl: str,
    *,
    dialect: SqlDialect = "generic",
    default_rows: int | None = None,
    table_rows: dict[str, int] | None = None,
    max_total_rows: int = 1_000_000,
    seed: int = 42,
    profile: Profile = "realistic",
    target_table: str | None = None,
    validate: bool = False,
) -> RelationalResult: ...

def generate_sql(
    ddl: str,
    *,
    dialect: SqlDialect = "generic",
    batch_size: int = 1,
    default_rows: int | None = None,
    table_rows: dict[str, int] | None = None,
    max_total_rows: int = 1_000_000,
    seed: int = 42,
    profile: Profile = "realistic",
    target_table: str | None = None,
    validate: bool = False,
) -> SqlGenerateResult: ...

def inspect(
    content: str,
    *,
    format: DataFormat = "auto",
    path_label: str = "input",
    sample_rows: int = 10_000,
    show_top_values: bool = False,
) -> InspectResult: ...

def inspect_file(
    path: str,
    *,
    format: DataFormat = "auto",
    sample_rows: int = 10_000,
    show_top_values: bool = False,
) -> InspectResult: ...

def emit_policy(
    content: str,
    *,
    alias: str = "dataset",
    format: DataFormat = "auto",
    sample_rows: int = 10_000,
) -> str: ...

def validate(
    schema: str,
    records: list[dict[str, Any]] | str,
    *,
    schema_type: ValidateSchemaType = "auto",
    component: str | None = None,
    data_format: DataFormat = "auto",
    max_errors: int = 100,
) -> ValidationResult: ...

def anonymize_records(
    records: list[dict[str, Any]],
    *,
    alias: str = "dataset",
    policy_toml: str | None = None,
    auto: bool = False,
    salt: bytes | str | None = None,
    allow_weak_salt: bool = False,
    verify_unique: bool = False,
    jobs: int | None = None,
) -> AnonymizeRecordsResult: ...

def anonymize_text(
    content: str,
    *,
    alias: str = "dataset",
    input_format: DataFormat = "auto",
    output_format: DataFormat | None = None,
    policy_toml: str | None = None,
    auto: bool = False,
    salt: bytes | str | None = None,
    allow_weak_salt: bool = False,
    verify_unique: bool = False,
    jobs: int | None = None,
) -> AnonymizeTextResult: ...
