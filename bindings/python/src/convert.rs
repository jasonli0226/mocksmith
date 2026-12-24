use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};
use serde_json::{Map, Number, Value};

use mocksmith_core::{
    ColumnPlan, ColumnStats, DatasetAnonymizeStats, DatasetStats, RelationalRunSummary, Violation,
};

use crate::error::InvalidArgumentError;

/// Strict integer extraction rejecting `bool` explicitly (since `isinstance(True, int)` in Python).
pub fn extract_u64_strict(obj: &Bound<'_, PyAny>, field_name: &str) -> PyResult<u64> {
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(InvalidArgumentError::new_err(format!(
            "{field_name} must be a non-negative 64-bit integer"
        )));
    }
    obj.extract::<u64>().map_err(|_| {
        InvalidArgumentError::new_err(format!(
            "{field_name} must be a non-negative 64-bit integer (0..=2^64-1)"
        ))
    })
}

/// Strict `usize` extraction rejecting `bool` explicitly.
pub fn extract_usize_strict(obj: &Bound<'_, PyAny>, field_name: &str) -> PyResult<usize> {
    if obj.is_instance_of::<PyBool>() || !obj.is_instance_of::<PyInt>() {
        return Err(InvalidArgumentError::new_err(format!(
            "{field_name} must be a non-negative integer"
        )));
    }
    obj.extract::<usize>().map_err(|_| {
        InvalidArgumentError::new_err(format!(
            "{field_name} must be a non-negative integer within platform bounds"
        ))
    })
}

/// Extract raw salt bytes from Python `bytes` or UTF-8 `str`.
pub fn extract_salt_bytes(obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.downcast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(s) = obj.downcast::<PyString>() {
        let text = s.extract::<String>().map_err(|_| {
            InvalidArgumentError::new_err(
                "salt string must be valid UTF-8; pass bytes for raw binary salts",
            )
        })?;
        return Ok(text.into_bytes());
    }
    Err(InvalidArgumentError::new_err("salt must be bytes or str"))
}

/// Strictly convert a Python object into a [`serde_json::Value`].
///
/// Rejects `NaN`/`Infinity` floats, non-string dict keys, >64-bit ints, and unsupported types.
pub fn py_to_json_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    // Check bool BEFORE int because bool subclasses int in Python.
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if let Ok(i) = obj.extract::<i64>() {
            return Ok(Value::Number(Number::from(i)));
        }
        if let Ok(u) = obj.extract::<u64>() {
            return Ok(Value::Number(Number::from(u)));
        }
        return Err(InvalidArgumentError::new_err(
            "integer value exceeds 64-bit JSON range",
        ));
    }
    if obj.is_instance_of::<PyFloat>() {
        let f = obj.extract::<f64>()?;
        if !f.is_finite() {
            return Err(InvalidArgumentError::new_err(
                "non-finite float (NaN/Infinity) is not valid JSON",
            ));
        }
        let num = Number::from_f64(f).ok_or_else(|| {
            InvalidArgumentError::new_err("float value cannot be represented in JSON")
        })?;
        return Ok(Value::Number(num));
    }
    if let Ok(s) = obj.downcast::<PyString>() {
        return Ok(Value::String(s.extract::<String>()?));
    }
    if let Ok(list) = obj.downcast::<PyList>() {
        let mut out = Vec::with_capacity(list.len());
        for item in list.iter() {
            out.push(py_to_json_value(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(tuple) = obj.downcast::<PyTuple>() {
        let mut out = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            out.push(py_to_json_value(&item)?);
        }
        return Ok(Value::Array(out));
    }
    if let Ok(dict) = obj.downcast::<PyDict>() {
        let mut map = Map::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let key = k
                .downcast::<PyString>()
                .map_err(|_| InvalidArgumentError::new_err("JSON object keys must be strings"))?
                .extract::<String>()?;
            map.insert(key, py_to_json_value(&v)?);
        }
        return Ok(Value::Object(map));
    }
    Err(InvalidArgumentError::new_err(
        "unsupported Python value type for JSON record",
    ))
}

/// Convert a Python sequence of record dicts into `Vec<serde_json::Value>`.
///
/// Explicitly rejects `str`, `bytes`, and `dict` containers so iterating characters or keys
/// never produces confusing downstream errors. When `require_objects` is `true`, non-object
/// elements are rejected upfront with `InvalidArgumentError`.
pub fn py_records_to_json(
    records: &Bound<'_, PyAny>,
    require_objects: bool,
) -> PyResult<Vec<Value>> {
    if records.is_instance_of::<PyString>()
        || records.is_instance_of::<PyBytes>()
        || records.is_instance_of::<PyDict>()
    {
        return Err(InvalidArgumentError::new_err(
            "records must be a sequence of dicts, not str, bytes, or dict",
        ));
    }
    let iter = records.try_iter().map_err(|_| {
        InvalidArgumentError::new_err("records must be a list or sequence of dicts")
    })?;
    let mut out = Vec::new();
    for (idx, item) in iter.enumerate() {
        let bound = item?;
        let val = py_to_json_value(&bound)?;
        if require_objects && !val.is_object() {
            return Err(InvalidArgumentError::new_err(format!(
                "record at index {idx} must be a dict"
            )));
        }
        out.push(val);
    }
    Ok(out)
}

/// Convert a [`serde_json::Value`] into a native Python object.
pub fn json_value_to_py(py: Python<'_>, val: &Value) -> PyResult<Py<PyAny>> {
    match val {
        Value::Null => Ok(py.None()),
        Value::Bool(b) => Ok(PyBool::new(py, *b).to_owned().into_any().unbind()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.into_pyobject(py)?.into_any().unbind())
            } else if let Some(u) = n.as_u64() {
                Ok(u.into_pyobject(py)?.into_any().unbind())
            } else if let Some(f) = n.as_f64() {
                Ok(f.into_pyobject(py)?.into_any().unbind())
            } else {
                Err(InvalidArgumentError::new_err("unrepresentable JSON number"))
            }
        }
        Value::String(s) => Ok(PyString::new(py, s).into_any().unbind()),
        Value::Array(arr) => {
            let list = PyList::empty(py);
            for item in arr {
                list.append(json_value_to_py(py, item)?)?;
            }
            Ok(list.into_any().unbind())
        }
        Value::Object(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, json_value_to_py(py, v)?)?;
            }
            Ok(dict.into_any().unbind())
        }
    }
}

pub fn json_records_to_py_list(py: Python<'_>, records: &[Value]) -> PyResult<Py<PyAny>> {
    let list = PyList::empty(py);
    for rec in records {
        list.append(json_value_to_py(py, rec)?)?;
    }
    Ok(list.into_any().unbind())
}

pub fn violation_to_py(py: Python<'_>, v: &Violation) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("record_index", v.record_index)?;
    d.set_item("pointer", &v.pointer)?;
    d.set_item("rule", &v.rule)?;
    d.set_item("message", &v.message)?;
    Ok(d.into_any().unbind())
}

pub fn relational_summary_to_py(py: Python<'_>, s: &RelationalRunSummary) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("processed_order", &s.processed_order)?;
    d.set_item("emitted_order", &s.emitted_order)?;
    let rows_map = PyDict::new(py);
    for (k, v) in &s.rows_per_table {
        rows_map.set_item(k, *v)?;
    }
    d.set_item("rows_per_table", rows_map)?;
    d.set_item("total_rows_emitted", s.total_rows_emitted)?;
    d.set_item("violation_count", s.violation_count)?;
    let sample = PyList::empty(py);
    for v in &s.sample_violations {
        sample.append(violation_to_py(py, v)?)?;
    }
    d.set_item("sample_violations", sample)?;
    Ok(d.into_any().unbind())
}

pub fn dataset_stats_to_py(py: Python<'_>, stats: &DatasetStats) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("path", &stats.path)?;
    d.set_item("format", &stats.format)?;
    d.set_item("rows_scanned", stats.rows_scanned)?;
    d.set_item("has_pii", stats.has_pii())?;
    let cols = PyList::empty(py);
    for col in &stats.columns {
        cols.append(column_stats_to_py(py, col)?)?;
    }
    d.set_item("columns", cols)?;
    Ok(d.into_any().unbind())
}

fn column_stats_to_py(py: Python<'_>, col: &ColumnStats) -> PyResult<Py<PyAny>> {
    let val = serde_json::to_value(col)
        .map_err(|_| InvalidArgumentError::new_err("failed to serialize column stats"))?;
    json_value_to_py(py, &val)
}

pub fn anonymize_stats_to_py(py: Python<'_>, stats: &DatasetAnonymizeStats) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("rows_processed", stats.rows_processed)?;
    d.set_item("bytes_written", stats.bytes_written)?;
    d.set_item("collisions_repaired", stats.collisions_repaired)?;
    Ok(d.into_any().unbind())
}

pub fn column_plan_to_py(py: Python<'_>, plan: &ColumnPlan) -> PyResult<Py<PyAny>> {
    let d = PyDict::new(py);
    d.set_item("column", &plan.column)?;
    d.set_item("strategy", &plan.strategy)?;
    if let Some(ns) = &plan.namespace {
        d.set_item("namespace", ns)?;
    }
    if let Some(sem) = &plan.semantic {
        d.set_item("semantic", sem)?;
    }
    d.set_item("unique", plan.unique)?;
    d.set_item("bijective", plan.bijective)?;
    Ok(d.into_any().unbind())
}
