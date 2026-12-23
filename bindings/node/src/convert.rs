use napi::bindgen_prelude::{BigInt, Either, FromNapiValue, Uint8Array};
use napi::{Env, JsBigInt, JsBoolean, JsNumber, JsObject, JsString, JsUnknown, Result, ValueType};
use serde_json::{Map, Number, Value};

use crate::error::invalid_arg;

pub const MAX_SAFE_INTEGER_F64: f64 = 9_007_199_254_740_991.0;
pub const MAX_SAFE_INTEGER_I64: i64 = 9_007_199_254_740_991;
pub const MIN_SAFE_INTEGER_I64: i64 = -9_007_199_254_740_991;

/// Strictly extract a non-negative `u64` seed from JS `number | bigint`.
pub fn extract_seed(seed: Option<Either<f64, BigInt>>) -> Result<u64> {
    match seed {
        None => Ok(42),
        Some(Either::A(n)) => {
            if !n.is_finite() || n.fract() != 0.0 || !(0.0..=MAX_SAFE_INTEGER_F64).contains(&n) {
                return Err(invalid_arg(
                    "seed number must be a finite non-negative safe integer (or pass a BigInt for values up to 2^64-1)",
                ));
            }
            Ok(n as u64)
        }
        Some(Either::B(bi)) => {
            let (sign_bit, val, lossless) = bi.get_u64();
            if sign_bit || !lossless {
                return Err(invalid_arg("seed BigInt must be in range 0..=2^64-1"));
            }
            Ok(val)
        }
    }
}

/// Strictly extract a non-negative safe integer into `usize`, rejecting floats/negatives/NaN.
pub fn extract_usize(value: f64, field_name: &str) -> Result<usize> {
    if !value.is_finite() || value.fract() != 0.0 || !(0.0..=MAX_SAFE_INTEGER_F64).contains(&value)
    {
        return Err(invalid_arg(format!(
            "{field_name} must be a finite non-negative safe integer"
        )));
    }
    let as_u64 = value as u64;
    usize::try_from(as_u64)
        .map_err(|_| invalid_arg(format!("{field_name} exceeds platform integer bounds")))
}

/// Extract salt bytes from JS `Uint8Array` (including Node `Buffer`) or UTF-8 `string`.
pub fn extract_salt_bytes(salt: Option<Either<Uint8Array, String>>) -> Option<Vec<u8>> {
    salt.map(|s| match s {
        Either::A(buf) => buf.as_ref().to_vec(),
        Either::B(text) => text.into_bytes(),
    })
}

/// Strictly convert a JS value (`JsUnknown`) into [`serde_json::Value`].
///
/// Rejects `NaN`, `Infinity`, `-Infinity`, `Symbol`, `Function`, `External`,
/// `undefined` array elements, and out-of-64-bit `BigInt` values.
/// Plain object properties whose value is `undefined` are skipped (matching `JSON.stringify`).
pub fn js_to_json_value(val: JsUnknown) -> Result<Value> {
    match val.get_type()? {
        ValueType::Null => Ok(Value::Null),
        ValueType::Boolean => {
            let b: JsBoolean = unsafe { val.cast() };
            Ok(Value::Bool(b.get_value()?))
        }
        ValueType::Number => {
            let num: JsNumber = unsafe { val.cast() };
            let f = num.get_double()?;
            if !f.is_finite() {
                return Err(invalid_arg(
                    "non-finite number (NaN/Infinity) is not valid JSON",
                ));
            }
            if f.fract() == 0.0 && (-MAX_SAFE_INTEGER_F64..=MAX_SAFE_INTEGER_F64).contains(&f) {
                Ok(Value::Number(Number::from(f as i64)))
            } else {
                let n = Number::from_f64(f)
                    .ok_or_else(|| invalid_arg("number cannot be represented in JSON"))?;
                Ok(Value::Number(n))
            }
        }
        ValueType::BigInt => {
            let bi = JsBigInt::from_unknown(val)?;
            let (i_val, i_lossless) = bi.get_i64()?;
            if i_lossless {
                return Ok(Value::Number(Number::from(i_val)));
            }
            let (u_val, u_lossless) = bi.get_u64()?;
            if u_lossless {
                return Ok(Value::Number(Number::from(u_val)));
            }
            Err(invalid_arg(
                "BigInt value exceeds 64-bit JSON integer range",
            ))
        }
        ValueType::String => {
            let s: JsString = unsafe { val.cast() };
            Ok(Value::String(s.into_utf8()?.as_str()?.to_string()))
        }
        ValueType::Object => {
            if val.is_array()? {
                let arr: JsObject = unsafe { val.cast() };
                let len = arr.get_array_length()?;
                let mut out = Vec::with_capacity(len as usize);
                for idx in 0..len {
                    let elem: JsUnknown = arr.get_element(idx)?;
                    if elem.get_type()? == ValueType::Undefined {
                        return Err(invalid_arg(
                            "array elements cannot be undefined; use null instead",
                        ));
                    }
                    out.push(js_to_json_value(elem)?);
                }
                Ok(Value::Array(out))
            } else {
                let obj: JsObject = unsafe { val.cast() };
                let keys = JsObject::keys(&obj)?;
                let mut map = Map::with_capacity(keys.len());
                for key in keys {
                    let prop: JsUnknown = obj.get_named_property(&key)?;
                    if prop.get_type()? == ValueType::Undefined {
                        continue;
                    }
                    map.insert(key, js_to_json_value(prop)?);
                }
                Ok(Value::Object(map))
            }
        }
        ValueType::Undefined => Err(invalid_arg(
            "undefined is not a valid JSON value; use null instead",
        )),
        ValueType::Symbol | ValueType::Function | ValueType::External | ValueType::Unknown => Err(
            invalid_arg("unsupported JavaScript value type for JSON record"),
        ),
    }
}

/// Strictly convert a JS array of record objects into `Vec<serde_json::Value>`.
///
/// When `require_objects` is `true`, non-object elements are rejected upfront with `InvalidArg`.
pub fn js_records_to_json(val: JsUnknown, require_objects: bool) -> Result<Vec<Value>> {
    if val.get_type()? != ValueType::Object || !val.is_array()? {
        return Err(invalid_arg("records must be an Array of objects"));
    }
    let arr: JsObject = unsafe { val.cast() };
    let len = arr.get_array_length()?;
    let mut out = Vec::with_capacity(len as usize);
    for idx in 0..len {
        let elem: JsUnknown = arr.get_element(idx)?;
        let parsed = js_to_json_value(elem)?;
        if require_objects && !parsed.is_object() {
            return Err(invalid_arg(format!(
                "record at index {idx} must be a plain object"
            )));
        }
        out.push(parsed);
    }
    Ok(out)
}

/// Convert a [`serde_json::Value`] into a native JS value.
///
/// Integers outside `Number.MIN_SAFE_INTEGER..=Number.MAX_SAFE_INTEGER` are emitted
/// as JS `BigInt` to prevent silent precision loss on 64-bit SQL `BIGINT` values.
pub fn json_value_to_js(env: &Env, val: &Value) -> Result<JsUnknown> {
    match val {
        Value::Null => Ok(env.get_null()?.into_unknown()),
        Value::Bool(b) => Ok(env.get_boolean(*b)?.into_unknown()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if (MIN_SAFE_INTEGER_I64..=MAX_SAFE_INTEGER_I64).contains(&i) {
                    Ok(env.create_int64(i)?.into_unknown())
                } else {
                    env.create_bigint_from_i64(i)?.into_unknown()
                }
            } else if let Some(u) = n.as_u64() {
                if u <= MAX_SAFE_INTEGER_I64 as u64 {
                    Ok(env.create_int64(u as i64)?.into_unknown())
                } else {
                    env.create_bigint_from_u64(u)?.into_unknown()
                }
            } else if let Some(f) = n.as_f64() {
                Ok(env.create_double(f)?.into_unknown())
            } else {
                Err(invalid_arg("unrepresentable JSON number"))
            }
        }
        Value::String(s) => Ok(env.create_string(s)?.into_unknown()),
        Value::Array(arr) => {
            let mut js_arr = env.create_array_with_length(arr.len())?;
            for (idx, item) in arr.iter().enumerate() {
                js_arr.set_element(idx as u32, json_value_to_js(env, item)?)?;
            }
            Ok(js_arr.into_unknown())
        }
        Value::Object(map) => {
            let mut js_obj = env.create_object()?;
            for (k, v) in map {
                js_obj.set_named_property(k, json_value_to_js(env, v)?)?;
            }
            Ok(js_obj.into_unknown())
        }
    }
}

pub fn json_records_to_js_array(env: &Env, records: &[Value]) -> Result<JsUnknown> {
    let mut arr = env.create_array_with_length(records.len())?;
    for (idx, rec) in records.iter().enumerate() {
        arr.set_element(idx as u32, json_value_to_js(env, rec)?)?;
    }
    Ok(arr.into_unknown())
}
