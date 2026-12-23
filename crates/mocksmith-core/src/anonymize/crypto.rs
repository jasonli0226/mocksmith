use std::collections::{HashMap, HashSet};
use std::fmt;

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::anonymize::policy::CanonicalType;
use crate::error::{MocksmithError, Result};

type HmacSha256 = Hmac<Sha256>;

pub const MIN_SALT_BYTES: usize = 32;
pub const MIN_SALT_DISTINCT_BYTES: usize = 8;
pub const MAX_COLLISION_ATTEMPTS: u64 = 1024;

/// Secret salt for keyed HMAC-SHA256 pseudonymization.
///
/// Bytes are wrapped in [`Zeroizing`] so key material is scrubbed on drop.
/// `Debug` is always redacted, and `Display`/`Serialize` are intentionally omitted.
#[derive(Clone)]
pub struct Salt {
    bytes: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Salt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salt([REDACTED])")
    }
}

impl Salt {
    /// Construct a validated [`Salt`], returning an optional warning if `--allow-weak-salt` bypassed checks.
    pub fn from_bytes(bytes: Vec<u8>, allow_weak: bool) -> Result<(Self, Option<String>)> {
        let zeroized = Zeroizing::new(bytes);
        if zeroized.is_empty() {
            return Err(MocksmithError::Policy(
                "salt cannot be empty; provide at least 32 high-entropy bytes via --salt-file or --salt-env".to_string(),
            ));
        }

        let distinct: HashSet<u8> = zeroized.iter().copied().collect();
        let is_weak = zeroized.len() < MIN_SALT_BYTES || distinct.len() < MIN_SALT_DISTINCT_BYTES;

        if is_weak && !allow_weak {
            return Err(MocksmithError::Policy(
                "salt must be at least 32 bytes with sufficient entropy (or pass --allow-weak-salt for testing)".to_string(),
            ));
        }

        let warning = if is_weak {
            Some(
                "weak salt accepted due to --allow-weak-salt; use at least 32 random bytes for real datasets"
                    .to_string(),
            )
        } else {
            None
        };

        Ok((Self { bytes: zeroized }, warning))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Normalize a non-null JSON/CSV value into its canonical byte string prior to HMAC.
///
/// Strict cross-format parity: `CanonicalType::Integer` rejects both JSON floats (including `42.0`)
/// and CSV decimal strings (`"42.0"`), accepting only exact integers across all formats.
pub fn normalize_value(
    value: &Value,
    canonical_type: CanonicalType,
    case_fold: bool,
) -> std::result::Result<String, &'static str> {
    match canonical_type {
        CanonicalType::String => {
            let raw = match value {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                Value::Null => String::new(),
                Value::Array(_) | Value::Object(_) => {
                    return Err("cannot normalize array/object as canonical string");
                }
            };
            let trimmed = raw.trim();
            if case_fold {
                Ok(trimmed.to_lowercase())
            } else {
                Ok(trimmed.to_string())
            }
        }
        CanonicalType::Integer => match value {
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Ok(i.to_string())
                } else if let Some(u) = n.as_u64() {
                    Ok(u.to_string())
                } else {
                    Err(
                        "expected exact integer value (floats are rejected for integer canonical_type)",
                    )
                }
            }
            Value::String(s) => {
                let trimmed = s.trim();
                let parsed: i128 = trimmed
                    .parse()
                    .map_err(|_| "expected base-10 integer string for integer canonical_type")?;
                Ok(parsed.to_string())
            }
            _ => Err("expected integer value for integer canonical_type"),
        },
        CanonicalType::Uuid => match value {
            Value::String(s) => {
                let trimmed = s.trim();
                let parsed = uuid::Uuid::parse_str(trimmed)
                    .map_err(|_| "expected valid UUID for uuid canonical_type")?;
                Ok(parsed.hyphenated().to_string())
            }
            _ => Err("expected UUID string for uuid canonical_type"),
        },
    }
}

/// Derive a 256-bit ChaCha20 key using length-prefixed, domain-separated HMAC-SHA256.
pub fn derive_keyed_seed(
    salt: &Salt,
    namespace: &str,
    canonical_type: CanonicalType,
    counter: u64,
    canonical_bytes: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut mac =
        HmacSha256::new_from_slice(salt.as_bytes()).expect("HMAC accepts keys of any length");
    let tag = canonical_type.tag();
    mac.update(b"mocksmith-v1");
    mac.update(&[0x00]);
    mac.update(&(namespace.len() as u32).to_be_bytes());
    mac.update(namespace.as_bytes());
    mac.update(&[0x00]);
    mac.update(&(tag.len() as u32).to_be_bytes());
    mac.update(tag);
    mac.update(&[0x00]);
    mac.update(&counter.to_be_bytes());
    mac.update(&[0x00]);
    mac.update(canonical_bytes);

    let result = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&result);
    key
}

fn salted_input_tag(
    salt: &Salt,
    namespace: &str,
    canonical_type: CanonicalType,
    canonical_bytes: &[u8],
) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(salt.as_bytes()).expect("HMAC accepts keys of any length");
    let tag = canonical_type.tag();
    mac.update(b"mocksmith-v1-col-in");
    mac.update(&[0x00]);
    mac.update(&(namespace.len() as u32).to_be_bytes());
    mac.update(namespace.as_bytes());
    mac.update(&[0x00]);
    mac.update(&(tag.len() as u32).to_be_bytes());
    mac.update(tag);
    mac.update(&[0x00]);
    mac.update(canonical_bytes);

    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn salted_output_tag(salt: &Salt, namespace: &str, output_bytes: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(salt.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(b"mocksmith-v1-col-out");
    mac.update(&[0x00]);
    mac.update(&(namespace.len() as u32).to_be_bytes());
    mac.update(namespace.as_bytes());
    mac.update(&[0x00]);
    mac.update(output_bytes);

    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

#[derive(Default)]
struct NamespaceTable {
    in_to_counter: HashMap<[u8; 32], u64>,
    out_to_in: HashMap<[u8; 32], [u8; 32]>,
}

/// Salted, hash-only in-memory collision guard shared across datasets in one invocation.
///
/// Stores only salt-keyed HMAC-SHA256 digests (`O(n)` memory per distinct value in
/// active `unique` namespaces) so neither plaintext values nor unsalted enumerable hashes
/// are retained in memory.
#[derive(Default)]
pub struct CollisionGuard {
    tables: HashMap<String, NamespaceTable>,
    collisions_repaired: u64,
}

/// Input coordinates for a single collision-guarded lookup.
pub struct CollisionQuery<'a> {
    pub namespace: &'a str,
    pub canonical_type: CanonicalType,
    pub canonical_bytes: &'a [u8],
    pub record_index: usize,
    pub column: &'a str,
}

impl CollisionGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn collisions_repaired(&self) -> u64 {
        self.collisions_repaired
    }

    /// Resolve a collision-free pseudonym for `(namespace, canonical_type, canonical_bytes)`.
    ///
    /// Identical canonical inputs always reuse their assigned counter (preserving joins and
    /// foreign-key repetition). Only two *distinct* inputs mapping to the same output trigger
    /// counter-based repair.
    pub fn resolve<F>(
        &mut self,
        salt: &Salt,
        query: &CollisionQuery<'_>,
        mut synthesize: F,
    ) -> Result<Value>
    where
        F: FnMut(u64) -> Value,
    {
        let in_tag = salted_input_tag(
            salt,
            query.namespace,
            query.canonical_type,
            query.canonical_bytes,
        );
        let table = self.tables.entry(query.namespace.to_string()).or_default();

        if let Some(&counter) = table.in_to_counter.get(&in_tag) {
            return Ok(synthesize(counter));
        }

        for counter in 0..MAX_COLLISION_ATTEMPTS {
            let candidate = synthesize(counter);
            let out_repr = canonical_output_repr(&candidate);
            let out_tag = salted_output_tag(salt, query.namespace, out_repr.as_bytes());

            match table.out_to_in.get(&out_tag) {
                None => {
                    table.out_to_in.insert(out_tag, in_tag);
                    table.in_to_counter.insert(in_tag, counter);
                    if counter > 0 {
                        self.collisions_repaired += 1;
                    }
                    return Ok(candidate);
                }
                Some(&existing_in) if existing_in == in_tag => {
                    table.in_to_counter.insert(in_tag, counter);
                    return Ok(candidate);
                }
                Some(_) => {
                    // Genuine collision with a different input; try next counter.
                    continue;
                }
            }
        }

        Err(MocksmithError::Anonymize {
            record_index: query.record_index,
            column: query.column.to_string(),
            message: format!(
                "exhausted {MAX_COLLISION_ATTEMPTS} unique collision-repair attempts in namespace '{}'",
                query.namespace
            ),
        })
    }
}

fn canonical_output_repr(val: &Value) -> String {
    match val {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strong_salt(byte_offset: u8) -> Salt {
        let bytes: Vec<u8> = (0u8..32).map(|i| i.wrapping_add(byte_offset)).collect();
        Salt::from_bytes(bytes, false).unwrap().0
    }

    #[test]
    fn salt_enforces_length_entropy_and_redacts_debug() {
        assert!(Salt::from_bytes(b"too-short".to_vec(), false).is_err());
        assert!(Salt::from_bytes(vec![b'a'; 32], false).is_err());
        assert!(Salt::from_bytes(Vec::new(), true).is_err());

        let (weak, warn) = Salt::from_bytes(b"short".to_vec(), true).unwrap();
        assert!(warn.is_some());
        assert_eq!(format!("{weak:?}"), "Salt([REDACTED])");

        let (strong, warn) = Salt::from_bytes((0u8..32).collect(), false).unwrap();
        assert!(warn.is_none());
        assert_eq!(format!("{strong:?}"), "Salt([REDACTED])");
    }

    #[test]
    fn canonical_normalization_strict_cross_format_parity() {
        // Integer parity: JSON 42 == CSV "42" == " 0042 "
        assert_eq!(
            normalize_value(&serde_json::json!(42), CanonicalType::Integer, false).unwrap(),
            "42"
        );
        assert_eq!(
            normalize_value(&serde_json::json!(" 0042 "), CanonicalType::Integer, false).unwrap(),
            "42"
        );
        // Both JSON float 42.0 and CSV "42.0" are rejected strictly
        assert!(normalize_value(&serde_json::json!(42.0), CanonicalType::Integer, false).is_err());
        assert!(
            normalize_value(&serde_json::json!("42.0"), CanonicalType::Integer, false).is_err()
        );

        // UUID parity: uppercase / simple / hyphenated normalize identically
        let u1 = normalize_value(
            &serde_json::json!("550E8400E29B41D4A716446655440000"),
            CanonicalType::Uuid,
            true,
        )
        .unwrap();
        let u2 = normalize_value(
            &serde_json::json!("  550e8400-e29b-41d4-a716-446655440000 "),
            CanonicalType::Uuid,
            true,
        )
        .unwrap();
        assert_eq!(u1, "550e8400-e29b-41d4-a716-446655440000");
        assert_eq!(u1, u2);
    }

    #[test]
    fn collision_guard_repairs_distinct_collisions_and_is_salt_dependent() {
        let salt1 = strong_salt(1);
        let salt2 = strong_salt(99);

        // Guard digest tags must depend on the salt (hardening against memory disclosure)
        assert_ne!(
            salted_input_tag(&salt1, "ns", CanonicalType::String, b"123-45-6789"),
            salted_input_tag(&salt2, "ns", CanonicalType::String, b"123-45-6789")
        );

        let mut guard = CollisionGuard::new();
        // Force a collision on counter == 0: both inputs return "SAME" at counter 0, then unique
        let synth = |c: u64| {
            Value::String(if c == 0 {
                "SAME".into()
            } else {
                format!("ALT_{c}")
            })
        };

        let mk_query = |val: &'static [u8], idx: usize| CollisionQuery {
            namespace: "ns",
            canonical_type: CanonicalType::String,
            canonical_bytes: val,
            record_index: idx,
            column: "id",
        };
        let out_a1 = guard
            .resolve(&salt1, &mk_query(b"alice", 0), synth)
            .unwrap();
        let out_b1 = guard.resolve(&salt1, &mk_query(b"bob", 1), synth).unwrap();
        // Repeated foreign-key lookup for "bob" must reuse its repaired counter!
        let out_b2 = guard.resolve(&salt1, &mk_query(b"bob", 2), synth).unwrap();
        let out_a2 = guard
            .resolve(&salt1, &mk_query(b"alice", 3), synth)
            .unwrap();

        assert_eq!(out_a1, Value::String("SAME".into()));
        assert_eq!(out_b1, Value::String("ALT_1".into()));
        assert_eq!(out_b1, out_b2);
        assert_eq!(out_a1, out_a2);
        assert_eq!(guard.collisions_repaired(), 1);
    }
}
