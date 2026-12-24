//! Bijective NIST SP 800-38G FF1 format-preserving encryption over AES-256 (radix 10).
//!
//! Security boundaries:
//! - Enforces NIST SP 800-38G Rev 1 minimum domain size (`10^6`, i.e. 6 decimal digits).
//! - Caps input length at 36 decimal digits so each Feistel half (`<= 18` digits) fits
//!   in stack-allocated `u64`/`u128` arithmetic with zero heap allocations.
//! - Subkeys are derived per namespace via domain-separated HMAC-SHA256 from [`Salt`]
//!   and wrapped in [`Zeroizing`].
//! - Only encryption is publicly exposed; decryption exists strictly under `#[cfg(test)]`
//!   for NIST conformance and bijection tests.

use aes::Aes256;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::anonymize::crypto::Salt;
use crate::anonymize::policy::CanonicalType;

type HmacSha256 = Hmac<Sha256>;

/// Minimum decimal digit length (NIST SP 800-38G Rev 1 domain size >= 10^6).
pub const FF1_MIN_DIGITS: usize = 6;
/// Maximum decimal digit length for string FPE (each half <= 18 digits fits in `u64`).
pub const FF1_MAX_STRING_DIGITS: usize = 36;
/// Maximum decimal digit length for integer FPE (`10^18 - 1 < i64::MAX`).
pub const FF1_MAX_INT_DIGITS: usize = 18;

const RADIX: u32 = 10;
const ROUNDS: usize = 10;

/// Allowed structural punctuation preserved when `preserve_format = true`.
/// Alphabetic and other characters are rejected fail-closed so embedded names/prefixes never leak.
pub fn is_allowed_fpe_separator(ch: char) -> bool {
    matches!(ch, '-' | ' ' | '.' | '/' | '(' | ')')
}

/// Derive a 256-bit AES subkey for FF1 from `salt` and `namespace`.
pub fn derive_ff1_key(salt: &Salt, namespace: &str) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt.as_bytes())
        .expect("HMAC accepts keys of any length");
    mac.update(b"mocksmith-v1-ff1-key");
    mac.update(&[0x00]);
    mac.update(&(namespace.len() as u32).to_be_bytes());
    mac.update(namespace.as_bytes());

    let result = mac.finalize().into_bytes();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&result);
    key
}

/// Build the domain-separated FF1 tweak bound to `(canonical_type, digit_len)`.
pub fn build_ff1_tweak(canonical_type: CanonicalType, digit_len: usize) -> Vec<u8> {
    let tag = canonical_type.tag();
    let mut tweak = Vec::with_capacity(17 + 4 + tag.len() + 1 + 4);
    tweak.extend_from_slice(b"mocksmith-v1-ff1");
    tweak.push(0x00);
    tweak.extend_from_slice(&(tag.len() as u32).to_be_bytes());
    tweak.extend_from_slice(tag);
    tweak.push(0x00);
    tweak.extend_from_slice(&(digit_len as u32).to_be_bytes());
    tweak
}

/// Encrypt a decimal digit string (`6..=36` ASCII digits `'0'..='9'`) using
/// NIST SP 800-38G FF1 with AES-256 and domain-separated salt/namespace key derivation.
pub fn encrypt_decimal_with_salt(
    salt: &Salt,
    namespace: &str,
    canonical_type: CanonicalType,
    digits: &str,
) -> std::result::Result<String, &'static str> {
    let key = derive_ff1_key(salt, namespace);
    let tweak = build_ff1_tweak(canonical_type, digits.len());
    encrypt_decimal_raw(&key, &tweak, digits)
}

/// Core NIST SP 800-38G Algorithm 7 (`FF1.Encrypt`) over AES-256 and radix 10.
pub(crate) fn encrypt_decimal_raw(
    key: &[u8; 32],
    tweak: &[u8],
    digits: &str,
) -> std::result::Result<String, &'static str> {
    let n = digits.len();
    if !(FF1_MIN_DIGITS..=FF1_MAX_STRING_DIGITS).contains(&n) {
        return Err("FF1 input length must be between 6 and 36 decimal digits");
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("FF1 input must contain only ASCII decimal digits");
    }

    let u = n / 2;
    let v = n - u;
    let b = feistel_byte_len(v);
    let d = b.div_ceil(4) * 4 + 4;
    let p_block = build_p_block(u, n, tweak.len());

    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut a_num = parse_decimal_u128(&digits[..u]);
    let mut b_num = parse_decimal_u128(&digits[u..]);

    for round in 0..ROUNDS {
        let m = if round % 2 == 0 { u } else { v };
        let y = ff1_round_y(&cipher, &p_block, tweak, b, d, round as u8, b_num);
        let modulus = pow10_u128(m);
        let c_num = (a_num + (y % modulus)) % modulus;
        a_num = b_num;
        b_num = c_num;
    }

    let mut out = String::with_capacity(n);
    push_padded_decimal(&mut out, a_num, u);
    push_padded_decimal(&mut out, b_num, v);
    Ok(out)
}

/// Core NIST SP 800-38G Algorithm 8 (`FF1.Decrypt`) — strictly test-only to verify
/// NIST vectors and mathematical bijectivity without exposing decryption in production.
#[cfg(test)]
pub(crate) fn decrypt_decimal_raw(
    key: &[u8; 32],
    tweak: &[u8],
    digits: &str,
) -> std::result::Result<String, &'static str> {
    let n = digits.len();
    if !(FF1_MIN_DIGITS..=FF1_MAX_STRING_DIGITS).contains(&n) {
        return Err("FF1 input length must be between 6 and 36 decimal digits");
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err("FF1 input must contain only ASCII decimal digits");
    }

    let u = n / 2;
    let v = n - u;
    let b = feistel_byte_len(v);
    let d = b.div_ceil(4) * 4 + 4;
    let p_block = build_p_block(u, n, tweak.len());

    let cipher = Aes256::new(GenericArray::from_slice(key));
    let mut a_num = parse_decimal_u128(&digits[..u]);
    let mut b_num = parse_decimal_u128(&digits[u..]);

    for round in (0..ROUNDS).rev() {
        let m = if round % 2 == 0 { u } else { v };
        let y = ff1_round_y(&cipher, &p_block, tweak, b, d, round as u8, a_num);
        let modulus = pow10_u128(m);
        let c_num = (b_num + modulus - (y % modulus)) % modulus;
        b_num = a_num;
        a_num = c_num;
    }

    let mut out = String::with_capacity(n);
    push_padded_decimal(&mut out, a_num, u);
    push_padded_decimal(&mut out, b_num, v);
    Ok(out)
}

/// Exact `ceil(ceil(v * log2(10)) / 8)` for `1 <= v <= 18` without floating-point inaccuracy.
fn feistel_byte_len(v: usize) -> usize {
    let max_val = 10u64.pow(v as u32) - 1;
    let bits = (u64::BITS - max_val.leading_zeros()) as usize;
    bits.div_ceil(8)
}

/// NIST SP 800-38G Algorithm 7 Step 5 initial 16-byte block `P`:
/// `P = [1]^1 || [2]^1 || [1]^1 || [radix]^3 || [10]^1 || [u mod 256]^1 || [n]^4 || [t]^4`.
fn build_p_block(u: usize, n: usize, t: usize) -> [u8; 16] {
    let mut p = [0u8; 16];
    p[0] = 1;
    p[1] = 2;
    p[2] = 1;
    let radix_be = RADIX.to_be_bytes();
    p[3] = radix_be[1];
    p[4] = radix_be[2];
    p[5] = radix_be[3];
    p[6] = 10;
    p[7] = (u % 256) as u8;
    p[8..12].copy_from_slice(&(n as u32).to_be_bytes());
    p[12..16].copy_from_slice(&(t as u32).to_be_bytes());
    p
}

/// Compute round value `y = NUM_256(S)` using streaming zero-allocation AES-256-CBC-MAC.
///
/// For `v <= 18` decimal digits, `b <= 8` and `d <= 12 <= 16`, so `S` is simply `R[..d]`.
fn ff1_round_y(
    cipher: &Aes256,
    p_block: &[u8; 16],
    tweak: &[u8],
    b: usize,
    d: usize,
    round: u8,
    half_num: u128,
) -> u128 {
    debug_assert!(b <= 8 && d <= 16);

    let mut mac = CbcMac::new(cipher);
    mac.update(p_block);
    mac.update(tweak);

    let pad_len = (16 - ((tweak.len() + b + 1) % 16)) % 16;
    let zeros = [0u8; 16];
    if pad_len > 0 {
        mac.update(&zeros[..pad_len]);
    }

    mac.update(&[round]);

    let num_be = half_num.to_be_bytes();
    mac.update(&num_be[16 - b..]);

    let r = mac.finalize();
    let mut y = 0u128;
    for &byte in &r[..d] {
        y = (y << 8) | u128::from(byte);
    }
    y
}

struct CbcMac<'a> {
    cipher: &'a Aes256,
    state: [u8; 16],
    buf: [u8; 16],
    pos: usize,
}

impl<'a> CbcMac<'a> {
    fn new(cipher: &'a Aes256) -> Self {
        Self {
            cipher,
            state: [0u8; 16],
            buf: [0u8; 16],
            pos: 0,
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            let take = (16 - self.pos).min(input.len());
            self.buf[self.pos..self.pos + take].copy_from_slice(&input[..take]);
            self.pos += take;
            input = &input[take..];

            if self.pos == 16 {
                for (s, &x) in self.state.iter_mut().zip(self.buf.iter()) {
                    *s ^= x;
                }
                self.cipher
                    .encrypt_block(GenericArray::from_mut_slice(&mut self.state));
                self.pos = 0;
            }
        }
    }

    fn finalize(self) -> [u8; 16] {
        debug_assert_eq!(self.pos, 0, "CBC-MAC input must be block-aligned");
        self.state
    }
}

fn parse_decimal_u128(s: &str) -> u128 {
    let mut acc = 0u128;
    for b in s.bytes() {
        acc = acc * 10 + u128::from(b - b'0');
    }
    acc
}

fn pow10_u128(exp: usize) -> u128 {
    10u128.pow(exp as u32)
}

fn push_padded_decimal(out: &mut String, val: u128, width: usize) {
    let mut buf = [b'0'; 20];
    let mut v = val;
    for slot in buf[..width].iter_mut().rev() {
        *slot = b'0' + (v % 10) as u8;
        v /= 10;
    }
    for &ch in &buf[..width] {
        out.push(ch as char);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        assert_eq!(hex.len() % 2, 0);
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn nist_sp800_38g_ff1_aes256_radix10_vectors() {
        let key_vec =
            decode_hex("2B7E151628AED2A6ABF7158809CF4F3CEF4359D8D580AA4F7F036D6F04FC6A94");
        let key: [u8; 32] = key_vec.try_into().unwrap();

        // NIST SP 800-38G FF1-AES256, radix = 10, empty tweak
        let ct_empty = encrypt_decimal_raw(&key, b"", "0123456789").unwrap();
        assert_eq!(ct_empty, "6657667009");
        assert_eq!(
            decrypt_decimal_raw(&key, b"", &ct_empty).unwrap(),
            "0123456789"
        );

        // NIST SP 800-38G FF1-AES256, radix = 10, 10-byte tweak 0x39383736353433323130
        let tweak = decode_hex("39383736353433323130");
        let ct_tweak = encrypt_decimal_raw(&key, &tweak, "0123456789").unwrap();
        assert_eq!(ct_tweak, "1001623463");
        assert_eq!(
            decrypt_decimal_raw(&key, &tweak, &ct_tweak).unwrap(),
            "0123456789"
        );
    }

    #[test]
    fn ff1_is_bijective_and_preserves_width_across_bounds() {
        let key = [0x42u8; 32];
        let tweak = b"bijection-test-tweak";

        // 10,000 distinct 6-digit inputs -> 10,000 distinct 6-digit outputs + exact round-trip
        let mut seen = HashSet::with_capacity(10_000);
        for i in 0..10_000u32 {
            let pt = format!("{i:06}");
            let ct = encrypt_decimal_raw(&key, tweak, &pt).unwrap();
            assert_eq!(ct.len(), 6);
            assert!(seen.insert(ct.clone()), "collision on input {pt} -> {ct}");
            assert_eq!(decrypt_decimal_raw(&key, tweak, &ct).unwrap(), pt);
        }

        // Test boundary lengths: 6, 7 (odd), 18, 19 (odd), 36 (max)
        for sample in [
            "000000",
            "0000123",
            "001234567890123456",
            "9876543210987654321",
            "000123456789012345678901234567890123",
        ] {
            let ct = encrypt_decimal_raw(&key, tweak, sample).unwrap();
            assert_eq!(ct.len(), sample.len());
            assert_eq!(decrypt_decimal_raw(&key, tweak, &ct).unwrap(), sample);
        }
    }

    #[test]
    fn ff1_rejects_out_of_range_lengths_and_non_digits() {
        let key = [0x11u8; 32];
        assert!(encrypt_decimal_raw(&key, b"", "12345").is_err()); // < 6
        assert!(encrypt_decimal_raw(&key, b"", &"9".repeat(37)).is_err()); // > 36
        assert!(encrypt_decimal_raw(&key, b"", "12345a").is_err());
        assert!(encrypt_decimal_raw(&key, b"", "-123456").is_err());
    }

    #[test]
    fn ff1_domain_separation_isolates_namespaces_and_salts() {
        let s1 = Salt::from_bytes((0u8..32).collect(), false).unwrap().0;
        let s2 = Salt::from_bytes((1u8..33).collect(), false).unwrap().0;

        let a =
            encrypt_decimal_with_salt(&s1, "ns_a", CanonicalType::String, "0012345678").unwrap();
        let b =
            encrypt_decimal_with_salt(&s1, "ns_b", CanonicalType::String, "0012345678").unwrap();
        let c =
            encrypt_decimal_with_salt(&s2, "ns_a", CanonicalType::String, "0012345678").unwrap();
        let d =
            encrypt_decimal_with_salt(&s1, "ns_a", CanonicalType::Integer, "0012345678").unwrap();

        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}
