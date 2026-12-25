//! RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated Ed25519 helpers.
//!
//! Matches the locked reference implementation in `wire_contracts_v1.md`:
//! - Keys sorted by UTF-16 code units (`a.encode_utf16().cmp(b.encode_utf16())`)
//! - Zero insignificant whitespace
//! - Minimal RFC 8785 string escaping
//! - Exact ECMAScript ES6 finite number formatting via `ryu-js = "1.0"` (`-0.0` -> `0`)
//! - Ed25519 verification strictly via `ed25519_dalek::VerifyingKey::verify_strict`

use std::fmt::Write as _;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest as _, Sha256};

use crate::error::ProtocolError;

/// Prefix for single-key Ed25519 signatures encoded as unpadded RFC 4648 §5 Base64URL.
pub const ED25519_SIG_PREFIX: &str = "ed25519:base64url:";

/// Exact ASCII character length of an unpadded Base64URL-encoded 64-byte Ed25519 signature.
pub const ED25519_B64URL_SIG_LEN: usize = 86;

/// Canonicalize any `Serialize` value into an RFC 8785 JCS UTF-8 string.
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let val =
        serde_json::to_value(value).map_err(|e| ProtocolError::JcsSerialize(e.to_string()))?;
    canonicalize_jcs_value(&val)
}

/// Canonicalize an already-parsed `serde_json::Value` into an RFC 8785 JCS UTF-8 string.
pub fn canonicalize_jcs_value(val: &Value) -> Result<String, ProtocolError> {
    let mut out = String::new();
    write_jcs_value(val, &mut out)?;
    Ok(out)
}

/// Serialize `value` to a JSON object, remove top-level keys listed in `excluded_keys`,
/// and return the RFC 8785 JCS canonical string.
pub fn canonicalize_without_fields<T: Serialize>(
    value: &T,
    excluded_keys: &[&str],
) -> Result<String, ProtocolError> {
    let mut val =
        serde_json::to_value(value).map_err(|e| ProtocolError::JcsSerialize(e.to_string()))?;
    let obj = val
        .as_object_mut()
        .ok_or(ProtocolError::ExpectedJsonObject)?;
    for key in excluded_keys {
        obj.remove(*key);
    }
    canonicalize_jcs_value(&val)
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_jcs_value(val: &Value, out: &mut String) -> Result<(), ProtocolError> {
    match val {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                let _ = write!(out, "{i}");
            } else if let Some(u) = n.as_u64() {
                let _ = write!(out, "{u}");
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(ProtocolError::JcsNonFiniteNumber);
                }
                if f == 0.0 {
                    out.push('0'); // Normalizes -0.0 -> "0" per RFC 8785 §3.2.2.3
                } else {
                    let mut buf = ryu_js::Buffer::new();
                    out.push_str(buf.format_finite(f));
                }
            } else {
                return Err(ProtocolError::JcsUnsupportedNumber);
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort object property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Compute a canonical `"blake3:<64-lowercase-hex>"` digest string (71 ASCII bytes).
pub fn blake3_digest_str(data: &[u8]) -> String {
    let hash = blake3::hash(data);
    format!("blake3:{}", hex::encode(hash.as_bytes()))
}

/// Compute a canonical `"sha256:<64-lowercase-hex>"` digest string (71 ASCII bytes).
pub fn sha256_digest_str(data: &[u8]) -> String {
    let hash = Sha256::digest(data);
    format!("sha256:{}", hex::encode(hash))
}

/// Compute the canonical DSSE `keyid` for an Ed25519 verifying key:
/// `"blake3:<64-lowercase-hex-of-32B-verifying-key>"`.
pub fn ed25519_keyid(vk: &VerifyingKey) -> String {
    blake3_digest_str(vk.as_bytes())
}

/// Check that `s` consists strictly of `expected_len` lowercase ASCII hex characters `[0-9a-f]`.
pub fn is_lowercase_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Check that `s` is a canonical `"blake3:<64-lowercase-hex>"` digest string.
pub fn is_valid_blake3_digest(s: &str) -> bool {
    s.strip_prefix("blake3:")
        .is_some_and(|hex_part| is_lowercase_hex_len(hex_part, 64))
}

/// Check that `s` is a canonical `"sha256:<64-lowercase-hex>"` digest string.
pub fn is_valid_sha256_digest(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|hex_part| is_lowercase_hex_len(hex_part, 64))
}

/// Build the domain-separated signing input `domain_sep || JCS(value without excluded_keys)`.
pub fn build_domain_jcs_input<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    excluded_keys: &[&str],
) -> Result<Vec<u8>, ProtocolError> {
    let jcs = canonicalize_without_fields(value, excluded_keys)?;
    let mut input = Vec::with_capacity(domain_sep.len() + jcs.len());
    input.extend_from_slice(domain_sep);
    input.extend_from_slice(jcs.as_bytes());
    Ok(input)
}

/// Sign `domain_sep || JCS(value without excluded_keys)` and format as
/// `"ed25519:base64url:<86-char-unpadded>"`.
pub fn sign_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    excluded_keys: &[&str],
    signing_key: &SigningKey,
) -> Result<String, ProtocolError> {
    let signing_input = build_domain_jcs_input(domain_sep, value, excluded_keys)?;
    let sig = signing_key.sign(&signing_input);
    Ok(format!(
        "{ED25519_SIG_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(sig.to_bytes())
    ))
}

/// Parse an `"ed25519:base64url:<86-char-unpadded>"` wire signature string strictly.
pub fn decode_ed25519_sig_str(sig_str: &str) -> Result<Signature, ProtocolError> {
    let b64 = sig_str.strip_prefix(ED25519_SIG_PREFIX).ok_or_else(|| {
        ProtocolError::MalformedSignature(format!(
            "missing `{ED25519_SIG_PREFIX}` prefix in signature"
        ))
    })?;
    if b64.len() != ED25519_B64URL_SIG_LEN || b64.bytes().any(|b| matches!(b, b'=' | b'+' | b'/')) {
        return Err(ProtocolError::MalformedSignature(
            "expected strict 86-char unpadded Base64URL Ed25519 signature".to_owned(),
        ));
    }
    let decoded = URL_SAFE_NO_PAD.decode(b64)?;
    let raw: [u8; 64] = decoded.try_into().map_err(|_| {
        ProtocolError::MalformedSignature("decoded signature must be exactly 64 bytes".to_owned())
    })?;
    Ok(Signature::from_bytes(&raw))
}

/// Strictly verify `sig_str` (`ed25519-dalek` v2 `verify_strict`) over
/// `domain_sep || JCS(value without excluded_keys)`.
pub fn verify_domain_jcs<T: Serialize>(
    domain_sep: &[u8],
    value: &T,
    excluded_keys: &[&str],
    sig_str: &str,
    verifying_key: &VerifyingKey,
) -> Result<(), ProtocolError> {
    let sig = decode_ed25519_sig_str(sig_str)?;
    let signing_input = build_domain_jcs_input(domain_sep, value, excluded_keys)?;
    verifying_key
        .verify_strict(&signing_input, &sig)
        .map_err(|_| ProtocolError::InvalidSignature)
}
