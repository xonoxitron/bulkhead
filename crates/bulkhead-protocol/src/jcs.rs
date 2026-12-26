//! RFC 8785 JSON Canonicalization Scheme (JCS) and domain-separated Ed25519 helpers.
//!
//! Matches the locked RFC 8785 / ES6 canonical JSON reference implementation:
//! - Keys sorted by UTF-16 code units (`a.encode_utf16().cmp(b.encode_utf16())`)
//! - Zero insignificant whitespace
//! - Minimal RFC 8785 string escaping
//! - Exact ECMAScript ES6 finite number formatting via `ryu-js = "1.0"` (`-0.0` -> `0`)
//! - Ed25519 verification strictly via `ed25519_dalek::VerifyingKey::verify_strict`

use std::fmt::{self, Write as _};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::ser::{
    self, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant, SerializeTuple,
    SerializeTupleStruct, SerializeTupleVariant,
};
use serde::Serialize;
use serde_json::{Map, Number, Value};
use sha2::{Digest as _, Sha256};

use crate::error::ProtocolError;

/// Prefix for single-key Ed25519 signatures encoded as unpadded RFC 4648 §5 Base64URL.
pub const ED25519_SIG_PREFIX: &str = "ed25519:base64url:";

/// Exact ASCII character length of an unpadded Base64URL-encoded 64-byte Ed25519 signature.
pub const ED25519_B64URL_SIG_LEN: usize = 86;

/// Convert any `Serialize` value to a `serde_json::Value` while strictly rejecting
/// non-finite floats (`NaN`, `±Infinity`) with [`ProtocolError::JcsNonFiniteNumber`]
/// instead of `serde_json::to_value`'s default conversion to `null`.
fn to_strict_jcs_value<T: Serialize>(value: &T) -> Result<Value, ProtocolError> {
    value.serialize(JcsValueSerializer).map_err(|e| e.0)
}

/// Canonicalize any `Serialize` value into an RFC 8785 JCS UTF-8 string.
pub fn canonicalize_jcs<T: Serialize>(value: &T) -> Result<String, ProtocolError> {
    let val = to_strict_jcs_value(value)?;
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
    let mut val = to_strict_jcs_value(value)?;
    let obj = val
        .as_object_mut()
        .ok_or(ProtocolError::ExpectedJsonObject)?;
    for key in excluded_keys {
        obj.remove(*key);
    }
    canonicalize_jcs_value(&val)
}

#[derive(Debug)]
struct JcsSerError(ProtocolError);

impl fmt::Display for JcsSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for JcsSerError {}

impl ser::Error for JcsSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(ProtocolError::JcsSerialize(msg.to_string()))
    }
}

struct JcsValueSerializer;

impl ser::Serializer for JcsValueSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    type SerializeSeq = JcsSeqSerializer;
    type SerializeTuple = JcsSeqSerializer;
    type SerializeTupleStruct = JcsSeqSerializer;
    type SerializeTupleVariant = JcsTupleVariantSerializer;
    type SerializeMap = JcsMapSerializer;
    type SerializeStruct = JcsMapSerializer;
    type SerializeStructVariant = JcsStructVariantSerializer;

    fn serialize_bool(self, v: bool) -> Result<Value, Self::Error> {
        Ok(Value::Bool(v))
    }

    fn serialize_i8(self, v: i8) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i16(self, v: i16) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i32(self, v: i32) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i64(self, v: i64) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_i128(self, v: i128) -> Result<Value, Self::Error> {
        if let Ok(i) = i64::try_from(v) {
            Ok(Value::Number(i.into()))
        } else if let Ok(u) = u64::try_from(v) {
            Ok(Value::Number(u.into()))
        } else {
            Err(JcsSerError(ProtocolError::JcsUnsupportedNumber))
        }
    }

    fn serialize_u8(self, v: u8) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u16(self, v: u16) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u32(self, v: u32) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u64(self, v: u64) -> Result<Value, Self::Error> {
        Ok(Value::Number(v.into()))
    }

    fn serialize_u128(self, v: u128) -> Result<Value, Self::Error> {
        u64::try_from(v)
            .map(|u| Value::Number(u.into()))
            .map_err(|_| JcsSerError(ProtocolError::JcsUnsupportedNumber))
    }

    fn serialize_f32(self, v: f32) -> Result<Value, Self::Error> {
        if !v.is_finite() {
            return Err(JcsSerError(ProtocolError::JcsNonFiniteNumber));
        }
        self.serialize_f64(f64::from(v))
    }

    fn serialize_f64(self, v: f64) -> Result<Value, Self::Error> {
        if !v.is_finite() {
            return Err(JcsSerError(ProtocolError::JcsNonFiniteNumber));
        }
        Number::from_f64(v)
            .map(Value::Number)
            .ok_or(JcsSerError(ProtocolError::JcsNonFiniteNumber))
    }

    fn serialize_char(self, v: char) -> Result<Value, Self::Error> {
        Ok(Value::String(v.to_string()))
    }

    fn serialize_str(self, v: &str) -> Result<Value, Self::Error> {
        Ok(Value::String(v.to_owned()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Value, Self::Error> {
        Ok(Value::Array(
            v.iter().map(|&b| Value::Number(b.into())).collect(),
        ))
    }

    fn serialize_none(self) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Value, Self::Error> {
        Ok(Value::Null)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Value, Self::Error> {
        Ok(Value::String(variant.to_owned()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Value, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Value, Self::Error> {
        let mut map = Map::new();
        map.insert(variant.to_owned(), value.serialize(self)?);
        Ok(Value::Object(map))
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(JcsSeqSerializer {
            vec: Vec::with_capacity(len.unwrap_or(0)),
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(JcsTupleVariantSerializer {
            name: variant.to_owned(),
            vec: Vec::with_capacity(len),
        })
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(JcsMapSerializer {
            map: Map::new(),
            next_key: None,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(JcsMapSerializer {
            map: Map::new(),
            next_key: None,
        })
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(JcsStructVariantSerializer {
            name: variant.to_owned(),
            map: Map::new(),
        })
    }
}

struct JcsSeqSerializer {
    vec: Vec<Value>,
}

impl SerializeSeq for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.vec.push(value.serialize(JcsValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Array(self.vec))
    }
}

impl SerializeTuple for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        SerializeSeq::end(self)
    }
}

impl SerializeTupleStruct for JcsSeqSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<Value, Self::Error> {
        SerializeSeq::end(self)
    }
}

struct JcsTupleVariantSerializer {
    name: String,
    vec: Vec<Value>,
}

impl SerializeTupleVariant for JcsTupleVariantSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.vec.push(value.serialize(JcsValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Self::Error> {
        let mut map = Map::new();
        map.insert(self.name, Value::Array(self.vec));
        Ok(Value::Object(map))
    }
}

struct JcsMapSerializer {
    map: Map<String, Value>,
    next_key: Option<String>,
}

impl SerializeMap for JcsMapSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.next_key = Some(key.serialize(JcsMapKeySerializer)?);
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let key = self.next_key.take().ok_or_else(|| {
            JcsSerError(ProtocolError::JcsSerialize(
                "serialize_value called before serialize_key".to_owned(),
            ))
        })?;
        self.map.insert(key, value.serialize(JcsValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Object(self.map))
    }
}

impl SerializeStruct for JcsMapSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.map
            .insert(key.to_owned(), value.serialize(JcsValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Self::Error> {
        Ok(Value::Object(self.map))
    }
}

struct JcsStructVariantSerializer {
    name: String,
    map: Map<String, Value>,
}

impl SerializeStructVariant for JcsStructVariantSerializer {
    type Ok = Value;
    type Error = JcsSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        self.map
            .insert(key.to_owned(), value.serialize(JcsValueSerializer)?);
        Ok(())
    }

    fn end(self) -> Result<Value, Self::Error> {
        let mut outer = Map::new();
        outer.insert(self.name, Value::Object(self.map));
        Ok(Value::Object(outer))
    }
}

struct JcsMapKeySerializer;

fn key_must_be_string() -> JcsSerError {
    JcsSerError(ProtocolError::JcsSerialize(
        "JSON object key must be a string".to_owned(),
    ))
}

impl ser::Serializer for JcsMapKeySerializer {
    type Ok = String;
    type Error = JcsSerError;

    type SerializeSeq = ser::Impossible<String, JcsSerError>;
    type SerializeTuple = ser::Impossible<String, JcsSerError>;
    type SerializeTupleStruct = ser::Impossible<String, JcsSerError>;
    type SerializeTupleVariant = ser::Impossible<String, JcsSerError>;
    type SerializeMap = ser::Impossible<String, JcsSerError>;
    type SerializeStruct = ser::Impossible<String, JcsSerError>;
    type SerializeStructVariant = ser::Impossible<String, JcsSerError>;

    fn serialize_bool(self, v: bool) -> Result<String, Self::Error> {
        Ok(if v { "true" } else { "false" }.to_owned())
    }

    fn serialize_i8(self, v: i8) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i16(self, v: i16) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i32(self, v: i32) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i64(self, v: i64) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_i128(self, v: i128) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u8(self, v: u8) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u16(self, v: u16) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u32(self, v: u32) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u64(self, v: u64) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_u128(self, v: u128) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_f32(self, _v: f32) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_f64(self, _v: f64) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_char(self, v: char) -> Result<String, Self::Error> {
        Ok(v.to_string())
    }

    fn serialize_str(self, v: &str) -> Result<String, Self::Error> {
        Ok(v.to_owned())
    }

    fn serialize_bytes(self, _v: &[u8]) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_none(self) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<String, Self::Error> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<String, Self::Error> {
        Ok(variant.to_owned())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<String, Self::Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _value: &T,
    ) -> Result<String, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(key_must_be_string())
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(key_must_be_string())
    }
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

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;

    use serde::Serialize;

    use super::*;

    /// Ed25519 group order L in little-endian 32 bytes.
    const ED25519_ORDER_L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    /// Add group order L to the scalar S half of a 64-byte Ed25519 signature (creating a
    /// non-canonical malleable signature with S' = S + L >= L).
    pub(crate) fn malleable_sig_add_l(sig_bytes: [u8; 64]) -> [u8; 64] {
        let mut out = sig_bytes;
        let mut carry: u16 = 0;
        for i in 0..32 {
            let sum = u16::from(out[32 + i]) + u16::from(ED25519_ORDER_L[i]) + carry;
            out[32 + i] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        assert_eq!(carry, 0, "S + L must fit in 256 bits since S < L < 2^253");
        out
    }

    /// Small-order (identity) compressed Curve25519 point: y = 1.
    pub(crate) fn small_order_identity_vk() -> VerifyingKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x01;
        VerifyingKey::from_bytes(&bytes).expect("identity point is valid curve point")
    }

    /// Forged `(R = identity, S = 0)` signature that satisfies `[0]B = I = I + [k]I` on
    /// non-strict Ed25519 implementations when verified with the identity public key.
    pub(crate) fn identity_forged_sig_bytes() -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[0] = 0x01;
        sig
    }

    #[derive(Serialize)]
    struct FloatHolder {
        val: f64,
        sig: String,
    }

    #[derive(Serialize)]
    struct Float32Holder {
        val: f32,
    }

    #[test]
    fn jcs_rejects_non_finite_floats_in_structs_and_primitives() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(matches!(
                canonicalize_jcs(&bad),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
            let holder = FloatHolder {
                val: bad,
                sig: String::new(),
            };
            assert!(matches!(
                canonicalize_jcs(&holder),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
            assert!(matches!(
                canonicalize_without_fields(&holder, &["sig"]),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
            assert!(matches!(
                canonicalize_jcs(&vec![1.0_f64, bad]),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
        }

        for bad32 in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            assert!(matches!(
                canonicalize_jcs(&bad32),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
            assert!(matches!(
                canonicalize_jcs(&Float32Holder { val: bad32 }),
                Err(ProtocolError::JcsNonFiniteNumber)
            ));
        }
    }

    #[test]
    fn jcs_negative_zero_and_es6_number_formatting() {
        assert_eq!(canonicalize_jcs(&-0.0_f64).expect("neg zero f64"), "0");
        assert_eq!(canonicalize_jcs(&-0.0_f32).expect("neg zero f32"), "0");
        assert_eq!(canonicalize_jcs(&0.0_f64).expect("pos zero f64"), "0");
        assert_eq!(
            canonicalize_jcs(&i64::MIN).expect("i64 min"),
            "-9223372036854775808"
        );
        assert_eq!(
            canonicalize_jcs(&u64::MAX).expect("u64 max"),
            "18446744073709551615"
        );
        assert_eq!(
            canonicalize_jcs(&1e20_f64).expect("1e20"),
            "100000000000000000000"
        );
        assert_eq!(canonicalize_jcs(&1e21_f64).expect("1e21"), "1e+21");
        assert_eq!(canonicalize_jcs(&1e-6_f64).expect("1e-6"), "0.000001");
        assert_eq!(canonicalize_jcs(&1e-7_f64).expect("1e-7"), "1e-7");
        assert_eq!(
            canonicalize_jcs(&f64::MIN_POSITIVE).expect("min positive"),
            "2.2250738585072014e-308"
        );
        assert_eq!(
            canonicalize_jcs(&f64::MAX).expect("f64 max"),
            "1.7976931348623157e+308"
        );
        // Parsed JSON -0.0 and -0 normalize to "0"
        let parsed_neg_zero: Value = serde_json::from_str("-0.0").expect("parse -0.0");
        assert_eq!(canonicalize_jcs_value(&parsed_neg_zero).expect("jcs"), "0");
        let parsed_neg_int_zero: Value = serde_json::from_str("-0").expect("parse -0");
        assert_eq!(
            canonicalize_jcs_value(&parsed_neg_int_zero).expect("jcs"),
            "0"
        );

        // Out-of-range u128/i128 returns clean error, never panics
        assert!(matches!(
            canonicalize_jcs(&u128::MAX),
            Err(ProtocolError::JcsUnsupportedNumber)
        ));
        assert!(matches!(
            canonicalize_jcs(&i128::MIN),
            Err(ProtocolError::JcsUnsupportedNumber)
        ));
    }

    #[test]
    fn jcs_empty_unicode_surrogate_edge_and_control_chars() {
        assert_eq!(
            canonicalize_jcs(&serde_json::json!({})).expect("empty obj"),
            "{}"
        );
        assert_eq!(
            canonicalize_jcs(&serde_json::json!([])).expect("empty arr"),
            "[]"
        );
        assert_eq!(canonicalize_jcs(&"").expect("empty str"), "\"\"");

        // All ASCII control chars 0x00..0x20, plus quotes, backslash, unescaped slash, non-ASCII
        let ctrl = "\u{0000}\u{0008}\t\n\u{000C}\r\u{001F}\"/\\日本語🚀";
        assert_eq!(
            canonicalize_jcs(&ctrl).expect("ctrl"),
            "\"\\u0000\\b\\t\\n\\f\\r\\u001f\\\"/\\\\日本語🚀\""
        );

        // UTF-16 code unit ordering across the BMP/surrogate boundary:
        // U+D7FF (0xD7FF) < U+10000 (0xD800 0xDC00) < U+10FFFF (0xDBFF 0xDFFF)
        //   < U+E000 (0xE000) < U+FFFF (0xFFFF)
        let mut map = BTreeMap::new();
        map.insert("\u{FFFF}", 5);
        map.insert("\u{E000}", 4);
        map.insert("\u{10FFFF}", 3);
        map.insert("\u{10000}", 2);
        map.insert("\u{D7FF}", 1);
        let jcs = canonicalize_jcs(&map).expect("utf16 sort");
        assert_eq!(
            jcs,
            "{\"\u{D7FF}\":1,\"\u{10000}\":2,\"\u{10FFFF}\":3,\"\u{E000}\":4,\"\u{FFFF}\":5}"
        );

        // RFC 8785 §3.2.3 official sorting test vector
        let rfc_vec: Value = serde_json::from_str(
            r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","1":"One","baseball":"Baseball","\u0080":"Control","\ud83d\ude00":"Emoji: Grinning Face","\ufb33":"Hebrew Letter Dalet With Dagesh","\u00f6":"Latin Small Letter O With Diaeresis"}"#,
        )
        .expect("parse rfc vector");
        let rfc_jcs = canonicalize_jcs_value(&rfc_vec).expect("rfc jcs");
        let expected_order = [
            "\"\\r\":",
            "\"1\":",
            "\"baseball\":",
            "\"\u{0080}\":",
            "\"\u{00f6}\":",
            "\"\u{20ac}\":",
            "\"\u{1f600}\":",
            "\"\u{fb33}\":",
        ];
        let mut last_pos = 0usize;
        for token in expected_order {
            let pos = rfc_jcs
                .find(token)
                .expect("expected RFC 8785 key token missing");
            assert!(
                pos >= last_pos,
                "key `{token}` out of UTF-16 order in `{rfc_jcs}`"
            );
            last_pos = pos;
        }

        // Malformed JSON inputs (lone surrogate, truncated, trailing comma) rejected cleanly
        assert!(serde_json::from_str::<Value>("\"\\uD800\"").is_err());
        assert!(serde_json::from_str::<Value>("\"\\uDFFF\"").is_err());
        assert!(serde_json::from_str::<Value>("{\"a\":1,}").is_err());
        assert!(serde_json::from_str::<Value>("").is_err());

        // Non-object passed to canonicalize_without_fields returns ExpectedJsonObject
        assert!(matches!(
            canonicalize_without_fields(&vec![1, 2, 3], &["sig"]),
            Err(ProtocolError::ExpectedJsonObject)
        ));
    }

    #[test]
    fn jcs_hex_digest_and_ed25519_strict_malleability_and_small_order_rejection() {
        // Hex validation edge cases
        assert!(!is_lowercase_hex_len("", 1));
        assert!(is_lowercase_hex_len("", 0));
        assert!(!is_lowercase_hex_len("abc", 4)); // odd / short
        assert!(!is_lowercase_hex_len("abCd", 4)); // uppercase
        assert!(!is_lowercase_hex_len("abcg", 4)); // non-hex
        assert!(!is_lowercase_hex_len("ab/0", 4)); // ASCII just before '0'
        assert!(!is_lowercase_hex_len("ab:0", 4)); // ASCII just after '9'
        assert!(!is_lowercase_hex_len("ab`0", 4)); // ASCII just before 'a'
        assert!(!is_lowercase_hex_len("éé", 4)); // 4 UTF-8 bytes, non-ASCII!
        assert!(is_lowercase_hex_len("0123456789abcdef", 16));

        let valid64 = "a".repeat(64);
        assert!(is_valid_blake3_digest(&format!("blake3:{valid64}")));
        assert!(!is_valid_blake3_digest(&format!("sha256:{valid64}")));
        assert!(!is_valid_blake3_digest(&format!(
            "blake3:{}",
            "A".repeat(64)
        )));
        assert!(!is_valid_blake3_digest(&format!(
            "blake3:{}",
            "a".repeat(63)
        )));
        assert!(!is_valid_blake3_digest(&format!(
            "blake3:{}",
            "a".repeat(65)
        )));
        assert!(is_valid_sha256_digest(&format!("sha256:{valid64}")));
        assert!(!is_valid_sha256_digest(&format!("blake3:{valid64}")));

        // Signature string encoding edge cases
        assert!(matches!(
            decode_ed25519_sig_str("not-a-prefix"),
            Err(ProtocolError::MalformedSignature(_))
        ));
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}", "A".repeat(85))),
            Err(ProtocolError::MalformedSignature(_))
        ));
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}", "A".repeat(87))),
            Err(ProtocolError::MalformedSignature(_))
        ));
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}+", "A".repeat(85))),
            Err(ProtocolError::MalformedSignature(_))
        ));
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}/", "A".repeat(85))),
            Err(ProtocolError::MalformedSignature(_))
        ));
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}=", "A".repeat(85))),
            Err(ProtocolError::MalformedSignature(_))
        ));
        // Non-canonical trailing bits in 86th base64url char ('B' = 0b000001 has nonzero trailing bits)
        assert!(matches!(
            decode_ed25519_sig_str(&format!("{ED25519_SIG_PREFIX}{}B", "A".repeat(85))),
            Err(ProtocolError::Base64(_))
        ));

        // Ed25519 verify_strict rejects malleable signature (S' = S + L >= L)
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let vk = sk.verifying_key();
        let payload = serde_json::json!({"msg": "hello", "sig": ""});
        let valid_sig = sign_domain_jcs(b"test.domain\0", &payload, &["sig"], &sk).expect("sign");
        verify_domain_jcs(b"test.domain\0", &payload, &["sig"], &valid_sig, &vk).expect("valid");

        let raw_sig = decode_ed25519_sig_str(&valid_sig)
            .expect("decode")
            .to_bytes();
        let malleable_raw = malleable_sig_add_l(raw_sig);
        let malleable_str = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(malleable_raw)
        );
        assert!(matches!(
            verify_domain_jcs(b"test.domain\0", &payload, &["sig"], &malleable_str, &vk),
            Err(ProtocolError::InvalidSignature)
        ));

        // Ed25519 verify_strict rejects small-order public key with forged (R = identity, S = 0)
        let small_vk = small_order_identity_vk();
        let forged_sig_str = format!(
            "{ED25519_SIG_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(identity_forged_sig_bytes())
        );
        assert!(matches!(
            verify_domain_jcs(
                b"test.domain\0",
                &payload,
                &["sig"],
                &forged_sig_str,
                &small_vk
            ),
            Err(ProtocolError::InvalidSignature)
        ));
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        fn arb_unicode_key() -> impl Strategy<Value = String> {
            let char_strat = prop_oneof![
                prop::char::range('a', 'z'),
                prop::char::range('0', '9'),
                Just('_'),
                Just('\u{00E9}'),
                Just('\u{D7FF}'),
                Just('\u{E000}'),
                Just('\u{FFFD}'),
                Just('\u{10000}'),
                Just('\u{1F600}'),
            ];
            proptest::collection::vec(char_strat, 1..10)
                .prop_map(|chars| chars.into_iter().collect())
        }

        fn arb_leaf_value() -> impl Strategy<Value = Value> {
            prop_oneof![
                Just(Value::Null),
                any::<bool>().prop_map(Value::Bool),
                (-1_000_000i64..=1_000_000i64).prop_map(|n| Value::Number(n.into())),
                (-10_000i32..=10_000i32).prop_map(|n| {
                    let f = f64::from(n) / 100.0;
                    Value::Number(Number::from_f64(f).unwrap_or_else(|| 0.into()))
                }),
                arb_unicode_key().prop_map(Value::String),
            ]
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 128,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_jcs_key_permutation_determinism_and_idempotence(
                pairs in proptest::collection::vec((arb_unicode_key(), arb_leaf_value()), 1..16),
                rot in 0usize..16,
            ) {
                // Deduplicate keys keeping first occurrence so all permutations define the same JSON object.
                let mut unique: Vec<(String, Value)> = Vec::new();
                for (k, v) in pairs {
                    if !unique.iter().any(|(ek, _)| ek == &k) {
                        unique.push((k, v));
                    }
                }

                let mut map_fwd = Map::new();
                for (k, v) in &unique {
                    map_fwd.insert(k.clone(), v.clone());
                }
                let mut map_rev = Map::new();
                for (k, v) in unique.iter().rev() {
                    map_rev.insert(k.clone(), v.clone());
                }
                let mut map_rot = Map::new();
                let shift = rot % unique.len();
                for i in 0..unique.len() {
                    let (k, v) = &unique[(i + shift) % unique.len()];
                    map_rot.insert(k.clone(), v.clone());
                }

                let jcs_fwd = canonicalize_jcs_value(&Value::Object(map_fwd)).expect("fwd");
                let jcs_rev = canonicalize_jcs_value(&Value::Object(map_rev)).expect("rev");
                let jcs_rot = canonicalize_jcs_value(&Value::Object(map_rot)).expect("rot");

                prop_assert_eq!(&jcs_fwd, &jcs_rev);
                prop_assert_eq!(&jcs_fwd, &jcs_rot);

                // Valid JSON round-trip & strict idempotence
                let reparsed: Value = serde_json::from_str(&jcs_fwd).expect("valid json");
                let jcs_again = canonicalize_jcs_value(&reparsed).expect("idempotent");
                prop_assert_eq!(jcs_fwd, jcs_again);
            }

            #[test]
            fn prop_jcs_utf16_code_unit_key_sort_order(
                keys in proptest::collection::vec(arb_unicode_key(), 2..16),
            ) {
                let mut unique: Vec<(usize, String)> = Vec::new();
                for k in keys {
                    if !unique.iter().any(|(_, ek)| ek == &k) {
                        let idx = unique.len();
                        unique.push((idx, k));
                    }
                }
                prop_assume!(unique.len() >= 2);

                let mut map = Map::new();
                for (idx, k) in &unique {
                    map.insert(k.clone(), Value::Number((*idx as u64).into()));
                }
                let jcs = canonicalize_jcs_value(&Value::Object(map)).expect("jcs");

                unique.sort_by(|(_, a), (_, b)| a.encode_utf16().cmp(b.encode_utf16()));

                let mut expected = String::from("{");
                for (pos, (idx, k)) in unique.iter().enumerate() {
                    if pos > 0 {
                        expected.push(',');
                    }
                    let key_json = canonicalize_jcs_value(&Value::String(k.clone())).expect("key");
                    expected.push_str(&key_json);
                    expected.push(':');
                    let _ = write!(expected, "{idx}");
                }
                expected.push('}');
                prop_assert_eq!(jcs, expected);
            }

            #[test]
            fn prop_jcs_numbers_and_domain_ed25519_roundtrip(
                sk_seed in any::<[u8; 32]>(),
                other_seed in any::<[u8; 32]>(),
                int_val in any::<i64>(),
                u_val in any::<u64>(),
                neg_zero in any::<bool>(),
                msg in arb_unicode_key(),
            ) {
                prop_assume!(sk_seed != other_seed);
                let sk = SigningKey::from_bytes(&sk_seed);
                let vk = sk.verifying_key();
                let wrong_vk = SigningKey::from_bytes(&other_seed).verifying_key();

                let f_val = if neg_zero { -0.0_f64 } else { 0.0_f64 };
                let obj = serde_json::json!({
                    "i": int_val,
                    "u": u_val,
                    "z": f_val,
                    "m": msg,
                    "sig": ""
                });
                let jcs = canonicalize_jcs_value(&obj).expect("jcs");
                prop_assert!(jcs.contains("\"z\":0"));
                prop_assert!(!jcs.contains("-0"));

                let sig = sign_domain_jcs(b"bulkhead.prop\0", &obj, &["sig"], &sk).expect("sign");
                verify_domain_jcs(b"bulkhead.prop\0", &obj, &["sig"], &sig, &vk).expect("verify");
                prop_assert!(matches!(
                    verify_domain_jcs(b"bulkhead.prop\0", &obj, &["sig"], &sig, &wrong_vk),
                    Err(ProtocolError::InvalidSignature)
                ));
                prop_assert!(matches!(
                    verify_domain_jcs(b"bulkhead.other\0", &obj, &["sig"], &sig, &vk),
                    Err(ProtocolError::InvalidSignature)
                ));
            }
        }
    }
}
