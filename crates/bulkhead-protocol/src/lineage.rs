//! 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) binary/hex codec and SipHash-2-4 authenticator.
//!
//! Layout (16 bytes big-endian, carried as 32 lowercase ASCII hex chars):
//! - Bytes `0..8`:   `epoch_prefix` (`u64` BE: `[tenant16 | mandate32 | branch16]`)
//! - Bytes `8..12`:  `taint_c` (`u32` BE: 32-bit confidentiality compartment bitmask)
//! - Bytes `12..14`: `taint_i` (`u16` BE: integrity lattice bitmask)
//! - Bytes `14..16`: `flags` (`u16` BE: `(mac12 << 4) | (cap_bits & 0x0F)`)
//!
//! The 12-bit truncated SipHash-2-4 tag (`mac12`) is computed via `core::hash::Hasher::write`
//! (NEVER `Hash::hash`, which appends a Rust slice delimiter byte) over the exact 15-byte
//! concatenation `epoch_prefix_be[8] || taint_c_be[4] || taint_i_be[2] || cap_bits[1]`.

use core::hash::Hasher;

use serde::{Deserialize, Serialize};
use siphasher::sip::SipHasher24;
use subtle::ConstantTimeEq;

use crate::error::LineageError;

/// Exact raw byte length of `X-Caplock-Lineage`.
pub const LINEAGE_HEADER_SIZE_BYTES: usize = 16;

/// Exact lowercase ASCII hex character length of `X-Caplock-Lineage`.
pub const LINEAGE_HEX_LEN: usize = 32;

/// Canonical HTTP/1.1 header name (`x-caplock-lineage` in HTTP/2 / gRPC).
pub const LINEAGE_HEADER_NAME: &str = "X-Caplock-Lineage";

/// W3C `baggage` member key carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_BAGGAGE_KEY: &str = "caplock-lineage";

/// Subprocess environment variable carrying the 32-char lowercase hex lineage tag.
pub const LINEAGE_ENV_VAR: &str = "CAPLOCK_LINEAGE";

// === Confidentiality Compartment Bitmask (`taint_c`, u32) ===
/// Clean / no confidential compartment touched.
pub const TAINT_C_CLEAN: u32 = 0x0000_0000;
/// Personally Identifiable Information compartment.
pub const TAINT_C_PII: u32 = 0x0000_0001;
/// Cloud / IAM credentials compartment.
pub const TAINT_C_IAM_CREDS: u32 = 0x0000_0002;
/// KMS / HSM cryptographic keys compartment.
pub const TAINT_C_KMS_KEYS: u32 = 0x0000_0004;
/// Production database compartment.
pub const TAINT_C_PROD_DB: u32 = 0x0000_0008;
/// SSH private keys compartment.
pub const TAINT_C_SSH_KEYS: u32 = 0x0000_0010;
/// Financial ledger compartment.
pub const TAINT_C_FIN_LEDGER: u32 = 0x0000_0020;
/// Proprietary source code compartment.
pub const TAINT_C_PROPRIETARY_SRC: u32 = 0x0000_0040;
/// Healthcare Protected Health Information (PHI) compartment.
pub const TAINT_C_HEALTH_PHI: u32 = 0x0000_0080;

// === Integrity Lattice Bitmask (`taint_i`, u16) ===
/// Out-of-band `IntentSeal/v1` or trusted root origin.
pub const TAINT_I_ROOT: u16 = 0x0001;
/// Verified `BuildTrustBundle/v1` signed workload.
pub const TAINT_I_SIGNED: u16 = 0x0002;
/// Internal database / internal store read.
pub const TAINT_I_INTERNAL_DB: u16 = 0x0004;
/// Untrusted external content (web, email, issue, untrusted MCP payload).
pub const TAINT_I_UNTRUSTED: u16 = 0x0008;
/// Confirmed taint / Hard Context Split violation (`taint_c != 0 && I_UNTRUSTED`).
pub const TAINT_I_VIOLATION: u16 = 0x8000;

// === Capability Bits (`flags & 0x000F`, u8) ===
/// Request lineage originated from an out-of-band `IntentSeal/v1`.
pub const FLAG_OOB_SEAL: u8 = 0x01;
/// Request carried a verified single-use `EBDP/v1` permit.
pub const FLAG_EBDP_OK: u8 = 0x02;
/// Workload executes inside an ephemeral sandbox (`caplock-sandbox` / CoW cage).
pub const FLAG_SANDBOXED: u8 = 0x04;
/// Passive `CHeaT` canary tripwire is armed on this lineage.
pub const FLAG_CANARY_ON: u8 = 0x08;

/// Decoded 16-byte `X-Caplock-Lineage` (`LineageTaint/v1`) provenance and taint tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LineageTaintV1 {
    /// 64-bit lineage epoch prefix (`[tenant_epoch_low16 | mandate_hash32 | branch_prefix16]`).
    pub epoch_prefix: u64,
    /// 32-bit confidentiality compartment bitmask (lattice join = bitwise OR).
    pub taint_c: u32,
    /// 16-bit integrity lattice bitmask (lattice join = bitwise OR).
    pub taint_i: u16,
    /// Low 4 capability bits (`0x00..=0x0F`).
    pub cap_bits: u8,
}

/// Alias matching the exact identifier used in `wire_contracts_v1.md` §3.2.
pub type LineageTaint = LineageTaintV1;

impl LineageTaintV1 {
    /// Construct a new `LineageTaintV1` tag, masking `cap_bits` to the low 4 bits (`0x0F`).
    #[must_use]
    pub const fn new(epoch_prefix: u64, taint_c: u32, taint_i: u16, cap_bits: u8) -> Self {
        Self {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits: cap_bits & 0x0F,
        }
    }

    /// Extract the 16-bit low tenant epoch component (`epoch_prefix[63..48]`).
    #[must_use]
    pub const fn tenant_epoch_low16(&self) -> u16 {
        (self.epoch_prefix >> 48) as u16
    }

    /// Extract the 32-bit mandate hash prefix (`epoch_prefix[47..16]`).
    #[must_use]
    pub const fn mandate_hash32(&self) -> u32 {
        ((self.epoch_prefix >> 16) & 0xFFFF_FFFF) as u32
    }

    /// Extract the 16-bit delegation branch prefix (`epoch_prefix[15..0]`).
    #[must_use]
    pub const fn branch_prefix16(&self) -> u16 {
        (self.epoch_prefix & 0xFFFF) as u16
    }

    /// Format `epoch_prefix` as the canonical 16-character lowercase big-endian hex string.
    #[must_use]
    pub fn epoch_prefix_hex(&self) -> String {
        format!("{:016x}", self.epoch_prefix)
    }

    /// Returns `true` if the Hard Context Split invariant is violated:
    /// `taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0` or `TAINT_I_VIOLATION` is set.
    #[must_use]
    pub const fn is_hard_context_split_violation(&self) -> bool {
        (self.taint_c != 0 && (self.taint_i & TAINT_I_UNTRUSTED) != 0)
            || (self.taint_i & TAINT_I_VIOLATION) != 0
    }

    /// Perform monotonic `ActPlane` / `FIDES` lattice join (`taint_c | other.taint_c`,
    /// `taint_i | other.taint_i`), automatically setting `TAINT_I_VIOLATION` when both
    /// confidential data and untrusted integrity meet in one context.
    #[must_use]
    pub const fn lattice_join(self, other: Self) -> Self {
        let taint_c = self.taint_c | other.taint_c;
        let mut taint_i = self.taint_i | other.taint_i;
        if taint_c != 0 && (taint_i & TAINT_I_UNTRUSTED) != 0 {
            taint_i |= TAINT_I_VIOLATION;
        }
        let epoch_prefix = if self.epoch_prefix != 0 {
            self.epoch_prefix
        } else {
            other.epoch_prefix
        };
        let cap_bits = (self.cap_bits & other.cap_bits) & 0x0F;
        Self {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        }
    }

    /// Compute the 15-byte canonical SipHash-2-4 MAC input:
    /// `epoch_prefix_be[8] || taint_c_be[4] || taint_i_be[2] || (cap_bits & 0x0F)[1]`.
    #[must_use]
    pub fn mac_input(&self) -> [u8; 15] {
        let cap = self.cap_bits & 0x0F;
        let mut mac_input = [0u8; 15];
        mac_input[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        mac_input[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        mac_input[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        mac_input[14] = cap;
        mac_input
    }

    /// Compute the full 64-bit Aumasson–Bernstein SipHash-2-4 output over the 15-byte input.
    #[must_use]
    pub fn compute_siphash64(&self, session_key: &[u8; 16]) -> u64 {
        let mac_input = self.mac_input();
        // SipHasher24::new_with_key splits session_key as little-endian (k0, k1) per SipHash spec.
        // CRITICAL: Call `Hasher::write(&mut h, &mac_input)` — NEVER `Hash::hash`, which appends 0xFF.
        let mut h = SipHasher24::new_with_key(session_key);
        h.write(&mac_input);
        h.finish()
    }

    /// Compute the 12-bit truncated SipHash-2-4 MAC (`siphash24_u64 & 0x0FFF`).
    #[must_use]
    pub fn compute_mac12(&self, session_key: &[u8; 16]) -> u16 {
        (self.compute_siphash64(session_key) & 0x0FFF) as u16
    }

    /// Compute the packed 16-bit wire `flags` field: `(mac12 << 4) | (cap_bits & 0x0F)`.
    #[must_use]
    pub fn packed_flags(&self, session_key: &[u8; 16]) -> u16 {
        let cap = self.cap_bits & 0x0F;
        let mac12 = self.compute_mac12(session_key);
        (mac12 << 4) | u16::from(cap)
    }

    /// Encode this lineage tag with its authenticated 12-bit SipHash-2-4 MAC into 16 big-endian bytes.
    #[must_use]
    pub fn encode_bytes(&self, session_key: &[u8; 16]) -> [u8; LINEAGE_HEADER_SIZE_BYTES] {
        let flags = self.packed_flags(session_key);
        let mut out = [0u8; LINEAGE_HEADER_SIZE_BYTES];
        out[0..8].copy_from_slice(&self.epoch_prefix.to_be_bytes());
        out[8..12].copy_from_slice(&self.taint_c.to_be_bytes());
        out[12..14].copy_from_slice(&self.taint_i.to_be_bytes());
        out[14..16].copy_from_slice(&flags.to_be_bytes());
        out
    }

    /// Encode this lineage tag as the canonical 32-character lowercase ASCII hex string.
    #[must_use]
    pub fn encode_hex(&self, session_key: &[u8; 16]) -> String {
        hex::encode(self.encode_bytes(session_key))
    }

    /// Decode a raw 16-byte big-endian payload and verify its 12-bit SipHash-2-4 MAC in constant time.
    /// Returns `(decoded_lineage, packed_flags_u16)`.
    pub fn decode_and_verify_bytes(
        raw: &[u8],
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        if raw.len() != LINEAGE_HEADER_SIZE_BYTES {
            return Err(LineageError::InvalidLength(raw.len()));
        }
        let mut epoch_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&raw[0..8]);
        let mut taint_c_bytes = [0u8; 4];
        taint_c_bytes.copy_from_slice(&raw[8..12]);
        let mut taint_i_bytes = [0u8; 2];
        taint_i_bytes.copy_from_slice(&raw[12..14]);
        let mut flags_bytes = [0u8; 2];
        flags_bytes.copy_from_slice(&raw[14..16]);

        let epoch_prefix = u64::from_be_bytes(epoch_bytes);
        let taint_c = u32::from_be_bytes(taint_c_bytes);
        let taint_i = u16::from_be_bytes(taint_i_bytes);
        let flags = u16::from_be_bytes(flags_bytes);
        let cap_bits = (flags & 0x000F) as u8;
        let received_mac12 = flags >> 4;

        let parsed = Self {
            epoch_prefix,
            taint_c,
            taint_i,
            cap_bits,
        };
        let expected_mac12 = parsed.compute_mac12(session_key);
        if !bool::from(received_mac12.ct_eq(&expected_mac12)) {
            return Err(LineageError::InvalidMac);
        }
        Ok((parsed, flags))
    }

    /// Decode and authenticate a strict 32-character lowercase ASCII hex `X-Caplock-Lineage` value.
    /// Rejects uppercase characters, `0x` prefixes, whitespace, non-32 lengths, and forged MAC tags.
    pub fn decode_and_verify_hex(
        s: &str,
        session_key: &[u8; 16],
    ) -> Result<(Self, u16), LineageError> {
        if s.len() != LINEAGE_HEX_LEN || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(LineageError::InvalidHexFormat);
        }
        let mut raw = [0u8; LINEAGE_HEADER_SIZE_BYTES];
        hex::decode_to_slice(s, &mut raw).map_err(|_| LineageError::InvalidHexFormat)?;
        Self::decode_and_verify_bytes(&raw, session_key)
    }

    /// Extract and verify `caplock-lineage=<32-hex>` from a W3C `baggage` header value.
    pub fn parse_from_baggage(
        baggage: &str,
        session_key: &[u8; 16],
    ) -> Result<Option<(Self, u16)>, LineageError> {
        for member in baggage.split(',') {
            let trimmed = member.trim();
            // W3C baggage permits optional `;prop=val` suffixes after the primary k=v pair.
            let kv = trimmed.split(';').next().unwrap_or("");
            if let Some((key, value)) = kv.split_once('=') {
                if key.trim() == LINEAGE_BAGGAGE_KEY {
                    return Self::decode_and_verify_hex(value.trim(), session_key).map(Some);
                }
            }
        }
        Ok(None)
    }

    /// Extract and verify lineage from HTTP headers (case-insensitive `X-Caplock-Lineage`,
    /// falling back to W3C `baggage: caplock-lineage=<32-hex>`).
    pub fn parse_from_http_headers<'a, I>(
        headers: I,
        session_key: &[u8; 16],
    ) -> Result<Option<(Self, u16)>, LineageError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut baggage_fallback: Option<&'a str> = None;
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(LINEAGE_HEADER_NAME) {
                return Self::decode_and_verify_hex(value, session_key).map(Some);
            }
            if name.eq_ignore_ascii_case("baggage") {
                baggage_fallback = Some(value);
            }
        }
        if let Some(baggage) = baggage_fallback {
            return Self::parse_from_baggage(baggage, session_key);
        }
        Ok(None)
    }
}
