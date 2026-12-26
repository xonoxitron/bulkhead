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

/// Alias matching the canonical `LineageTaint/v1` SipHash-2-4 helper name.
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
    ///
    /// Rejects conflicting duplicate `caplock-lineage` members to prevent header smuggling.
    pub fn parse_from_baggage(
        baggage: &str,
        session_key: &[u8; 16],
    ) -> Result<Option<(Self, u16)>, LineageError> {
        let mut found: Option<(Self, u16)> = None;
        for member in baggage.split(',') {
            let trimmed = member.trim();
            // W3C baggage permits optional `;prop=val` suffixes after the primary k=v pair.
            let kv = trimmed.split(';').next().unwrap_or("");
            if let Some((key, value)) = kv.split_once('=') {
                if key.trim() == LINEAGE_BAGGAGE_KEY {
                    let parsed = Self::decode_and_verify_hex(value.trim(), session_key)?;
                    if let Some(prev) = found {
                        if prev != parsed {
                            return Err(LineageError::InvalidMac);
                        }
                    } else {
                        found = Some(parsed);
                    }
                }
            }
        }
        Ok(found)
    }

    /// Extract and verify lineage from HTTP headers (case-insensitive `X-Caplock-Lineage`,
    /// falling back to W3C `baggage: caplock-lineage=<32-hex>`).
    ///
    /// Inspects all `X-Caplock-Lineage` and `baggage` headers so multiple `baggage` headers
    /// cannot erase an earlier lineage tag and conflicting duplicate headers are rejected.
    pub fn parse_from_http_headers<'a, I>(
        headers: I,
        session_key: &[u8; 16],
    ) -> Result<Option<(Self, u16)>, LineageError>
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut direct_lineage: Option<(Self, u16)> = None;
        let mut baggage_headers: Vec<&'a str> = Vec::new();
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(LINEAGE_HEADER_NAME) {
                let parsed = Self::decode_and_verify_hex(value, session_key)?;
                if let Some(prev) = direct_lineage {
                    if prev != parsed {
                        return Err(LineageError::InvalidMac);
                    }
                } else {
                    direct_lineage = Some(parsed);
                }
            } else if name.eq_ignore_ascii_case("baggage") {
                baggage_headers.push(value);
            }
        }
        if let Some(lineage) = direct_lineage {
            return Ok(Some(lineage));
        }
        let mut baggage_lineage: Option<(Self, u16)> = None;
        for baggage in baggage_headers {
            if let Some(parsed) = Self::parse_from_baggage(baggage, session_key)? {
                if let Some(prev) = baggage_lineage {
                    if prev != parsed {
                        return Err(LineageError::InvalidMac);
                    }
                } else {
                    baggage_lineage = Some(parsed);
                }
            }
        }
        Ok(baggage_lineage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key() -> [u8; 16] {
        [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ]
    }

    #[test]
    fn lineage_bit_flips_truncated_oversize_and_key_mismatch() {
        let key = test_key();
        let lin = LineageTaintV1::new(
            0x0194_b8f2_7c41_7e20,
            TAINT_C_PII | TAINT_C_IAM_CREDS,
            TAINT_I_ROOT | TAINT_I_UNTRUSTED,
            FLAG_OOB_SEAL | FLAG_EBDP_OK,
        );
        let raw = lin.encode_bytes(&key);
        assert_eq!(raw.len(), LINEAGE_HEADER_SIZE_BYTES);

        // Truncated and oversize raw byte slices
        for bad_len in [0usize, 1, 15, 17, 32] {
            let buf = vec![0u8; bad_len];
            assert_eq!(
                LineageTaintV1::decode_and_verify_bytes(&buf, &key),
                Err(LineageError::InvalidLength(bad_len))
            );
        }

        // Flip every bit of the 12-bit MAC (bits 4..16 of bytes 14..16): MUST ALWAYS fail
        for mac_bit in 0..12u16 {
            let mut flipped = raw;
            let flags = u16::from_be_bytes([flipped[14], flipped[15]]) ^ (1u16 << (mac_bit + 4));
            flipped[14..16].copy_from_slice(&flags.to_be_bytes());
            assert_eq!(
                LineageTaintV1::decode_and_verify_bytes(&flipped, &key),
                Err(LineageError::InvalidMac)
            );
        }

        // Flip 1 bit in each payload byte (bytes 0..14 and cap_bits nibble) on our golden vector
        for byte_idx in 0..15 {
            let mut flipped = raw;
            flipped[byte_idx] ^= 0x01;
            assert_eq!(
                LineageTaintV1::decode_and_verify_bytes(&flipped, &key),
                Err(LineageError::InvalidMac),
                "byte {byte_idx} flip should fail MAC"
            );
        }

        // Single-bit flip in session key fails verification
        let mut bad_key = key;
        bad_key[0] ^= 0x01;
        assert_eq!(
            LineageTaintV1::decode_and_verify_bytes(&raw, &bad_key),
            Err(LineageError::InvalidMac)
        );
    }

    #[test]
    fn lineage_hex_edge_cases_and_cap_bits_masking() {
        let key = test_key();
        // Invalid hex formats: empty, odd lengths, wrong lengths, uppercase, whitespace, non-ASCII
        let bad_hexes = [
            "",
            "0",
            "0194b8f27c417e200000000b0009b74",    // 31 chars (odd)
            "0194b8f27c417e200000000b0009b74bb",  // 33 chars (odd)
            "0194b8f27c417e200000000b0009b7",     // 30 chars
            "0194b8f27c417e200000000b0009b74b00", // 34 chars
            "0194B8F27C417E200000000B0009B74B",   // uppercase
            " 0194b8f27c417e200000000b0009b74b",  // leading space
            "0194b8f27c417e200000000b0009b74b ",  // trailing space
            "0194b8f27c417e200000000b0009b74g",   // non-hex 'g'
            "éééééééééééééééé",                   // 32 UTF-8 bytes, non-ASCII!
        ];
        for bad in bad_hexes {
            assert_eq!(
                LineageTaintV1::decode_and_verify_hex(bad, &key),
                Err(LineageError::InvalidHexFormat),
                "expected InvalidHexFormat for `{bad}`"
            );
        }

        // High bits in cap_bits are masked consistently even on manual struct literal
        let unmasked = LineageTaintV1 {
            epoch_prefix: u64::MAX,
            taint_c: u32::MAX,
            taint_i: u16::MAX,
            cap_bits: 0xFA,
        };
        let encoded = unmasked.encode_hex(&key);
        let (decoded, _) =
            LineageTaintV1::decode_and_verify_hex(&encoded, &key).expect("roundtrip");
        assert_eq!(decoded.cap_bits, 0x0A);
        assert_eq!(decoded.epoch_prefix, u64::MAX);
        assert_eq!(decoded.epoch_prefix_hex(), "ffffffffffffffff");
        assert_eq!(decoded.tenant_epoch_low16(), 0xFFFF);
        assert_eq!(decoded.mandate_hash32(), 0xFFFF_FFFF);
        assert_eq!(decoded.branch_prefix16(), 0xFFFF);
    }

    #[test]
    fn lineage_multi_baggage_headers_and_smuggling_rejection() {
        let key = test_key();
        let lin_a = LineageTaintV1::new(0x1111_2222_3333_4444, TAINT_C_PII, TAINT_I_UNTRUSTED, 1);
        let lin_b = LineageTaintV1::new(0x5555_6666_7777_8888, 0, TAINT_I_ROOT, 2);
        let hex_a = lin_a.encode_hex(&key);
        let hex_b = lin_b.encode_hex(&key);

        // Multiple `baggage` headers: trailing non-lineage baggage MUST NOT erase earlier lineage!
        let bag_a = format!("caplock-lineage={hex_a};v=1");
        let headers = [
            ("baggage", bag_a.as_str()),
            ("baggage", "tenant=acme,env=prod"),
        ];
        let (parsed, _) = LineageTaintV1::parse_from_http_headers(headers, &key)
            .expect("valid multi-baggage")
            .expect("lineage preserved");
        assert_eq!(parsed, lin_a);

        // Conflicting duplicate `X-Caplock-Lineage` headers rejected (header smuggling defense)
        let dup_conflict = [
            ("X-Caplock-Lineage", hex_a.as_str()),
            ("x-caplock-lineage", hex_b.as_str()),
        ];
        assert_eq!(
            LineageTaintV1::parse_from_http_headers(dup_conflict, &key),
            Err(LineageError::InvalidMac)
        );

        // Identical duplicate `X-Caplock-Lineage` headers accepted
        let dup_same = [
            ("X-Caplock-Lineage", hex_a.as_str()),
            ("x-caplock-lineage", hex_a.as_str()),
        ];
        let (same_parsed, _) = LineageTaintV1::parse_from_http_headers(dup_same, &key)
            .expect("identical duplicate ok")
            .expect("present");
        assert_eq!(same_parsed, lin_a);

        // Conflicting duplicate `caplock-lineage` within a single baggage header rejected
        let smuggled_baggage = format!("caplock-lineage={hex_a}, caplock-lineage={hex_b}");
        assert_eq!(
            LineageTaintV1::parse_from_baggage(&smuggled_baggage, &key),
            Err(LineageError::InvalidMac)
        );

        // Conflicting `caplock-lineage` across multiple baggage headers rejected
        let bag_b = format!("caplock-lineage={hex_b}");
        let multi_conflict = [("baggage", bag_a.as_str()), ("baggage", bag_b.as_str())];
        assert_eq!(
            LineageTaintV1::parse_from_http_headers(multi_conflict, &key),
            Err(LineageError::InvalidMac)
        );

        // Missing headers return Ok(None)
        let empty: [(&str, &str); 0] = [];
        assert_eq!(
            LineageTaintV1::parse_from_http_headers(empty, &key),
            Ok(None)
        );
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        fn arb_lineage() -> impl Strategy<Value = LineageTaintV1> {
            (any::<u64>(), any::<u32>(), any::<u16>(), any::<u8>())
                .prop_map(|(ep, c, i, cap)| LineageTaintV1::new(ep, c, i, cap))
        }

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 256,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_lineage_taint_v1_roundtrip_and_mac12_bitflip_tamper(
                lin in arb_lineage(),
                key in any::<[u8; 16]>(),
                mac_bit in 0u16..12,
                payload_byte in 0usize..14,
                payload_bit in 0u8..8,
            ) {
                let raw = lin.encode_bytes(&key);
                let hex_str = lin.encode_hex(&key);
                prop_assert_eq!(raw.len(), LINEAGE_HEADER_SIZE_BYTES);
                prop_assert_eq!(hex_str.len(), LINEAGE_HEX_LEN);

                let (dec_b, flags_b) =
                    LineageTaintV1::decode_and_verify_bytes(&raw, &key).expect("valid bytes");
                let (dec_h, flags_h) =
                    LineageTaintV1::decode_and_verify_hex(&hex_str, &key).expect("valid hex");
                prop_assert_eq!(dec_b, lin);
                prop_assert_eq!(dec_h, lin);
                prop_assert_eq!(flags_b, flags_h);
                prop_assert_eq!(flags_b, lin.packed_flags(&key));

                // Epoch component extraction bijectively reconstructs epoch_prefix
                let reconstructed = (u64::from(lin.tenant_epoch_low16()) << 48)
                    | (u64::from(lin.mandate_hash32()) << 16)
                    | u64::from(lin.branch_prefix16());
                prop_assert_eq!(reconstructed, lin.epoch_prefix);

                // Flipping ANY bit inside the 12-bit MAC ALWAYS fails with InvalidMac
                let mut mac_tampered = raw;
                let flipped_flags = u16::from_be_bytes([mac_tampered[14], mac_tampered[15]])
                    ^ (1u16 << (mac_bit + 4));
                mac_tampered[14..16].copy_from_slice(&flipped_flags.to_be_bytes());
                prop_assert_eq!(
                    LineageTaintV1::decode_and_verify_bytes(&mac_tampered, &key),
                    Err(LineageError::InvalidMac)
                );

                // Flipping ANY payload bit ALWAYS changes the full 64-bit SipHash-2-4 tag, and
                // fails decode whenever the truncated 12-bit MAC differs.
                let mut payload_tampered = raw;
                payload_tampered[payload_byte] ^= 1u8 << payload_bit;
                let mut tampered_lin = lin;
                match payload_byte {
                    0..=7 => {
                        let shift = (7 - payload_byte) * 8 + usize::from(payload_bit);
                        tampered_lin.epoch_prefix ^= 1u64 << shift;
                    }
                    8..=11 => {
                        let shift = (11 - payload_byte) * 8 + usize::from(payload_bit);
                        tampered_lin.taint_c ^= 1u32 << shift;
                    }
                    _ => {
                        let shift = (13 - payload_byte) * 8 + usize::from(payload_bit);
                        tampered_lin.taint_i ^= 1u16 << shift;
                    }
                }
                prop_assert_ne!(
                    tampered_lin.compute_siphash64(&key),
                    lin.compute_siphash64(&key)
                );
                if tampered_lin.compute_mac12(&key) != lin.compute_mac12(&key) {
                    prop_assert_eq!(
                        LineageTaintV1::decode_and_verify_bytes(&payload_tampered, &key),
                        Err(LineageError::InvalidMac)
                    );
                }
            }

            #[test]
            fn prop_lineage_lattice_join_axioms_and_hard_context_split(
                a in arb_lineage(),
                b in arb_lineage(),
                c in arb_lineage(),
            ) {
                // Idempotence (after saturation of TAINT_I_VIOLATION)
                let aa = a.lattice_join(a);
                prop_assert_eq!(aa.lattice_join(a), aa);
                prop_assert_eq!(aa.taint_c, a.taint_c);
                prop_assert_eq!(aa.cap_bits, a.cap_bits);

                // Monotonicity: neither operand's taint bits can ever be cleared by join
                let ab = a.lattice_join(b);
                prop_assert_eq!(ab.taint_c & a.taint_c, a.taint_c);
                prop_assert_eq!(ab.taint_c & b.taint_c, b.taint_c);
                prop_assert_eq!(ab.taint_i & a.taint_i, a.taint_i);
                prop_assert_eq!(ab.taint_i & b.taint_i, b.taint_i);
                // Capability bits monotonically narrow (intersection)
                prop_assert_eq!(ab.cap_bits & !a.cap_bits, 0);
                prop_assert_eq!(ab.cap_bits & !b.cap_bits, 0);

                // Commutativity on (taint_c, taint_i, cap_bits) & violation predicate
                let ba = b.lattice_join(a);
                prop_assert_eq!(ab.taint_c, ba.taint_c);
                prop_assert_eq!(ab.taint_i, ba.taint_i);
                prop_assert_eq!(ab.cap_bits, ba.cap_bits);
                prop_assert_eq!(
                    ab.is_hard_context_split_violation(),
                    ba.is_hard_context_split_violation()
                );

                // Associativity on (taint_c, taint_i, cap_bits)
                let ab_c = ab.lattice_join(c);
                let a_bc = a.lattice_join(b.lattice_join(c));
                prop_assert_eq!(ab_c.taint_c, a_bc.taint_c);
                prop_assert_eq!(ab_c.taint_i, a_bc.taint_i);
                prop_assert_eq!(ab_c.cap_bits, a_bc.cap_bits);

                // Biconditional Hard Context Split invariant
                let expected_violation = (ab.taint_c != 0 && (ab.taint_i & TAINT_I_UNTRUSTED) != 0)
                    || (ab.taint_i & TAINT_I_VIOLATION) != 0;
                prop_assert_eq!(ab.is_hard_context_split_violation(), expected_violation);
                if ab.taint_c != 0 && (ab.taint_i & TAINT_I_UNTRUSTED) != 0 {
                    prop_assert_ne!(ab.taint_i & TAINT_I_VIOLATION, 0);
                }
            }

            #[test]
            fn prop_lineage_http_headers_and_baggage_roundtrip(
                lin in arb_lineage(),
                key in any::<[u8; 16]>(),
                use_uppercase_hdr in any::<bool>(),
            ) {
                let hex_str = lin.encode_hex(&key);
                let hdr_name = if use_uppercase_hdr {
                    "X-CAPLOCK-LINEAGE"
                } else {
                    "x-caplock-lineage"
                };
                let (from_hdr, flags_hdr) =
                    LineageTaintV1::parse_from_http_headers([(hdr_name, hex_str.as_str())], &key)
                        .expect("hdr ok")
                        .expect("hdr present");
                prop_assert_eq!(from_hdr, lin);
                prop_assert_eq!(flags_hdr, lin.packed_flags(&key));

                let bag = format!("tenant=acme, {LINEAGE_BAGGAGE_KEY}={hex_str};v=1, env=prod");
                let (from_bag, flags_bag) =
                    LineageTaintV1::parse_from_http_headers([("Baggage", bag.as_str())], &key)
                        .expect("bag ok")
                        .expect("bag present");
                prop_assert_eq!(from_bag, lin);
                prop_assert_eq!(flags_bag, lin.packed_flags(&key));
            }
        }
    }
}
