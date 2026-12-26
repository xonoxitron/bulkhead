//! Fixed 64-byte `#[repr(C, align(8))]` `CausalEdge` kernel-to-userspace ABI.
//!
//! Matches `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md` and `bpf/include/bulkhead_common.h` byte-for-byte
//! with compile-time assertions verifying `size_of == 64`, `align_of == 8`, and every
//! field offset (zero implicit struct padding).

use bitflags::bitflags;
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::lineage::{LineageTaintV1, TAINT_I_UNTRUSTED, TAINT_I_VIOLATION};

/// Expected byte size of the kernel-to-userspace `CausalEdge` ringbuf struct.
pub const CAUSAL_EDGE_SIZE_BYTES: usize = 64;

/// Kernel operation codes carried in `CausalEdge::op_code`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CausalOpCode {
    /// Process fork / clone (`task_alloc`).
    Fork = 1,
    /// Binary execution (`bprm_check_security`).
    Exec = 2,
    /// File open (`file_open`).
    Open = 3,
    /// Executable memory mapping (`mmap` with `PROT_EXEC`).
    MmapExec = 4,
    /// Anonymous in-memory file creation (`memfd_create`).
    Memfd = 5,
    /// Outbound/inbound socket connection (`socket_connect`).
    Connect = 6,
    /// TLS boundary observation (`AgentSight` uprobe).
    Tls = 7,
    /// eBPF syscall / program load (`bpf`).
    Bpf = 8,
    /// Passive `CHeaT` host canary access tripwire.
    Canary = 9,
}

impl CausalOpCode {
    /// Convert to the raw 1-byte kernel ABI code.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Canonical uppercase label for OCSF and logging.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fork => "FORK",
            Self::Exec => "EXEC",
            Self::Open => "OPEN",
            Self::MmapExec => "MMAP_X",
            Self::Memfd => "MEMFD",
            Self::Connect => "CONNECT",
            Self::Tls => "TLS",
            Self::Bpf => "BPF",
            Self::Canary => "CANARY",
        }
    }

    /// Returns `true` if this op establishes causal ancestry or critical execution/security state
    /// and MUST remain ancestor-pinned even under >70% ringbuf backpressure.
    #[must_use]
    pub const fn is_causal_root_or_critical(self) -> bool {
        matches!(
            self,
            Self::Fork | Self::Exec | Self::MmapExec | Self::Memfd | Self::Bpf | Self::Canary
        )
    }
}

impl TryFrom<u8> for CausalOpCode {
    type Error = ProtocolError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Fork),
            2 => Ok(Self::Exec),
            3 => Ok(Self::Open),
            4 => Ok(Self::MmapExec),
            5 => Ok(Self::Memfd),
            6 => Ok(Self::Connect),
            7 => Ok(Self::Tls),
            8 => Ok(Self::Bpf),
            9 => Ok(Self::Canary),
            other => Err(ProtocolError::InvalidField {
                field: "op_code",
                reason: format!("unknown CausalOpCode value {other}"),
            }),
        }
    }
}

bitflags! {
    /// Bitflags carried in `CausalEdge::flags` (offset 55).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
    pub struct CausalEdgeFlags: u8 {
        /// Subject task belongs to a declared multi-tenant shared daemon (NGINX/Envoy/JVM/Redis).
        const SHARED_DAEMON = 0x01;
        /// Event represents anonymous executable memory (`memfd_create` / anonymous `PROT_EXEC`).
        const ANON_EXEC     = 0x02;
        /// Subject lineage is currently under Phase A `<5 ms` soft-fence enforcement.
        const SOFT_FENCED   = 0x04;
        /// Kernel ringbuf backpressure (`>=70%` watermark) was active on this cgroup.
        const BACKPRESSURE  = 0x08;
    }
}

/// Exact 64-byte (`#[repr(C, align(8))]`) kernel-to-userspace `BPF_MAP_TYPE_RINGBUF` event.
///
/// Maps 1:1 into `X-Caplock-Lineage` bytes `0..16` (`lineage_epoch`, `taint_c`, `taint_i`,
/// and `lineage_flags`) and matches `struct causal_edge` in `bpf/include/bulkhead_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CausalEdge {
    /// Offset `0..8`: Monotonic kernel `ktime_ns`.
    pub ts_ns: u64,
    /// Offset `8..16`: Container/pod cgroup v2 ID.
    pub cgroup_id: u64,
    /// Offset `16..24`: Subject task (`tgid << 32 | pid`).
    pub pid_tgid: u64,
    /// Offset `24..32`: Causal parent task (`fork`/`clone`/`exec`).
    pub parent_pid_tgid: u64,
    /// Offset `32..40`: Target object identifier (`sock_cookie | (dev<<32 | ino) | memfd_id`).
    pub obj_id: u64,
    /// Offset `40..48`: 1:1 from `LineageTaintV1::epoch_prefix` (bytes `0..8`).
    pub lineage_epoch: u64,
    /// Offset `48..52`: 1:1 from `LineageTaintV1::taint_c` (bytes `8..12`).
    pub taint_c: u32,
    /// Offset `52..54`: 1:1 from `LineageTaintV1::taint_i` (bytes `12..14`).
    pub taint_i: u16,
    /// Offset `54..55`: Operation code (`1=FORK .. 9=CANARY`).
    pub op_code: u8,
    /// Offset `55..56`: Edge flags (`SHARED_DAEMON | ANON_EXEC | SOFT_FENCED | BACKPRESSURE`).
    pub flags: u8,
    /// Offset `56..58`: 1:1 from `X-Caplock-Lineage` bytes `14..16` (`mac12 << 4 | cap_bits`).
    pub lineage_flags: u16,
    /// Offset `58..64`: Explicit zeroed padding aligning struct to 64 bytes (1 cache line).
    pub _reserved: [u8; 6],
}

// Compile-time ABI layout invariants matching `docs/protocols/AIRLOCK_MINCUT_AND_BEE.md` and `bulkhead_common.h`.
const _: () = assert!(core::mem::size_of::<CausalEdge>() == CAUSAL_EDGE_SIZE_BYTES);
const _: () = assert!(core::mem::align_of::<CausalEdge>() == 8);
const _: () = assert!(core::mem::offset_of!(CausalEdge, ts_ns) == 0);
const _: () = assert!(core::mem::offset_of!(CausalEdge, cgroup_id) == 8);
const _: () = assert!(core::mem::offset_of!(CausalEdge, pid_tgid) == 16);
const _: () = assert!(core::mem::offset_of!(CausalEdge, parent_pid_tgid) == 24);
const _: () = assert!(core::mem::offset_of!(CausalEdge, obj_id) == 32);
const _: () = assert!(core::mem::offset_of!(CausalEdge, lineage_epoch) == 40);
const _: () = assert!(core::mem::offset_of!(CausalEdge, taint_c) == 48);
const _: () = assert!(core::mem::offset_of!(CausalEdge, taint_i) == 52);
const _: () = assert!(core::mem::offset_of!(CausalEdge, op_code) == 54);
const _: () = assert!(core::mem::offset_of!(CausalEdge, flags) == 55);
const _: () = assert!(core::mem::offset_of!(CausalEdge, lineage_flags) == 56);
const _: () = assert!(core::mem::offset_of!(CausalEdge, _reserved) == 58);

impl CausalEdge {
    /// Extract the Linux thread group ID (process PID) from `pid_tgid` (`pid_tgid >> 32`).
    #[must_use]
    pub const fn tgid(&self) -> u32 {
        (self.pid_tgid >> 32) as u32
    }

    /// Extract the Linux kernel thread ID (TID) from `pid_tgid` (`pid_tgid & 0xFFFF_FFFF`).
    #[must_use]
    pub const fn tid(&self) -> u32 {
        (self.pid_tgid & 0xFFFF_FFFF) as u32
    }

    /// Extract the parent process TGID from `parent_pid_tgid`.
    #[must_use]
    pub const fn parent_tgid(&self) -> u32 {
        (self.parent_pid_tgid >> 32) as u32
    }

    /// Extract the parent thread ID from `parent_pid_tgid`.
    #[must_use]
    pub const fn parent_tid(&self) -> u32 {
        (self.parent_pid_tgid & 0xFFFF_FFFF) as u32
    }

    /// Parse `op_code` into the typed `CausalOpCode` enum.
    pub fn op(&self) -> Result<CausalOpCode, ProtocolError> {
        CausalOpCode::try_from(self.op_code)
    }

    /// Parse `flags` into `CausalEdgeFlags` (truncating unknown bits safely).
    #[must_use]
    pub const fn edge_flags(&self) -> CausalEdgeFlags {
        CausalEdgeFlags::from_bits_truncate(self.flags)
    }

    /// Returns `true` if `SHARED_DAEMON` flag is set.
    #[must_use]
    pub const fn is_shared_daemon(&self) -> bool {
        (self.flags & CausalEdgeFlags::SHARED_DAEMON.bits()) != 0
    }

    /// Returns `true` if `ANON_EXEC` flag is set.
    #[must_use]
    pub const fn is_anon_exec(&self) -> bool {
        (self.flags & CausalEdgeFlags::ANON_EXEC.bits()) != 0
    }

    /// Returns `true` if `SOFT_FENCED` flag is set.
    #[must_use]
    pub const fn is_soft_fenced(&self) -> bool {
        (self.flags & CausalEdgeFlags::SOFT_FENCED.bits()) != 0
    }

    /// Returns `true` if `BACKPRESSURE` flag is set.
    #[must_use]
    pub const fn is_backpressure(&self) -> bool {
        (self.flags & CausalEdgeFlags::BACKPRESSURE.bits()) != 0
    }

    /// Returns `true` if this edge violates the Hard Context Split invariant or sets `TAINT_I_VIOLATION`.
    #[must_use]
    pub const fn has_taint_violation(&self) -> bool {
        (self.taint_c != 0 && (self.taint_i & TAINT_I_UNTRUSTED) != 0)
            || (self.taint_i & TAINT_I_VIOLATION) != 0
    }

    /// Stamp a verified `LineageTaintV1` and its packed `lineage_flags` onto this `CausalEdge`.
    pub fn apply_lineage(&mut self, lineage: &LineageTaintV1, packed_flags: u16) {
        self.lineage_epoch = lineage.epoch_prefix;
        self.taint_c = lineage.taint_c;
        self.taint_i = lineage.taint_i;
        self.lineage_flags = packed_flags;
    }

    /// Extract a `LineageTaintV1` view from this edge's lineage fields.
    #[must_use]
    pub const fn to_lineage_taint(&self) -> LineageTaintV1 {
        LineageTaintV1 {
            epoch_prefix: self.lineage_epoch,
            taint_c: self.taint_c,
            taint_i: self.taint_i,
            cap_bits: (self.lineage_flags & 0x000F) as u8,
        }
    }

    /// Format `lineage_epoch` as the canonical 16-character lowercase hex string.
    #[must_use]
    pub fn epoch_prefix_hex(&self) -> String {
        format!("{:016x}", self.lineage_epoch)
    }

    /// Serialize this 64-byte ABI record into native-endian bytes matching the Linux eBPF ringbuf layout.
    #[must_use]
    pub fn to_ne_bytes(&self) -> [u8; CAUSAL_EDGE_SIZE_BYTES] {
        let mut out = [0u8; CAUSAL_EDGE_SIZE_BYTES];
        out[0..8].copy_from_slice(&self.ts_ns.to_ne_bytes());
        out[8..16].copy_from_slice(&self.cgroup_id.to_ne_bytes());
        out[16..24].copy_from_slice(&self.pid_tgid.to_ne_bytes());
        out[24..32].copy_from_slice(&self.parent_pid_tgid.to_ne_bytes());
        out[32..40].copy_from_slice(&self.obj_id.to_ne_bytes());
        out[40..48].copy_from_slice(&self.lineage_epoch.to_ne_bytes());
        out[48..52].copy_from_slice(&self.taint_c.to_ne_bytes());
        out[52..54].copy_from_slice(&self.taint_i.to_ne_bytes());
        out[54] = self.op_code;
        out[55] = self.flags;
        out[56..58].copy_from_slice(&self.lineage_flags.to_ne_bytes());
        out[58..64].copy_from_slice(&self._reserved);
        out
    }

    /// Safely decode a 64-byte native-endian eBPF ringbuf sample without `unsafe` code or panics.
    #[must_use]
    pub const fn from_ne_bytes(raw: &[u8; CAUSAL_EDGE_SIZE_BYTES]) -> Self {
        Self {
            ts_ns: u64::from_ne_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            cgroup_id: u64::from_ne_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            pid_tgid: u64::from_ne_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            parent_pid_tgid: u64::from_ne_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
            obj_id: u64::from_ne_bytes([
                raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
            ]),
            lineage_epoch: u64::from_ne_bytes([
                raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
            ]),
            taint_c: u32::from_ne_bytes([raw[48], raw[49], raw[50], raw[51]]),
            taint_i: u16::from_ne_bytes([raw[52], raw[53]]),
            op_code: raw[54],
            flags: raw[55],
            lineage_flags: u16::from_ne_bytes([raw[56], raw[57]]),
            _reserved: [raw[58], raw[59], raw[60], raw[61], raw[62], raw[63]],
        }
    }

    /// Safely decode a ringbuf byte slice, validating exact 64-byte frame length.
    pub fn from_ne_slice(slice: &[u8]) -> Result<Self, ProtocolError> {
        let raw: &[u8; CAUSAL_EDGE_SIZE_BYTES] =
            slice
                .try_into()
                .map_err(|_| ProtocolError::InvalidFrameLength {
                    expected: CAUSAL_EDGE_SIZE_BYTES,
                    actual: slice.len(),
                })?;
        Ok(Self::from_ne_bytes(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lineage::{TAINT_C_PII, TAINT_I_SIGNED};

    #[test]
    fn causal_edge_all_opcodes_and_invalid_discriminants() {
        let expected = [
            (1u8, CausalOpCode::Fork, "FORK", true),
            (2, CausalOpCode::Exec, "EXEC", true),
            (3, CausalOpCode::Open, "OPEN", false),
            (4, CausalOpCode::MmapExec, "MMAP_X", true),
            (5, CausalOpCode::Memfd, "MEMFD", true),
            (6, CausalOpCode::Connect, "CONNECT", false),
            (7, CausalOpCode::Tls, "TLS", false),
            (8, CausalOpCode::Bpf, "BPF", true),
            (9, CausalOpCode::Canary, "CANARY", true),
        ];
        for (raw, variant, label, critical) in expected {
            let parsed = CausalOpCode::try_from(raw).expect("valid opcode");
            assert_eq!(parsed, variant);
            assert_eq!(parsed.as_u8(), raw);
            assert_eq!(parsed.as_str(), label);
            assert_eq!(parsed.is_causal_root_or_critical(), critical);
        }

        for invalid in [0u8, 10, 11, 127, 255] {
            assert!(matches!(
                CausalOpCode::try_from(invalid),
                Err(ProtocolError::InvalidField {
                    field: "op_code",
                    ..
                })
            ));
            let edge = CausalEdge {
                op_code: invalid,
                ..Default::default()
            };
            assert!(edge.op().is_err());
        }
    }

    #[test]
    fn causal_edge_wire_roundtrip_extremes_flags_and_bad_lengths() {
        // Extremes: u64::MAX and 0 timestamps/fields + unknown high flag bits
        let max_edge = CausalEdge {
            ts_ns: u64::MAX,
            cgroup_id: u64::MAX,
            pid_tgid: (0xDEAD_BEEFu64 << 32) | 0xCAFE_BABEu64,
            parent_pid_tgid: (0x1234_5678u64 << 32) | 0x9ABC_DEF0u64,
            obj_id: u64::MAX,
            lineage_epoch: u64::MAX,
            taint_c: u32::MAX,
            taint_i: u16::MAX,
            op_code: CausalOpCode::Canary.as_u8(),
            flags: 0xFF, // all known + unknown high bits
            lineage_flags: 0xFFFF,
            _reserved: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        };
        let bytes = max_edge.to_ne_bytes();
        assert_eq!(bytes.len(), CAUSAL_EDGE_SIZE_BYTES);
        let decoded = CausalEdge::from_ne_slice(&bytes).expect("64B slice");
        assert_eq!(decoded, max_edge);
        assert_eq!(decoded.tgid(), 0xDEAD_BEEF);
        assert_eq!(decoded.tid(), 0xCAFE_BABE);
        assert_eq!(decoded.parent_tgid(), 0x1234_5678);
        assert_eq!(decoded.parent_tid(), 0x9ABC_DEF0);
        assert_eq!(decoded.epoch_prefix_hex(), "ffffffffffffffff");
        assert!(decoded.is_shared_daemon());
        assert!(decoded.is_anon_exec());
        assert!(decoded.is_soft_fenced());
        assert!(decoded.is_backpressure());
        // Unknown high bits safely truncated by edge_flags()
        assert_eq!(decoded.edge_flags(), CausalEdgeFlags::all());
        assert_eq!(decoded.to_lineage_taint().cap_bits, 0x0F);

        // Zero edge & only unknown high flag bits
        let zero_edge = CausalEdge {
            flags: 0xF0,
            ..Default::default()
        };
        assert_eq!(zero_edge.edge_flags(), CausalEdgeFlags::empty());
        assert!(!zero_edge.is_shared_daemon());
        assert!(!zero_edge.is_anon_exec());
        assert!(!zero_edge.is_soft_fenced());
        assert!(!zero_edge.is_backpressure());
        assert!(!zero_edge.has_taint_violation());
        assert_eq!(zero_edge.epoch_prefix_hex(), "0000000000000000");

        // apply_lineage + has_taint_violation truth table
        let mut e = CausalEdge::default();
        let lin = LineageTaintV1::new(0x0123_4567_89ab_cdef, TAINT_C_PII, TAINT_I_SIGNED, 0xFF);
        e.apply_lineage(&lin, 0xabc5);
        assert_eq!(e.to_lineage_taint().epoch_prefix, 0x0123_4567_89ab_cdef);
        assert_eq!(e.to_lineage_taint().cap_bits, 0x05);
        assert!(!e.has_taint_violation());
        e.taint_i |= TAINT_I_UNTRUSTED;
        assert!(e.has_taint_violation());
        e.taint_c = 0;
        e.taint_i = TAINT_I_VIOLATION;
        assert!(e.has_taint_violation());

        // Truncated and oversized byte slices rejected cleanly
        for bad_len in [0usize, 1, 32, 63, 65, 128] {
            let buf = vec![0u8; bad_len];
            assert!(matches!(
                CausalEdge::from_ne_slice(&buf),
                Err(ProtocolError::InvalidFrameLength {
                    expected: 64,
                    actual
                }) if actual == bad_len
            ));
        }
    }

    mod prop_tests {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(ProptestConfig {
                cases: 512,
                failure_persistence: None,
                ..ProptestConfig::default()
            })]

            #[test]
            fn prop_causal_edge_64b_abi_roundtrip_and_bit_packing(
                ts_ns in any::<u64>(),
                cgroup_id in any::<u64>(),
                tgid in any::<u32>(),
                tid in any::<u32>(),
                parent_tgid in any::<u32>(),
                parent_tid in any::<u32>(),
                obj_id in any::<u64>(),
                lineage_epoch in any::<u64>(),
                taint_c in any::<u32>(),
                taint_i in any::<u16>(),
                op_code in any::<u8>(),
                flags in any::<u8>(),
                lineage_flags in any::<u16>(),
                reserved in any::<[u8; 6]>(),
            ) {
                let pid_tgid = (u64::from(tgid) << 32) | u64::from(tid);
                let parent_pid_tgid = (u64::from(parent_tgid) << 32) | u64::from(parent_tid);
                let edge = CausalEdge {
                    ts_ns,
                    cgroup_id,
                    pid_tgid,
                    parent_pid_tgid,
                    obj_id,
                    lineage_epoch,
                    taint_c,
                    taint_i,
                    op_code,
                    flags,
                    lineage_flags,
                    _reserved: reserved,
                };

                let bytes = edge.to_ne_bytes();
                prop_assert_eq!(bytes.len(), CAUSAL_EDGE_SIZE_BYTES);

                let from_arr = CausalEdge::from_ne_bytes(&bytes);
                let from_slice = CausalEdge::from_ne_slice(&bytes).expect("64B slice");
                prop_assert_eq!(from_arr, edge);
                prop_assert_eq!(from_slice, edge);
                prop_assert_eq!(from_arr.to_ne_bytes(), bytes);

                // Bit-packing bijections
                prop_assert_eq!(from_arr.tgid(), tgid);
                prop_assert_eq!(from_arr.tid(), tid);
                prop_assert_eq!(from_arr.parent_tgid(), parent_tgid);
                prop_assert_eq!(from_arr.parent_tid(), parent_tid);
                prop_assert_eq!(
                    from_arr.is_shared_daemon(),
                    (flags & CausalEdgeFlags::SHARED_DAEMON.bits()) != 0
                );
                prop_assert_eq!(
                    from_arr.is_anon_exec(),
                    (flags & CausalEdgeFlags::ANON_EXEC.bits()) != 0
                );
                prop_assert_eq!(
                    from_arr.is_soft_fenced(),
                    (flags & CausalEdgeFlags::SOFT_FENCED.bits()) != 0
                );
                prop_assert_eq!(
                    from_arr.is_backpressure(),
                    (flags & CausalEdgeFlags::BACKPRESSURE.bits()) != 0
                );
                prop_assert_eq!(from_arr.to_lineage_taint().cap_bits, (lineage_flags & 0x000F) as u8);

                let hex_epoch = from_arr.epoch_prefix_hex();
                prop_assert_eq!(hex_epoch.len(), 16);
                prop_assert_eq!(u64::from_str_radix(&hex_epoch, 16).ok(), Some(lineage_epoch));
            }

            #[test]
            fn prop_causal_edge_op_code_bijection_and_invalid_rejection(op_code in any::<u8>()) {
                let parsed = CausalOpCode::try_from(op_code);
                if (1..=9).contains(&op_code) {
                    let op = parsed.expect("1..=9 valid");
                    prop_assert_eq!(op.as_u8(), op_code);
                    prop_assert!(!op.as_str().is_empty());
                } else {
                    let is_invalid_op = matches!(
                        parsed,
                        Err(ProtocolError::InvalidField { field: "op_code", .. })
                    );
                    prop_assert!(is_invalid_op, "expected InvalidField(op_code) for {}", op_code);
                }
            }

            #[test]
            fn prop_causal_edge_non_64b_slice_rejected(
                bytes in proptest::collection::vec(any::<u8>(), 0..128)
                    .prop_filter("length must not be 64", |v| v.len() != CAUSAL_EDGE_SIZE_BYTES)
            ) {
                let expected_len = bytes.len();
                let rejected = matches!(
                    CausalEdge::from_ne_slice(&bytes),
                    Err(ProtocolError::InvalidFrameLength {
                        expected: CAUSAL_EDGE_SIZE_BYTES,
                        actual
                    }) if actual == expected_len
                );
                prop_assert!(rejected, "expected InvalidFrameLength for len {}", expected_len);
            }
        }
    }
}
