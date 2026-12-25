//! Fixed 64-byte `#[repr(C, align(8))]` `CausalEdge` kernel-to-userspace ABI.
//!
//! Matches `wire_contracts_v1.md` §3.4 and `bpf/include/bulkhead_common.h` byte-for-byte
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

// Compile-time ABI layout invariants matching `wire_contracts_v1.md` §3.4 and `bulkhead_common.h`.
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
