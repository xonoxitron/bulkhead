//! Read-only Linux kernel eBPF CO-RE, BTF, BPF LSM, `bpffs`, cgroup v2, and process capability
//! pre-flight engine shared between `bulkheadd` and `bulkhead doctor`.

use std::fmt;
use std::fs;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DaemonError;

/// Linux `CAP_SYS_PTRACE` capability bit (19).
const CAP_SYS_PTRACE_BIT: u32 = 19;
/// Linux `CAP_SYS_ADMIN` capability bit (21).
const CAP_SYS_ADMIN_BIT: u32 = 21;
/// Linux `CAP_PERFMON` capability bit (38).
const CAP_PERFMON_BIT: u32 = 38;
/// Linux `CAP_BPF` capability bit (39).
const CAP_BPF_BIT: u32 = 39;

/// Readiness tier when all kernel eBPF CO-RE, BPF LSM, `bpffs`, cgroup v2, and capability
/// prerequisites are satisfied.
pub const TIER_FULL_EBPF_LSM_ENFORCE: &str = "FULL_EBPF_LSM_ENFORCE";

/// Readiness tier when live `/proc` observation and userspace containment are ready, but
/// one or more kernel eBPF LSM enforcement prerequisites are absent.
pub const TIER_OBSERVE_AND_USERSPACE_READY: &str = "OBSERVE_AND_USERSPACE_READY";

/// Readiness tier when kernel version or host `/proc` + `/sys` visibility is severely restricted.
pub const TIER_DEGRADED_LEGACY_FALLBACK: &str = "DEGRADED_LEGACY_FALLBACK";

/// Effective tier when the daemon is explicitly configured for [`EbpfMode::Userspace`].
pub const TIER_USERSPACE_ONLY: &str = "USERSPACE_ONLY";

/// Kernel eBPF attachment enforcement mode for `bulkheadd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EbpfMode {
    /// Probe the host kernel and gracefully fall back to userspace `/proc` + UDS when eBPF
    /// prerequisites are absent.
    #[default]
    Auto,
    /// Fail closed on startup unless all full eBPF CO-RE + BPF LSM prerequisites are satisfied.
    Strict,
    /// Run strictly in userspace `/proc` + UDS mode (`USERSPACE_ONLY`) without kernel eBPF privileges.
    Userspace,
}

impl fmt::Display for EbpfMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Strict => f.write_str("strict"),
            Self::Userspace => f.write_str("userspace"),
        }
    }
}

impl FromStr for EbpfMode {
    type Err = DaemonError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "strict" => Ok(Self::Strict),
            "userspace" => Ok(Self::Userspace),
            other => Err(DaemonError::InvalidConfig(format!(
                "unknown ebpf_mode `{other}` (expected `auto`, `strict`, or `userspace`)"
            ))),
        }
    }
}

/// Structured host Linux kernel, BTF CO-RE, BPF LSM, `bpffs`, cgroup v2, and capability
/// pre-flight report.
///
/// Field names and JSON schema match `bulkhead doctor --json` 1:1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EbpfPreflightReport {
    /// BULKHEAD semantic version.
    pub version: String,
    /// BULKHEAD wire protocol version.
    pub protocol_version: String,
    /// Default causal graph arena budget in MiB.
    pub arena_max_mb: usize,
    /// Default ringbuf backpressure watermark percentage.
    pub ringbuf_backpressure_pct: u8,
    /// Raw Linux kernel release string from `/proc/sys/kernel/osrelease`.
    pub kernel_release: String,
    /// Parsed kernel major version, if available.
    pub kernel_major: Option<u32>,
    /// Parsed kernel minor version, if available.
    pub kernel_minor: Option<u32>,
    /// Parsed kernel patch version, if available.
    pub kernel_patch: Option<u32>,
    /// `true` if kernel is `>= 5.7` (BPF LSM support).
    pub kernel_version_ok: bool,
    /// `true` if kernel is `>= 5.8` (`BPF_MAP_TYPE_RINGBUF`).
    pub kernel_ringbuf_ok: bool,
    /// `true` if kernel is `>= 5.11` (`BPF_MAP_TYPE_TASK_STORAGE`).
    pub kernel_task_storage_ok: bool,
    /// `true` if `/sys/kernel/btf/vmlinux` exists for CO-RE relocations.
    pub btf_vmlinux_present: bool,
    /// `true` if `bpf` is present in `/sys/kernel/security/lsm`.
    pub bpf_lsm_enabled: bool,
    /// Ordered list of active Linux Security Modules from `/sys/kernel/security/lsm`.
    pub active_lsm_list: Vec<String>,
    /// `true` if a `bpf` filesystem is mounted at `/sys/fs/bpf` (or `<sys_root>/fs/bpf`).
    pub bpffs_mounted: bool,
    /// `true` if the mounted `bpffs` mount options include `rw`.
    pub bpffs_writable: bool,
    /// `true` if cgroup v2 unified hierarchy is mounted (`<sys_root>/fs/cgroup/cgroup.controllers`).
    pub cgroup_v2_mounted: bool,
    /// `true` if `<proc_root>/self/maps` exists and is visible.
    pub proc_self_readable: bool,
    /// 16-char lowercase hex `CapEff` bitmask from `<proc_root>/self/status`.
    pub cap_eff_hex: String,
    /// `true` if process holds `CAP_BPF` (or `CAP_SYS_ADMIN`).
    pub has_cap_bpf: bool,
    /// `true` if process holds `CAP_PERFMON` (or `CAP_SYS_ADMIN`).
    pub has_cap_perfmon: bool,
    /// `true` if process holds `CAP_SYS_PTRACE`.
    pub has_cap_sys_ptrace: bool,
    /// `true` if process holds `CAP_SYS_ADMIN`.
    pub has_cap_sys_admin: bool,
    /// Parsed integer value of `/proc/sys/kernel/unprivileged_bpf_disabled`, if readable.
    pub unprivileged_bpf_disabled: Option<u8>,
    /// Parsed integer value of `/proc/sys/net/core/bpf_jit_harden`, if readable.
    #[serde(default)]
    pub bpf_jit_harden: Option<u8>,
    /// Computed host readiness tier (`FULL_EBPF_LSM_ENFORCE`, `OBSERVE_AND_USERSPACE_READY`,
    /// or `DEGRADED_LEGACY_FALLBACK`).
    pub readiness_tier: String,
    /// Actionable remediation recommendations for any unmet eBPF prerequisites.
    pub recommendations: Vec<String>,
}

/// Parse leading `major.minor[.patch]` integers from `/proc/sys/kernel/osrelease`
/// (e.g., `"6.8.0-155-generic"` -> `(Some(6), Some(8), Some(0))`).
fn parse_kernel_semver(release: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    let core = release
        .trim()
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .next()
        .unwrap_or("");
    let mut parts = core.split('.');
    let major = parts.next().and_then(|s| s.parse::<u32>().ok());
    let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
    let patch = parts.next().and_then(|s| s.parse::<u32>().ok());
    (major, minor, patch)
}

fn kernel_at_least(major: Option<u32>, minor: Option<u32>, req_maj: u32, req_min: u32) -> bool {
    match (major, minor) {
        (Some(maj), Some(min)) => (maj, min) >= (req_maj, req_min),
        _ => false,
    }
}

/// Inspect `<proc_root>/self/mounts` for a mounted `bpf` filesystem at `/sys/fs/bpf`
/// (or `<sys_root>/fs/bpf`) without performing any filesystem writes.
fn inspect_bpffs_mount(proc_root: &Path, sys_root: &Path) -> (bool, bool) {
    let mounts_path = proc_root.join("self/mounts");
    let Ok(raw) = fs::read_to_string(&mounts_path) else {
        return (false, false);
    };
    let custom_bpffs = sys_root.join("fs/bpf");
    let custom_bpffs_str = custom_bpffs.to_string_lossy();

    for line in raw.lines() {
        let mut fields = line.split_whitespace();
        let _source = fields.next();
        let Some(target) = fields.next() else {
            continue;
        };
        let Some(fstype) = fields.next() else {
            continue;
        };
        let opts = fields.next().unwrap_or("");
        if fstype == "bpf" && (target == "/sys/fs/bpf" || target == custom_bpffs_str.as_ref()) {
            let writable = opts.split(',').any(|opt| opt == "rw");
            return (true, writable);
        }
    }
    (false, false)
}

/// Parse `CapEff:` hexadecimal bitmask from `<proc_root>/self/status`.
fn parse_cap_eff(proc_root: &Path) -> (String, u64) {
    let status_path = proc_root.join("self/status");
    let Ok(raw) = fs::read_to_string(&status_path) else {
        return ("0000000000000000".to_owned(), 0);
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let trimmed = rest.trim();
            if let Ok(bits) = u64::from_str_radix(trimmed, 16) {
                return (format!("{bits:016x}"), bits);
            }
        }
    }
    ("0000000000000000".to_owned(), 0)
}

impl EbpfPreflightReport {
    /// Probe Linux kernel eBPF CO-RE, LSM, `bpffs`, cgroup v2, and process capability readiness
    /// from explicit `proc_root` and `sys_root` paths (100% read-only & non-root safe).
    #[must_use]
    pub fn probe_from_roots(proc_root: &Path, sys_root: &Path) -> Self {
        let kernel_release = fs::read_to_string(proc_root.join("sys/kernel/osrelease"))
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "unknown".to_owned());
        let (kernel_major, kernel_minor, kernel_patch) = parse_kernel_semver(&kernel_release);
        let kernel_version_ok = kernel_at_least(kernel_major, kernel_minor, 5, 7);
        let kernel_ringbuf_ok = kernel_at_least(kernel_major, kernel_minor, 5, 8);
        let kernel_task_storage_ok = kernel_at_least(kernel_major, kernel_minor, 5, 11);

        let btf_vmlinux_present = sys_root.join("kernel/btf/vmlinux").exists();
        let active_lsm_list: Vec<String> = fs::read_to_string(sys_root.join("kernel/security/lsm"))
            .map(|s| {
                s.split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let bpf_lsm_enabled = active_lsm_list.iter().any(|item| item == "bpf");

        let (bpffs_mounted, bpffs_writable) = inspect_bpffs_mount(proc_root, sys_root);
        let cgroup_v2_mounted = sys_root.join("fs/cgroup/cgroup.controllers").exists();
        let proc_self_readable = proc_root.join("self/maps").exists();

        let (cap_eff_hex, cap_eff_bits) = parse_cap_eff(proc_root);
        let has_cap_sys_admin = (cap_eff_bits & (1u64 << CAP_SYS_ADMIN_BIT)) != 0;
        let has_cap_bpf = ((cap_eff_bits & (1u64 << CAP_BPF_BIT)) != 0) || has_cap_sys_admin;
        let has_cap_perfmon =
            ((cap_eff_bits & (1u64 << CAP_PERFMON_BIT)) != 0) || has_cap_sys_admin;
        let has_cap_sys_ptrace = (cap_eff_bits & (1u64 << CAP_SYS_PTRACE_BIT)) != 0;

        let unprivileged_bpf_disabled =
            fs::read_to_string(proc_root.join("sys/kernel/unprivileged_bpf_disabled"))
                .ok()
                .and_then(|s| s.trim().parse::<u8>().ok());
        let bpf_jit_harden = fs::read_to_string(proc_root.join("sys/net/core/bpf_jit_harden"))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok());

        let mut recommendations = Vec::new();
        if !kernel_version_ok {
            recommendations.push(format!(
                "Upgrade Linux kernel to >= 5.11 (detected `{kernel_release}`) for BPF LSM, BPF_MAP_TYPE_RINGBUF (>=5.8), and BPF_MAP_TYPE_TASK_STORAGE (>=5.11)."
            ));
        } else if !kernel_task_storage_ok {
            recommendations.push(format!(
                "Upgrade Linux kernel to >= 5.11 (detected `{kernel_release}`) to enable BPF_MAP_TYPE_TASK_STORAGE per-task taint maps."
            ));
        }
        if !btf_vmlinux_present {
            recommendations.push(
                "Enable CONFIG_DEBUG_INFO_BTF=y so /sys/kernel/btf/vmlinux is present for portable eBPF CO-RE."
                    .to_owned(),
            );
        }
        if !bpf_lsm_enabled {
            let suggested_lsm = if active_lsm_list.is_empty() {
                "lockdown,capability,landlock,yama,apparmor,bpf".to_owned()
            } else {
                format!("{},bpf", active_lsm_list.join(","))
            };
            recommendations.push(format!(
                "Add `bpf` to kernel boot parameter `lsm={suggested_lsm}` (requires CONFIG_BPF_LSM=y) to enable active eBPF LSM enforcement."
            ));
        }
        if !bpffs_mounted {
            recommendations.push(
                "Mount bpffs at /sys/fs/bpf (`mount -t bpf bpffs /sys/fs/bpf`) for pinned BULKHEAD maps and links."
                    .to_owned(),
            );
        } else if !bpffs_writable {
            recommendations.push(
                "Remount /sys/fs/bpf read-write (`rw`) so bulkheadd can pin eBPF ringbuf and policy maps."
                    .to_owned(),
            );
        }
        if !cgroup_v2_mounted {
            recommendations.push(
                "Enable cgroup v2 unified hierarchy (`systemd.unified_cgroup_hierarchy=1`) for per-cgroup 70% ringbuf backpressure."
                    .to_owned(),
            );
        }
        if !has_cap_bpf || !has_cap_perfmon {
            recommendations.push(
                "Grant least-privilege Linux capabilities `CAP_BPF`, `CAP_PERFMON`, and `CAP_SYS_PTRACE` to bulkheadd (matching deploy/helm/bulkhead/values.yaml; never `--privileged`)."
                    .to_owned(),
            );
        }

        let readiness_tier = if kernel_task_storage_ok
            && btf_vmlinux_present
            && bpf_lsm_enabled
            && bpffs_mounted
            && bpffs_writable
            && cgroup_v2_mounted
            && has_cap_bpf
            && has_cap_perfmon
        {
            TIER_FULL_EBPF_LSM_ENFORCE
        } else if kernel_version_ok
            && proc_self_readable
            && (btf_vmlinux_present || cgroup_v2_mounted)
        {
            TIER_OBSERVE_AND_USERSPACE_READY
        } else {
            TIER_DEGRADED_LEGACY_FALLBACK
        }
        .to_owned();

        Self {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            protocol_version: bulkhead_protocol::PROTOCOL_VERSION.to_owned(),
            arena_max_mb: bulkhead_graph::DEFAULT_ARENA_MAX_MB,
            ringbuf_backpressure_pct: bulkhead_graph::DEFAULT_RINGBUF_BACKPRESSURE_PCT,
            kernel_release,
            kernel_major,
            kernel_minor,
            kernel_patch,
            kernel_version_ok,
            kernel_ringbuf_ok,
            kernel_task_storage_ok,
            btf_vmlinux_present,
            bpf_lsm_enabled,
            active_lsm_list,
            bpffs_mounted,
            bpffs_writable,
            cgroup_v2_mounted,
            proc_self_readable,
            cap_eff_hex,
            has_cap_bpf,
            has_cap_perfmon,
            has_cap_sys_ptrace,
            has_cap_sys_admin,
            unprivileged_bpf_disabled,
            bpf_jit_harden,
            readiness_tier,
            recommendations,
        }
    }

    /// Probe the live host `/proc` and `/sys` filesystems (100% read-only & non-root safe).
    #[must_use]
    pub fn probe_live() -> Self {
        Self::probe_from_roots(Path::new("/proc"), Path::new("/sys"))
    }

    /// Return `true` iff every strict eBPF CO-RE + BPF LSM enforcement prerequisite is satisfied.
    #[must_use]
    pub fn is_full_ebpf_ready(&self) -> bool {
        self.kernel_task_storage_ok
            && self.btf_vmlinux_present
            && self.bpf_lsm_enabled
            && self.bpffs_mounted
            && self.bpffs_writable
            && self.cgroup_v2_mounted
            && self.has_cap_bpf
            && self.has_cap_perfmon
    }

    /// Collect all unmet strict eBPF enforcement prerequisites (empty iff [`Self::is_full_ebpf_ready`]).
    #[must_use]
    pub fn strict_failure_reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        if !self.kernel_task_storage_ok {
            reasons.push(format!(
                "kernel release `{}` does not satisfy >= 5.11 required for BPF_MAP_TYPE_TASK_STORAGE",
                self.kernel_release
            ));
        }
        if !self.btf_vmlinux_present {
            reasons.push(
                "CO-RE BTF vmlinux missing at /sys/kernel/btf/vmlinux (CONFIG_DEBUG_INFO_BTF=y required)"
                    .to_owned(),
            );
        }
        if !self.bpf_lsm_enabled {
            reasons.push(format!(
                "BPF LSM (`bpf`) not active in /sys/kernel/security/lsm (active: [{}])",
                self.active_lsm_list.join(",")
            ));
        }
        if !self.bpffs_mounted {
            reasons.push("bpffs is not mounted at /sys/fs/bpf".to_owned());
        } else if !self.bpffs_writable {
            reasons.push("bpffs at /sys/fs/bpf is mounted read-only (requires rw)".to_owned());
        }
        if !self.cgroup_v2_mounted {
            reasons.push("cgroup v2 unified hierarchy not mounted at /sys/fs/cgroup".to_owned());
        }
        if !self.has_cap_bpf {
            reasons.push(format!(
                "missing CAP_BPF capability (CapEff=0x{})",
                self.cap_eff_hex
            ));
        }
        if !self.has_cap_perfmon {
            reasons.push(format!(
                "missing CAP_PERFMON capability (CapEff=0x{})",
                self.cap_eff_hex
            ));
        }
        reasons
    }

    /// Compute the effective daemon eBPF tier for a configured [`EbpfMode`].
    #[must_use]
    pub fn effective_tier_for_mode(&self, mode: EbpfMode) -> String {
        match mode {
            EbpfMode::Userspace => TIER_USERSPACE_ONLY.to_owned(),
            EbpfMode::Auto | EbpfMode::Strict => self.readiness_tier.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::TempDir;

    use super::*;

    fn write_full_ebpf_fixture(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");

        fs::create_dir_all(proc_root.join("sys/kernel")).expect("mkdir proc/sys/kernel");
        fs::create_dir_all(proc_root.join("self")).expect("mkdir proc/self");
        fs::create_dir_all(sys_root.join("kernel/btf")).expect("mkdir sys/kernel/btf");
        fs::create_dir_all(sys_root.join("kernel/security")).expect("mkdir sys/kernel/security");
        fs::create_dir_all(sys_root.join("fs/cgroup")).expect("mkdir sys/fs/cgroup");

        fs::write(
            proc_root.join("sys/kernel/osrelease"),
            "6.8.0-155-generic\n",
        )
        .expect("osrel");
        fs::write(
            proc_root.join("sys/kernel/unprivileged_bpf_disabled"),
            "2\n",
        )
        .expect("unpriv");
        fs::write(
            proc_root.join("self/mounts"),
            "bpffs /sys/fs/bpf bpf rw,nosuid,nodev,noexec,relatime 0 0\n",
        )
        .expect("mounts");
        fs::write(
            proc_root.join("self/maps"),
            "00400000-00401000 r-xp 00000000 00:00 0\n",
        )
        .expect("maps");
        // CAP_BPF (39) | CAP_PERFMON (38) | CAP_SYS_PTRACE (19) = 0x000000c000080000
        let cap_bits: u64 =
            (1u64 << CAP_BPF_BIT) | (1u64 << CAP_PERFMON_BIT) | (1u64 << CAP_SYS_PTRACE_BIT);
        fs::write(
            proc_root.join("self/status"),
            format!("Name:\tbulkheadd\nCapEff:\t{cap_bits:016x}\n"),
        )
        .expect("status");

        fs::write(sys_root.join("kernel/btf/vmlinux"), b"BTF").expect("btf");
        fs::write(
            sys_root.join("kernel/security/lsm"),
            "lockdown,capability,yama,apparmor,bpf\n",
        )
        .expect("lsm");
        fs::write(
            sys_root.join("fs/cgroup/cgroup.controllers"),
            "cpuset cpu io memory pids\n",
        )
        .expect("cgroup");

        (proc_root, sys_root)
    }

    #[test]
    fn ebpf_mode_parse_display_and_serde_roundtrip() {
        assert_eq!(EbpfMode::default(), EbpfMode::Auto);
        for (raw, expected) in [
            ("auto", EbpfMode::Auto),
            ("STRICT", EbpfMode::Strict),
            ("  userspace ", EbpfMode::Userspace),
        ] {
            let parsed: EbpfMode = raw.parse().expect("parse ebpf_mode");
            assert_eq!(parsed, expected);
            let encoded = serde_json::to_string(&parsed).expect("serialize");
            assert_eq!(encoded, format!("\"{parsed}\""));
            let decoded: EbpfMode = serde_json::from_str(&encoded).expect("deserialize");
            assert_eq!(decoded, expected);
        }
        assert!("bogus".parse::<EbpfMode>().is_err());
    }

    #[test]
    fn preflight_report_hermetic_full_ebpf_fixture_passes_strict_and_matches_doctor_schema() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());

        let report = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(report.is_full_ebpf_ready());
        assert!(report.strict_failure_reasons().is_empty());
        assert!(report.recommendations.is_empty());
        assert_eq!(report.readiness_tier, TIER_FULL_EBPF_LSM_ENFORCE);
        assert_eq!(
            report.effective_tier_for_mode(EbpfMode::Strict),
            TIER_FULL_EBPF_LSM_ENFORCE
        );
        assert_eq!(
            report.effective_tier_for_mode(EbpfMode::Auto),
            TIER_FULL_EBPF_LSM_ENFORCE
        );
        assert_eq!(
            report.effective_tier_for_mode(EbpfMode::Userspace),
            TIER_USERSPACE_ONLY
        );
        assert_eq!(report.kernel_major, Some(6));
        assert_eq!(report.kernel_minor, Some(8));
        assert_eq!(report.kernel_patch, Some(0));
        assert!(report.has_cap_bpf);
        assert!(report.has_cap_perfmon);
        assert!(report.has_cap_sys_ptrace);
        assert!(!report.has_cap_sys_admin);
        assert_eq!(report.unprivileged_bpf_disabled, Some(2));

        // Verify 100% parity with bulkhead doctor --json's 26 JSON keys.
        let json = serde_json::to_value(&report).expect("to json");
        let obj = json.as_object().expect("json object");
        let expected_keys = [
            "version",
            "protocol_version",
            "arena_max_mb",
            "ringbuf_backpressure_pct",
            "kernel_release",
            "kernel_major",
            "kernel_minor",
            "kernel_patch",
            "kernel_version_ok",
            "kernel_ringbuf_ok",
            "kernel_task_storage_ok",
            "btf_vmlinux_present",
            "bpf_lsm_enabled",
            "active_lsm_list",
            "bpffs_mounted",
            "bpffs_writable",
            "cgroup_v2_mounted",
            "proc_self_readable",
            "cap_eff_hex",
            "has_cap_bpf",
            "has_cap_perfmon",
            "has_cap_sys_ptrace",
            "has_cap_sys_admin",
            "unprivileged_bpf_disabled",
            "bpf_jit_harden",
            "readiness_tier",
            "recommendations",
        ];
        assert_eq!(obj.len(), expected_keys.len());
        for key in expected_keys {
            assert!(obj.contains_key(key), "missing expected JSON key `{key}`");
        }
    }

    #[test]
    fn preflight_report_hermetic_partial_and_degraded_fixtures_report_exact_failure_reasons() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());

        // 1. Make bpffs read-only and drop capabilities -> OBSERVE_AND_USERSPACE_READY
        fs::write(
            proc_root.join("self/mounts"),
            "bpffs /sys/fs/bpf bpf ro,nosuid 0 0\n",
        )
        .expect("ro mounts");
        fs::write(proc_root.join("self/status"), "CapEff:\t0000000000000000\n").expect("zero cap");
        fs::write(
            sys_root.join("kernel/security/lsm"),
            "lockdown,capability,apparmor\n",
        )
        .expect("no bpf lsm");

        let partial = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(!partial.is_full_ebpf_ready());
        assert_eq!(partial.readiness_tier, TIER_OBSERVE_AND_USERSPACE_READY);
        assert!(partial.bpffs_mounted);
        assert!(!partial.bpffs_writable);
        let reasons = partial.strict_failure_reasons();
        assert_eq!(reasons.len(), 4);
        assert!(reasons.iter().any(|r| r.contains("BPF LSM")));
        assert!(reasons.iter().any(|r| r.contains("read-only")));
        assert!(reasons.iter().any(|r| r.contains("CAP_BPF")));
        assert!(reasons.iter().any(|r| r.contains("CAP_PERFMON")));

        // 2. Empty proc + sys roots -> DEGRADED_LEGACY_FALLBACK with all 7 unmet checks
        let empty = TempDir::new().expect("empty");
        let degraded = EbpfPreflightReport::probe_from_roots(
            &empty.path().join("no_proc"),
            &empty.path().join("no_sys"),
        );
        assert!(!degraded.is_full_ebpf_ready());
        assert_eq!(degraded.readiness_tier, TIER_DEGRADED_LEGACY_FALLBACK);
        assert_eq!(degraded.strict_failure_reasons().len(), 7);
        assert_eq!(
            degraded.effective_tier_for_mode(EbpfMode::Userspace),
            TIER_USERSPACE_ONLY
        );
    }

    #[test]
    fn preflight_kernel_semver_boundaries_5_7_5_8_5_11() {
        let cases = [
            ("5.6.99-lts", false, false, false),
            ("5.7.0", true, false, false),
            ("5.8.0-generic", true, true, false),
            ("5.10.210-1", true, true, false),
            ("5.11.0", true, true, true),
            ("6.12.1-arch1-1", true, true, true),
            ("not-a-version", false, false, false),
        ];
        for (rel, v_ok, rb_ok, ts_ok) in cases {
            let tmp = TempDir::new().expect("tempdir");
            let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());
            fs::write(proc_root.join("sys/kernel/osrelease"), format!("{rel}\n")).expect("osrel");
            let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
            assert_eq!(rep.kernel_version_ok, v_ok, "release={rel}");
            assert_eq!(rep.kernel_ringbuf_ok, rb_ok, "release={rel}");
            assert_eq!(rep.kernel_task_storage_ok, ts_ok, "release={rel}");
            assert_eq!(
                rep.is_full_ebpf_ready(),
                rep.strict_failure_reasons().is_empty(),
                "release={rel}"
            );
        }
    }

    #[test]
    fn preflight_cap_sys_admin_implies_cap_bpf_and_cap_perfmon() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());
        let sys_admin_only = 1u64 << CAP_SYS_ADMIN_BIT;
        fs::write(
            proc_root.join("self/status"),
            format!("CapEff:\t{sys_admin_only:016x}\n"),
        )
        .expect("status");
        let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep.has_cap_sys_admin);
        assert!(rep.has_cap_bpf);
        assert!(rep.has_cap_perfmon);
        assert!(!rep.has_cap_sys_ptrace);
        assert!(rep.is_full_ebpf_ready());

        // CAP_BPF alone does not imply CAP_PERFMON.
        let bpf_only = 1u64 << CAP_BPF_BIT;
        fs::write(
            proc_root.join("self/status"),
            format!("CapEff:\t{bpf_only:016x}\n"),
        )
        .expect("status");
        let rep2 = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep2.has_cap_bpf);
        assert!(!rep2.has_cap_perfmon);
        assert!(!rep2.is_full_ebpf_ready());
    }

    #[test]
    fn preflight_custom_sys_root_bpffs_mount_target_and_non_bpf_fstype() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());
        let custom_target = sys_root.join("fs/bpf");

        // Wrong fstype mounted at /sys/fs/bpf must not count as bpffs.
        fs::write(
            proc_root.join("self/mounts"),
            "tmpfs /sys/fs/bpf tmpfs rw,nosuid 0 0\n",
        )
        .expect("mounts");
        let rep_wrong = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(!rep_wrong.bpffs_mounted);
        assert!(!rep_wrong.bpffs_writable);

        // Valid custom `<sys_root>/fs/bpf` mount with `rw` succeeds.
        fs::write(
            proc_root.join("self/mounts"),
            format!("bpffs {} bpf relatime,rw 0 0\n", custom_target.display()),
        )
        .expect("mounts");
        let rep_custom = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep_custom.bpffs_mounted);
        assert!(rep_custom.bpffs_writable);
        assert!(rep_custom.is_full_ebpf_ready());
    }

    #[test]
    fn preflight_lsm_list_whitespace_and_partial_name_non_match() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());

        fs::write(
            sys_root.join("kernel/security/lsm"),
            "lockdown,ebpf,bpf_custom,apparmor\n",
        )
        .expect("lsm");
        let rep_partial = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(!rep_partial.bpf_lsm_enabled);

        fs::write(
            sys_root.join("kernel/security/lsm"),
            " lockdown , bpf , yama , \n",
        )
        .expect("lsm");
        let rep_exact = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep_exact.bpf_lsm_enabled);
        assert_eq!(rep_exact.active_lsm_list, vec!["lockdown", "bpf", "yama"]);
    }

    #[test]
    fn preflight_unprivileged_bpf_disabled_parsing_and_missing_file() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());

        for (raw, expected) in [("0\n", Some(0)), ("1\n", Some(1)), ("abc\n", None)] {
            fs::write(proc_root.join("sys/kernel/unprivileged_bpf_disabled"), raw)
                .expect("write unpriv");
            let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
            assert_eq!(rep.unprivileged_bpf_disabled, expected);
        }
        fs::remove_file(proc_root.join("sys/kernel/unprivileged_bpf_disabled")).expect("rm");
        let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert_eq!(rep.unprivileged_bpf_disabled, None);
    }

    #[test]
    fn preflight_recommendations_preserve_existing_lsm_list_when_suggesting_bpf() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());

        fs::write(sys_root.join("kernel/security/lsm"), "lockdown,yama\n").expect("lsm");
        let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep
            .recommendations
            .iter()
            .any(|r| r.contains("lsm=lockdown,yama,bpf")));

        fs::remove_file(sys_root.join("kernel/security/lsm")).expect("rm lsm");
        let rep_empty = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert!(rep_empty
            .recommendations
            .iter()
            .any(|r| r.contains("lsm=lockdown,capability,landlock,yama,apparmor,bpf")));
    }

    #[test]
    fn preflight_strict_failure_reasons_isolate_each_single_prerequisite() {
        type FixtureMutator = fn(&Path, &Path);
        // Fault each prerequisite independently and assert exactly 1 strict failure reason.
        let faults: [(&str, FixtureMutator); 8] = [
            ("kernel_5_10", |p, _| {
                fs::write(p.join("sys/kernel/osrelease"), "5.10.0\n").expect("w");
            }),
            ("no_btf", |_, s| {
                fs::remove_file(s.join("kernel/btf/vmlinux")).expect("rm");
            }),
            ("no_bpf_lsm", |_, s| {
                fs::write(s.join("kernel/security/lsm"), "lockdown,apparmor\n").expect("w");
            }),
            ("no_bpffs", |p, _| {
                fs::write(p.join("self/mounts"), "proc /proc proc rw 0 0\n").expect("w");
            }),
            ("ro_bpffs", |p, _| {
                fs::write(p.join("self/mounts"), "bpffs /sys/fs/bpf bpf ro 0 0\n").expect("w");
            }),
            ("no_cgroup_v2", |_, s| {
                fs::remove_file(s.join("fs/cgroup/cgroup.controllers")).expect("rm");
            }),
            ("no_cap_bpf", |p, _| {
                let bits = 1u64 << CAP_PERFMON_BIT;
                fs::write(p.join("self/status"), format!("CapEff:\t{bits:016x}\n")).expect("w");
            }),
            ("no_cap_perfmon", |p, _| {
                let bits = 1u64 << CAP_BPF_BIT;
                fs::write(p.join("self/status"), format!("CapEff:\t{bits:016x}\n")).expect("w");
            }),
        ];

        for (label, mutate) in faults {
            let tmp = TempDir::new().expect("tempdir");
            let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());
            mutate(&proc_root, &sys_root);
            let rep = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
            assert!(!rep.is_full_ebpf_ready(), "fault={label}");
            let reasons = rep.strict_failure_reasons();
            assert_eq!(reasons.len(), 1, "fault={label} reasons={reasons:?}");
        }
    }

    #[test]
    fn preflight_probe_live_and_json_roundtrip_are_consistent() {
        let live = EbpfPreflightReport::probe_live();
        assert_eq!(live.version, env!("CARGO_PKG_VERSION"));
        assert_eq!(live.protocol_version, bulkhead_protocol::PROTOCOL_VERSION);
        assert_eq!(live.cap_eff_hex.len(), 16);
        assert_eq!(
            live.is_full_ebpf_ready(),
            live.strict_failure_reasons().is_empty()
        );

        let serialized = serde_json::to_string(&live).expect("serialize");
        let decoded: EbpfPreflightReport = serde_json::from_str(&serialized).expect("deserialize");
        assert_eq!(decoded, live);
    }

    #[test]
    fn preflight_effective_tier_userspace_always_overrides_host_tier() {
        let tmp = TempDir::new().expect("tempdir");
        let (proc_root, sys_root) = write_full_ebpf_fixture(tmp.path());
        let full = EbpfPreflightReport::probe_from_roots(&proc_root, &sys_root);
        assert_eq!(
            full.effective_tier_for_mode(EbpfMode::Userspace),
            TIER_USERSPACE_ONLY
        );
        assert_eq!(
            full.effective_tier_for_mode(EbpfMode::Auto),
            TIER_FULL_EBPF_LSM_ENFORCE
        );
        assert_eq!(
            full.effective_tier_for_mode(EbpfMode::Strict),
            TIER_FULL_EBPF_LSM_ENFORCE
        );
    }
}
