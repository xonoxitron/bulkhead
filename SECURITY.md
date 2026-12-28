# Security Policy

## Supported Versions

| Version | Supported | Security & eBPF Verifier Fixes |
|---|---|---|
| `0.5.x` (`main`) | Yes | Full support (`v0.5.0`) |
| `< 0.5.0` | No | Upgrade to `v0.5.0` |

## Scope of High-Priority Security Reports

Because **BULKHEAD** operates at the Linux host/kernel containment boundary, we treat the following classes of vulnerabilities as **Critical / High** priority:

1. **eBPF Verifier Safety & Memory Bounds Issues:** Any statically loaded BPF CO-RE template (`bpf/*.bpf.c`) triggering verifier rejection regressions, out-of-bounds map accesses, stack overflow, or LTS kernel verifier logic edge cases.
2. **Containment & Taint Bypasses:**
   - Forging or stripping the 16-byte `X-Caplock-Lineage` header (`flags[b4..15]` SipHash-2-4 tag bypass) or breaking `TASK_STORAGE` taint propagation.
   - Evading 70%-watermark per-cgroup ringbuf backpressure to cause silent telemetry drops.
   - Evading ancestor-pinned arena DAG retention to blind causal ancestry.
   - Breaking the Shared-Daemon Split-Isolation invariant ($w = \infty$ immutable pools) to trigger weaponized min-cut self-DoS.
3. **`.bee` Shield & Watchdog Bypass:**
   - Bypassing Sigstore / TPM 2.0 keyring verification or `ttl_days <= 14` expiration checks.
   - Poisoning the authenticated-cohort shadow replay corpus or triggering the `<10 ms` local watchdog from unauthenticated ingress traffic.
4. **Daemon Privilege Escalation & IPC Tampering:**
   - Arbitrary command/memory execution via `/run/bulkhead/trigger.sock` or `/run/caplock/control.sock` message parsing (`KillSignal/v1`, `ContainmentTrigger/v1`).
   - Breaking the `<150 MB` cgroup memory bound or leaking host secrets into OCSF / EU CRA forensic exports.

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities.**

Instead, report privately via one of the following channels:

1. **GitHub Private Vulnerability Reporting** *(preferred)*: Submit an advisory at [`https://github.com/xonoxitron/bulkhead/security/advisories/new`](https://github.com/xonoxitron/bulkhead/security/advisories/new) with a minimal reproduction, affected crate or BPF template, kernel version (`uname -a`), and impact assessment.
2. **Direct Maintainer Contact:** Contact [`@xonoxitron`](https://github.com/xonoxitron) privately via GitHub if GitHub Security Advisories are unavailable.

### Response SLAs

- **Acknowledgment:** Within 24 hours.
- **Triage & Severity Classification:** Within 72 hours.
- **Coordinated Disclosure & Fix Window:** Critical kernel/containment bypasses targeted within 7 days; High/Medium issues within 30 days.
- **EU CRA Alignment:** Active exploitation advisories follow the statutory 24-hour early warning / 72-hour notification timeline aligned with EU Regulation 2024/2847 (Cyber Resilience Act).
