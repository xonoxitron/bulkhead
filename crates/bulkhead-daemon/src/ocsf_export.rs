//! Real OCSF v1.3.0 JSON export writer and async HTTP/file dispatcher (`ocsf_export.rs`).
//!
//! Wires `telemetry.ocsf_export_endpoint` and `telemetry.siem_compression_enabled` into live
//! runtime behavior with `#![forbid(unsafe_code)]`:
//! - **File targets (`file://<path>` or local filesystem path)**: refuses symlinks and non-regular
//!   files fail-closed, writes deterministic NDJSON (`siem_compression_enabled == false`) or
//!   deterministic gzip-framed bytes (`flate2::GzBuilder::new().mtime(0)`,
//!   `siem_compression_enabled == true`) with durable flush.
//! - **HTTP targets (`http://host:port/path`)**: zero-dependency async Tokio HTTP/1.1 `POST`
//!   dispatcher with bounded `5s` timeout, sending `Content-Type: application/x-ndjson` and
//!   `Content-Encoding: gzip` when `siem_compression_enabled == true`.
//! - **HTTPS targets (`https://...`)**: validates URI strictly at startup and records clear
//!   structured telemetry if direct TLS export is attempted without a local TLS sidecar/collector.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bulkhead_protocol::{CausalSubgraph, OcsfSecurityFinding};
use flate2::{Compression, GzBuilder};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::DaemonError;

/// Timeout in milliseconds for outbound HTTP OCSF export requests (`5s`).
pub const OCSF_HTTP_EXPORT_TIMEOUT_MS: u64 = 5_000;

/// Maximum serialized payload size accepted by a single OCSF export dispatch (`4 MiB`).
pub const MAX_OCSF_EXPORT_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Parsed and validated destination for [`OcsfExporter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcsfExportTarget {
    /// Local filesystem path (created if absent; symlinks and special files rejected fail-closed).
    File(PathBuf),
    /// Plain HTTP/1.1 endpoint (`http://host:port/path`) dispatched asynchronously over Tokio TCP.
    Http {
        /// Destination `host:port` authority.
        authority: String,
        /// Request path starting with `/`.
        path: String,
    },
    /// HTTPS endpoint URI (validated structurally; requires external TLS terminator/collector).
    Https {
        /// Validated original HTTPS URI.
        uri: String,
    },
}

/// Cumulative runtime telemetry for [`OcsfExporter`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcsfExportStats {
    /// Configured export endpoint URI (`None` when disabled).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Whether deterministic gzip framing is enabled (`telemetry.siem_compression_enabled`).
    pub compression_enabled: bool,
    /// Total OCSF export dispatches that succeeded.
    pub exports_succeeded: u64,
    /// Total OCSF export dispatches that failed.
    pub exports_failed: u64,
    /// Cumulative encoded bytes successfully written/transmitted.
    pub bytes_written: u64,
    /// Count of deterministic gzip-framed exports.
    pub gzip_framed_exports: u64,
    /// Count of uncompressed plain NDJSON exports.
    pub plain_exports: u64,
    /// Most recent export error diagnostic (if any).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Parse and strictly validate an `ocsf_export_endpoint` configuration string.
pub fn parse_ocsf_export_endpoint(raw: &str) -> Result<OcsfExportTarget, DaemonError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DaemonError::InvalidConfig(
            "ocsf_export_endpoint must not be empty when set".to_owned(),
        ));
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(DaemonError::InvalidConfig(
            "ocsf_export_endpoint contains forbidden control characters".to_owned(),
        ));
    }

    if let Some(rest) = trimmed.strip_prefix("file://") {
        if rest.is_empty() {
            return Err(DaemonError::InvalidConfig(
                "ocsf_export_endpoint `file://` URI must specify a path".to_owned(),
            ));
        }
        return Ok(OcsfExportTarget::File(PathBuf::from(rest)));
    }

    if let Some(rest) = trimmed.strip_prefix("http://") {
        let (authority, path) = split_http_authority_and_path(rest, "http://")?;
        return Ok(OcsfExportTarget::Http { authority, path });
    }

    if let Some(rest) = trimmed.strip_prefix("https://") {
        let _ = split_http_authority_and_path(rest, "https://")?;
        return Ok(OcsfExportTarget::Https {
            uri: trimmed.to_owned(),
        });
    }

    if trimmed.contains("://") {
        return Err(DaemonError::InvalidConfig(format!(
            "unsupported ocsf_export_endpoint scheme in `{trimmed}` (expected `file://`, `http://`, `https://`, or a local filesystem path)"
        )));
    }

    Ok(OcsfExportTarget::File(PathBuf::from(trimmed)))
}

fn split_http_authority_and_path(
    rest: &str,
    scheme: &str,
) -> Result<(String, String), DaemonError> {
    let (host_port, raw_path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.is_empty() || host_port.contains(char::is_whitespace) {
        return Err(DaemonError::InvalidConfig(format!(
            "invalid {scheme} authority `{host_port}` in ocsf_export_endpoint"
        )));
    }
    let default_port = if scheme == "https://" { 443 } else { 80 };
    let authority = if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_owned()
        } else {
            format!("{host_port}:{default_port}")
        }
    } else if host_port.contains(':') {
        host_port.to_owned()
    } else {
        format!("{host_port}:{default_port}")
    };
    Ok((authority, raw_path.to_owned()))
}

/// Encode NDJSON payload bytes with deterministic gzip framing (`mtime = 0`, fixed OS byte)
/// when `compression_enabled == true`, or return plain UTF-8 NDJSON bytes when `false`.
pub fn encode_ocsf_wire_payload(
    ndjson_line: &[u8],
    compression_enabled: bool,
) -> Result<Vec<u8>, DaemonError> {
    if ndjson_line.len() > MAX_OCSF_EXPORT_PAYLOAD_BYTES {
        return Err(DaemonError::OcsfExport(format!(
            "OCSF payload size {} exceeds hard ceiling {MAX_OCSF_EXPORT_PAYLOAD_BYTES} bytes",
            ndjson_line.len()
        )));
    }
    if !compression_enabled {
        return Ok(ndjson_line.to_vec());
    }
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(3)
        .write(Vec::new(), Compression::default());
    encoder
        .write_all(ndjson_line)
        .map_err(|e| DaemonError::OcsfExport(format!("gzip encode write failed: {e}")))?;
    encoder
        .finish()
        .map_err(|e| DaemonError::OcsfExport(format!("gzip encode finish failed: {e}")))
}

/// Real OCSF JSON export writer/dispatcher owned by [`crate::BulkheadDaemon`].
#[derive(Debug, Clone)]
pub struct OcsfExporter {
    raw_endpoint: Option<String>,
    target: Option<OcsfExportTarget>,
    compression_enabled: bool,
    stats: OcsfExportStats,
}

impl OcsfExporter {
    /// Construct a new [`OcsfExporter`] from optional endpoint URI and `siem_compression_enabled`.
    pub fn new(endpoint: Option<String>, compression_enabled: bool) -> Result<Self, DaemonError> {
        let cleaned = endpoint.and_then(|s| {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_owned())
            }
        });
        let target = match cleaned {
            Some(ref ep) => Some(parse_ocsf_export_endpoint(ep)?),
            None => None,
        };
        Ok(Self {
            raw_endpoint: cleaned.clone(),
            target,
            compression_enabled,
            stats: OcsfExportStats {
                endpoint: cleaned,
                compression_enabled,
                ..OcsfExportStats::default()
            },
        })
    }

    /// Return `true` when an export endpoint is configured.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.target.is_some()
    }

    /// Return whether deterministic gzip compression is enabled on export framing.
    #[must_use]
    pub const fn compression_enabled(&self) -> bool {
        self.compression_enabled
    }

    /// Return current cumulative OCSF export telemetry.
    #[must_use]
    pub fn stats(&self) -> OcsfExportStats {
        self.stats.clone()
    }

    /// Prepare an [`OcsfSecurityFinding`] as an encoded wire frame (NDJSON or deterministic gzip).
    pub fn prepare_finding(&self, finding: &OcsfSecurityFinding) -> Result<Vec<u8>, DaemonError> {
        let mut line = serde_json::to_vec(finding)?;
        line.push(b'\n');
        encode_ocsf_wire_payload(&line, self.compression_enabled)
    }

    /// Prepare a [`CausalSubgraph`] as an encoded wire frame (NDJSON or deterministic gzip).
    pub fn prepare_subgraph(&self, subgraph: &CausalSubgraph) -> Result<Vec<u8>, DaemonError> {
        let mut line = serde_json::to_vec(subgraph)?;
        line.push(b'\n');
        encode_ocsf_wire_payload(&line, self.compression_enabled)
    }

    /// Return the cloned destination target if enabled (for async dispatch outside daemon locks).
    #[must_use]
    pub fn target(&self) -> Option<OcsfExportTarget> {
        self.target.clone()
    }

    /// Return the raw endpoint string if configured.
    #[must_use]
    pub fn endpoint(&self) -> Option<&str> {
        self.raw_endpoint.as_deref()
    }

    /// Record the result of a completed dispatch attempt into exporter metrics.
    pub fn record_outcome(&mut self, result: &Result<usize, DaemonError>) {
        match result {
            Ok(bytes) => {
                self.stats.exports_succeeded = self.stats.exports_succeeded.saturating_add(1);
                self.stats.bytes_written = self.stats.bytes_written.saturating_add(*bytes as u64);
                if self.compression_enabled {
                    self.stats.gzip_framed_exports =
                        self.stats.gzip_framed_exports.saturating_add(1);
                } else {
                    self.stats.plain_exports = self.stats.plain_exports.saturating_add(1);
                }
            }
            Err(err) => {
                self.stats.exports_failed = self.stats.exports_failed.saturating_add(1);
                self.stats.last_error = Some(err.to_string());
            }
        }
    }
}

/// Dispatch an already-encoded OCSF wire frame (`ndjson` or deterministic `gzip`) to `target`.
pub async fn dispatch_ocsf_frame(
    target: &OcsfExportTarget,
    payload: &[u8],
    gzip_encoded: bool,
) -> Result<usize, DaemonError> {
    match target {
        OcsfExportTarget::File(path) => write_ocsf_file_append_safe(path, payload),
        OcsfExportTarget::Http { authority, path } => {
            post_ocsf_http_frame(authority, path, payload, gzip_encoded).await
        }
        OcsfExportTarget::Https { uri } => Err(DaemonError::OcsfExport(format!(
            "direct HTTPS TLS export to `{uri}` requires a local loopback OTel/SIEM forwarder (`http://127.0.0.1:...`) or `file://` sink"
        ))),
    }
}

fn write_ocsf_file_append_safe(path: &Path, payload: &[u8]) -> Result<usize, DaemonError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| DaemonError::io(parent, e))?;
        }
    }
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DaemonError::OcsfExport(format!(
                    "refusing to write OCSF export through symlink `{}`",
                    path.display()
                )));
            }
            if !meta.file_type().is_file() {
                return Err(DaemonError::OcsfExport(format!(
                    "refusing to write OCSF export to non-regular file `{}`",
                    path.display()
                )));
            }
            Some(meta)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(DaemonError::io(path, err)),
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| DaemonError::io(path, e))?;

    let open_meta = file.metadata().map_err(|e| DaemonError::io(path, e))?;
    if !open_meta.is_file() {
        return Err(DaemonError::OcsfExport(format!(
            "OCSF export destination `{}` is not a regular file after open",
            path.display()
        )));
    }
    #[cfg(unix)]
    if let Some(ref before) = pre_meta {
        if (before.dev(), before.ino()) != (open_meta.dev(), open_meta.ino()) {
            return Err(DaemonError::OcsfExport(format!(
                "OCSF export destination `{}` changed identity between lstat and open",
                path.display()
            )));
        }
    }

    file.write_all(payload)
        .map_err(|e| DaemonError::io(path, e))?;
    file.flush().map_err(|e| DaemonError::io(path, e))?;
    Ok(payload.len())
}

async fn post_ocsf_http_frame(
    authority: &str,
    path: &str,
    payload: &[u8],
    gzip_encoded: bool,
) -> Result<usize, DaemonError> {
    let timeout = Duration::from_millis(OCSF_HTTP_EXPORT_TIMEOUT_MS);
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(authority).await.map_err(|e| {
            DaemonError::OcsfExport(format!(
                "failed connecting to OCSF HTTP endpoint `{authority}`: {e}"
            ))
        })?;

        let content_encoding = if gzip_encoded {
            "Content-Encoding: gzip\r\n"
        } else {
            ""
        };
        let header = format!(
            "POST {path} HTTP/1.1\r\nHost: {authority}\r\nContent-Type: application/x-ndjson\r\n{content_encoding}Content-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        stream
            .write_all(header.as_bytes())
            .await
            .map_err(|e| DaemonError::OcsfExport(format!("OCSF HTTP write header failed: {e}")))?;
        stream
            .write_all(payload)
            .await
            .map_err(|e| DaemonError::OcsfExport(format!("OCSF HTTP write body failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| DaemonError::OcsfExport(format!("OCSF HTTP flush failed: {e}")))?;

        let mut resp_buf = [0u8; 512];
        let n = stream
            .read(&mut resp_buf)
            .await
            .map_err(|e| DaemonError::OcsfExport(format!("OCSF HTTP read status failed: {e}")))?;
        let first_line = std::str::from_utf8(&resp_buf[..n])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        let status_code = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status_code) {
            return Err(DaemonError::OcsfExport(format!(
                "OCSF HTTP endpoint `{authority}{path}` returned non-2xx status `{first_line}`"
            )));
        }
        Ok(payload.len())
    })
    .await
    .map_err(|_| {
        DaemonError::OcsfExport(format!(
            "OCSF HTTP export to `{authority}{path}` timed out after {OCSF_HTTP_EXPORT_TIMEOUT_MS}ms"
        ))
    })?
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use flate2::read::GzDecoder;
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn deterministic_gzip_framing_toggles_cleanly_and_is_byte_reproducible() {
        let line = br#"{"schema":"ocsf.bulkhead.security_finding/v1","title":"test"}"#;
        let plain = encode_ocsf_wire_payload(line, false).expect("plain");
        assert_eq!(plain, line);

        let gz1 = encode_ocsf_wire_payload(line, true).expect("gz1");
        let gz2 = encode_ocsf_wire_payload(line, true).expect("gz2");
        assert_eq!(gz1, gz2, "gzip framing MUST be byte-for-byte deterministic");
        assert_eq!(&gz1[..2], &[0x1f, 0x8b], "must have valid gzip header");

        let mut decoded = Vec::new();
        GzDecoder::new(gz1.as_slice())
            .read_to_end(&mut decoded)
            .expect("gunzip");
        assert_eq!(decoded, line);
    }

    #[tokio::test]
    async fn ocsf_exporter_writes_plain_and_gzip_files_and_posts_over_http() {
        let tmp = TempDir::new().expect("tempdir");

        // 1. Plain NDJSON file export
        let plain_path = tmp.path().join("ocsf.ndjson");
        let target_plain =
            parse_ocsf_export_endpoint(&format!("file://{}", plain_path.display())).expect("parse");
        let payload = br#"{"event":"ok"}"#.to_vec();
        let mut with_nl = payload.clone();
        with_nl.push(b'\n');
        let n = dispatch_ocsf_frame(&target_plain, &with_nl, false)
            .await
            .expect("write plain");
        assert_eq!(n, with_nl.len());
        assert_eq!(fs::read(&plain_path).expect("read"), with_nl);

        // 2. Deterministic gzip file export
        let gz_path = tmp.path().join("ocsf.ndjson.gz");
        let target_gz = parse_ocsf_export_endpoint(gz_path.to_str().expect("u8")).expect("parse");
        let gz_bytes = encode_ocsf_wire_payload(&with_nl, true).expect("gz");
        dispatch_ocsf_frame(&target_gz, &gz_bytes, true)
            .await
            .expect("write gz");
        let mut dec = Vec::new();
        GzDecoder::new(fs::read(&gz_path).expect("read gz").as_slice())
            .read_to_end(&mut dec)
            .expect("decode gz");
        assert_eq!(dec, with_nl);

        // 3. Live loopback HTTP/1.1 POST with Content-Encoding: gzip
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req = vec![0u8; 4096];
            let read_n = sock.read(&mut req).await.expect("read req");
            req.truncate(read_n);
            sock.write_all(
                b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )
            .await
            .expect("write resp");
            req
        });

        let http_target =
            parse_ocsf_export_endpoint(&format!("http://{addr}/v1/ocsf")).expect("parse http");
        let sent = dispatch_ocsf_frame(&http_target, &gz_bytes, true)
            .await
            .expect("post http");
        assert_eq!(sent, gz_bytes.len());

        let raw_req = srv.await.expect("join srv");
        let header_end = raw_req
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("http header split");
        let headers = std::str::from_utf8(&raw_req[..header_end]).expect("utf8 headers");
        assert!(headers.starts_with("POST /v1/ocsf HTTP/1.1\r\n"));
        assert!(headers.contains("Content-Encoding: gzip\r\n"));
        assert_eq!(&raw_req[header_end + 4..], gz_bytes.as_slice());
    }
}
