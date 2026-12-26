//! Bounded 64 KiB async Tokio Unix Domain Socket (`AF_UNIX` `SOCK_STREAM`) NDJSON transport
//! for bidirectional `CAPLOCK` ↔ `BULKHEAD` control-plane bridges:
//! - Inbound: `ContainmentTriggerV1` on `/run/bulkhead/trigger.sock` (`BULKHEAD_TRIGGER_SOCK`)
//! - Outbound: `KillSignalV1` on `/run/caplock/control.sock` (`CAPLOCK_CONTROL_SOCK`)

use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bulkhead_protocol::{
    ContainmentTriggerV1, KillSignalV1, NdjsonCodec, ProtocolError, UdsAck, MAX_UDS_FRAME_BYTES,
};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::daemon::BulkheadDaemon;
use crate::error::DaemonError;

/// Read at most one bounded (`<= 65,536` bytes) `\n`-terminated NDJSON frame from an async
/// buffered reader without risk of unbounded OOM from a misbehaving local peer.
///
/// Returns `Ok(None)` on clean EOF.
pub async fn read_ndjson_line_bounded<R>(reader: &mut R) -> Result<Option<Vec<u8>>, DaemonError>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf = Vec::new();
    let limit = (MAX_UDS_FRAME_BYTES + 1) as u64;
    let bytes_read = reader
        .take(limit)
        .read_until(b'\n', &mut buf)
        .await
        .map_err(|e| DaemonError::io("<uds>", e))?;

    if bytes_read == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_UDS_FRAME_BYTES {
        return Err(DaemonError::Protocol(ProtocolError::FrameTooLarge {
            max: MAX_UDS_FRAME_BYTES,
            actual: buf.len(),
        }));
    }
    if !buf.ends_with(b"\n") {
        return Err(DaemonError::Protocol(ProtocolError::InvalidNdjsonFraming));
    }
    Ok(Some(buf))
}

/// Bind a Unix Domain Socket listener at `sock_path`, creating parent directories and safely
/// replacing only a stale socket file (never clobbering a regular file or directory).
pub fn bind_unix_listener(sock_path: &Path) -> Result<UnixListener, DaemonError> {
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| DaemonError::io(parent, e))?;
        }
    }

    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_socket() {
            fs::remove_file(sock_path).map_err(|e| DaemonError::io(sock_path, e))?;
        } else {
            return Err(DaemonError::InvalidConfig(format!(
                "refusing to replace non-socket path `{}`",
                sock_path.display()
            )));
        }
    }

    let listener = UnixListener::bind(sock_path).map_err(|e| DaemonError::io(sock_path, e))?;
    // Best-effort restrictive socket permissions (owner + group).
    let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660));
    Ok(listener)
}

/// Send one Ed25519-signed [`KillSignalV1`] NDJSON frame to `CAPLOCK`'s control Unix socket
/// and read an optional [`UdsAck`] reply line.
pub async fn send_kill_signal_uds(
    sock_path: &Path,
    signal: &KillSignalV1,
    timeout_ms: u64,
) -> Result<Option<UdsAck>, DaemonError> {
    let frame = NdjsonCodec::encode_frame(signal)?;
    let timeout = Duration::from_millis(timeout_ms.max(100));

    let stream = tokio::time::timeout(timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| DaemonError::UdsTimeout {
            path: sock_path.to_path_buf(),
            timeout_ms,
        })?
        .map_err(|e| DaemonError::io(sock_path, e))?;

    let (read_half, mut write_half) = stream.into_split();
    tokio::time::timeout(timeout, async {
        write_half.write_all(&frame).await?;
        write_half.flush().await?;
        write_half.shutdown().await
    })
    .await
    .map_err(|_| DaemonError::UdsTimeout {
        path: sock_path.to_path_buf(),
        timeout_ms,
    })?
    .map_err(|e| DaemonError::io(sock_path, e))?;

    let mut reader = BufReader::new(read_half);
    let reply_timeout = Duration::from_millis(timeout_ms.clamp(100, 2_000));
    match tokio::time::timeout(reply_timeout, read_ndjson_line_bounded(&mut reader)).await {
        Ok(Ok(Some(line))) => {
            let ack: UdsAck = NdjsonCodec::decode_frame(&line)?;
            Ok(Some(ack))
        }
        Ok(Ok(None)) => Ok(None),
        Ok(Err(err)) => Err(err),
        Err(_) => Ok(None),
    }
}

/// Send one Ed25519-signed [`ContainmentTriggerV1`] NDJSON frame to `BULKHEAD`'s trigger Unix
/// socket and return the server's mandatory [`UdsAck`] response.
pub async fn send_containment_trigger_uds(
    sock_path: &Path,
    trigger: &ContainmentTriggerV1,
    timeout_ms: u64,
) -> Result<UdsAck, DaemonError> {
    let frame = NdjsonCodec::encode_frame(trigger)?;
    let timeout = Duration::from_millis(timeout_ms.max(100));

    let stream = tokio::time::timeout(timeout, UnixStream::connect(sock_path))
        .await
        .map_err(|_| DaemonError::UdsTimeout {
            path: sock_path.to_path_buf(),
            timeout_ms,
        })?
        .map_err(|e| DaemonError::io(sock_path, e))?;

    let (read_half, mut write_half) = stream.into_split();
    tokio::time::timeout(timeout, async {
        write_half.write_all(&frame).await?;
        write_half.flush().await?;
        write_half.shutdown().await
    })
    .await
    .map_err(|_| DaemonError::UdsTimeout {
        path: sock_path.to_path_buf(),
        timeout_ms,
    })?
    .map_err(|e| DaemonError::io(sock_path, e))?;

    let mut reader = BufReader::new(read_half);
    let line = tokio::time::timeout(timeout, read_ndjson_line_bounded(&mut reader))
        .await
        .map_err(|_| DaemonError::UdsTimeout {
            path: sock_path.to_path_buf(),
            timeout_ms,
        })??
        .ok_or(DaemonError::Protocol(ProtocolError::InvalidNdjsonFraming))?;

    let ack: UdsAck = NdjsonCodec::decode_frame(&line)?;
    Ok(ack)
}

/// Handle controlling a running background `ContainmentTriggerV1` UDS server.
#[derive(Debug)]
pub struct TriggerServerHandle {
    sock_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    join_handle: JoinHandle<()>,
}

impl TriggerServerHandle {
    /// Return the bound Unix Domain Socket path.
    #[must_use]
    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// Gracefully shut down the UDS listener, wait for the server task to finish, and clean up
    /// the socket file.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.join_handle.await;
        cleanup_socket_file(&self.sock_path);
    }
}

/// Remove `sock_path` if it is a Unix Domain Socket (best-effort cleanup on daemon exit).
pub fn cleanup_socket_file(sock_path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(sock_path) {
        if meta.file_type().is_socket() {
            let _ = fs::remove_file(sock_path);
        }
    }
}

/// Spawn a live async Tokio UDS server accepting signed [`ContainmentTriggerV1`] NDJSON frames,
/// verifying Ed25519 signature + freshness, executing `<5 ms` soft-fence + `<180 ms` Airlock
/// min-cut, and writing [`UdsAck`] replies back to each peer.
pub fn spawn_trigger_server(
    daemon: BulkheadDaemon,
    sock_path: PathBuf,
) -> Result<TriggerServerHandle, DaemonError> {
    let listener = bind_unix_listener(&sock_path)?;
    daemon.set_trigger_sock_ready(true);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let path_for_task = sock_path.clone();

    let join_handle = tokio::spawn(async move {
        run_trigger_accept_loop(daemon.clone(), listener, path_for_task, shutdown_rx).await;
        daemon.set_trigger_sock_ready(false);
    });

    Ok(TriggerServerHandle {
        sock_path,
        shutdown_tx,
        join_handle,
    })
}

/// Run the UDS accept loop until `shutdown_rx` becomes `true`, enforcing a bounded concurrency
/// semaphore (`config.max_uds_connections`) and per-frame idle read timeout (`config.uds_idle_timeout_secs`)
/// so stalled local peers can never pin tasks or exhaust FDs.
pub async fn run_trigger_accept_loop(
    daemon: BulkheadDaemon,
    listener: UnixListener,
    sock_path: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let max_conns = daemon.config().max_uds_connections.max(1);
    let idle_timeout = Duration::from_secs(daemon.config().uds_idle_timeout_secs.max(1));
    let conn_sem = Arc::new(Semaphore::new(max_conns));
    info!(
        trigger_sock = %sock_path.display(),
        max_conns,
        idle_timeout_secs = idle_timeout.as_secs(),
        "bulkhead trigger UDS server listening"
    );

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((stream, _addr)) => {
                        match Arc::clone(&conn_sem).try_acquire_owned() {
                            Ok(permit) => {
                                let daemon_clone = daemon.clone();
                                tokio::spawn(async move {
                                    handle_trigger_connection(daemon_clone, stream, idle_timeout, permit).await;
                                });
                            }
                            Err(_) => {
                                warn!(
                                    max_conns,
                                    "rejected trigger UDS connection: concurrency cap reached"
                                );
                                drop(stream);
                            }
                        }
                    }
                    Err(err) => {
                        warn!(error = %err, "failed accepting connection on trigger UDS");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    cleanup_socket_file(&sock_path);
    info!(trigger_sock = %sock_path.display(), "bulkhead trigger UDS server stopped");
}

async fn handle_trigger_connection(
    daemon: BulkheadDaemon,
    stream: UnixStream,
    idle_timeout: Duration,
    _permit: OwnedSemaphorePermit,
) {
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    loop {
        let start = Instant::now();
        let read_res =
            match tokio::time::timeout(idle_timeout, read_ndjson_line_bounded(&mut reader)).await {
                Ok(res) => res,
                Err(_) => {
                    debug!(
                        idle_timeout_secs = idle_timeout.as_secs(),
                        "closing idle trigger UDS peer after read timeout"
                    );
                    break;
                }
            };
        match read_res {
            Ok(None) => break, // clean EOF
            Ok(Some(line)) => {
                let ack = match NdjsonCodec::decode_frame::<ContainmentTriggerV1>(&line) {
                    Ok(trigger) => {
                        let (ack, _exec) = daemon.handle_containment_trigger(trigger).await;
                        ack
                    }
                    Err(err) => {
                        let latency_us =
                            u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                        let code = map_protocol_err_to_ack_code(&err);
                        debug!(error = %err, error_code = code, "rejected malformed trigger frame");
                        UdsAck::error("", code, latency_us)
                    }
                };
                if write_ack(&mut write_half, &ack).await.is_err() {
                    break;
                }
            }
            Err(DaemonError::Protocol(err)) => {
                let latency_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
                let code = map_protocol_err_to_ack_code(&err);
                warn!(error = %err, error_code = code, "rejected invalid trigger UDS frame");
                let ack = UdsAck::error("", code, latency_us);
                let _ = write_ack(&mut write_half, &ack).await;
                // Close connection immediately on framing / oversized violation to prevent desync.
                break;
            }
            Err(err) => {
                debug!(error = %err, "trigger UDS connection read error");
                break;
            }
        }
    }
}

async fn write_ack<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    ack: &UdsAck,
) -> Result<(), DaemonError> {
    let frame = NdjsonCodec::encode_frame(ack)?;
    writer
        .write_all(&frame)
        .await
        .map_err(|e| DaemonError::io("<uds>", e))?;
    writer
        .flush()
        .await
        .map_err(|e| DaemonError::io("<uds>", e))?;
    Ok(())
}

/// Map a [`ProtocolError`] to the canonical BULKHEAD control-plane `UdsAck::error_code`.
#[must_use]
pub fn map_protocol_err_to_ack_code(err: &ProtocolError) -> &'static str {
    match err {
        ProtocolError::InvalidSignature
        | ProtocolError::MalformedSignature(_)
        | ProtocolError::UntrustedKey => "INVALID_SIG",
        ProtocolError::StaleTimestamp { .. } => "STALE_TIMESTAMP",
        ProtocolError::FrameTooLarge { .. } => "FRAME_TOO_LARGE",
        ProtocolError::SchemaMismatch { .. }
        | ProtocolError::InvalidField { .. }
        | ProtocolError::InvalidFrameLength { .. }
        | ProtocolError::InvalidNdjsonFraming
        | ProtocolError::Json(_)
        | ProtocolError::Base64(_)
        | ProtocolError::Hex(_)
        | ProtocolError::Io(_)
        | ProtocolError::BeePolicyViolation(_)
        | ProtocolError::JcsNonFiniteNumber
        | ProtocolError::JcsSerialize(_)
        | ProtocolError::JcsUnsupportedNumber
        | ProtocolError::ExpectedJsonObject
        | ProtocolError::Lineage(_) => "SCHEMA_ERROR",
    }
}
