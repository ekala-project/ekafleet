//! Moving a stateful service's volumes between nodes.
//!
//! The node a service leaves is told (ExportVolumesCommand) to stop the
//! service and grant one pull of its volumes to the node it moves to; the
//! destination (MigrateVolumeCommand) then connects to the source's
//! transfer listener over the mesh. Both ends authenticate with their node
//! SVIDs: the destination accepts only the SPIFFE ID the server named for
//! the source, and the source serves only the destination it was granted.
//!
//! Protocol, over TLS 1.2+: the client sends one JSON line
//! `{"service": "<name>", "version": 2, "zfs": [{"volume": .., "base_guid": ..}]}`
//! naming the zfs volumes it takes and the GUID of its latest snapshot of
//! each. The server answers `ERR <reason>`, or `OK 2` followed by sections:
//! a JSON header line (`{"kind":"tar"}`, `{"kind":"zfs","volume":..,
//! "incremental":..}` or `{"kind":"end"}`) and, except for `end`, a body
//! of frames (4-byte big-endian length, then that many bytes) closed by an
//! empty frame. `tar` carries the local volume directory, `zfs` one
//! dataset's `zfs send` stream: incremental from the snapshot the client
//! named when the server has it, else full. A transfer is complete only
//! with its `end` section.
//!
//! A version 1 request (no `version`) is answered `OK` and a bare tar
//! archive ending in a TLS close, as before zfs volumes; such a peer cannot
//! take zfs volumes.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{RwLock, mpsc};
use tokio_util::sync::CancellationToken;

use super::storage::{VolumeKind, VolumeManager};
use super::types::NodeIdentity;
use crate::proto::VolumeMount;
use crate::proxy::mtls::SpiffeAuthorizer;

/// TCP port of every agent's volume transfer listener (mesh only).
pub const VOLUME_TRANSFER_PORT: u16 = 7403;

const MAX_LINE: usize = 1024;
const CHUNK: usize = 64 * 1024;
/// Longest a transfer may stall before it is abandoned.
const STALL_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum TransferError {
    #[error("no node SVID or CA bundle for volume transfers")]
    NoIdentity,
    #[error("TLS: {0}")]
    Tls(String),
    #[error("refused by the source: {0}")]
    Refused(String),
    #[error("protocol: {0}")]
    Protocol(String),
    #[error("transfer stalled")]
    Stalled,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PullRequest {
    service: String,
    /// Absent in version 1 requests.
    #[serde(default, skip_serializing_if = "is_zero")]
    version: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    zfs: Vec<ZfsWant>,
}

/// A zfs volume the destination takes.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct ZfsWant {
    volume: String,
    /// GUID of the destination's latest snapshot of the volume (empty:
    /// none, send a full stream).
    #[serde(default)]
    base_guid: String,
}

/// The header of a version 2 section.
#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Section {
    Tar,
    Zfs { volume: String, incremental: bool },
    End,
}

const PROTOCOL_VERSION: u32 = 2;

fn is_zero(v: &u32) -> bool {
    *v == 0
}

fn provider() -> Arc<CryptoProvider> {
    crate::tls::provider()
}

/// The node SVID chain and key, and the CA roots peers chain to.
struct Material {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: Arc<RootCertStore>,
}

async fn material(
    identity: &RwLock<NodeIdentity>,
    ca_pem: Option<&str>,
) -> Result<Material, TransferError> {
    let ca_pem = ca_pem.ok_or(TransferError::NoIdentity)?;
    let identity = identity.read().await;
    let (Some(cert_pem), Some(key_pem)) = (&identity.cert_pem, &identity.key_pem) else {
        return Err(TransferError::NoIdentity);
    };
    let tls = |e: std::io::Error| TransferError::Tls(e.to_string());
    let chain = crate::ca::pki::pem_certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(tls)?;
    let key = crate::ca::pki::pem_private_key(&mut key_pem.as_bytes())
        .map_err(tls)?
        .ok_or(TransferError::NoIdentity)?;
    let mut roots = RootCertStore::empty();
    for cert in crate::ca::pki::pem_certs(&mut ca_pem.as_bytes()) {
        roots
            .add(cert.map_err(tls)?)
            .map_err(|e| TransferError::Tls(e.to_string()))?;
    }
    if chain.is_empty() || roots.is_empty() {
        return Err(TransferError::NoIdentity);
    }
    Ok(Material {
        chain,
        key,
        roots: Arc::new(roots),
    })
}

fn server_config(m: Material) -> Result<rustls::ServerConfig, TransferError> {
    let tls = |e: rustls::Error| TransferError::Tls(e.to_string());
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(m.roots, provider())
        .build()
        .map_err(|e| TransferError::Tls(e.to_string()))?;
    rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(m.chain, m.key)
        .map_err(tls)
}

fn client_config(m: Material, expected: &str) -> Result<rustls::ClientConfig, TransferError> {
    let tls = |e: rustls::Error| TransferError::Tls(e.to_string());
    let verifier = SpiffeServerVerifier {
        roots: m.roots,
        expected: expected.to_string(),
        provider: provider(),
    };
    rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(tls)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(m.chain, m.key)
        .map_err(tls)
}

/// Accepts a server certificate that chains to the fleet CA and carries
/// exactly the expected SPIFFE ID (SVIDs have no DNS names to check).
#[derive(Debug)]
struct SpiffeServerVerifier {
    roots: Arc<RootCertStore>,
    expected: String,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for SpiffeServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert = rustls::server::ParsedCertificate::try_from(end_entity)?;
        rustls::client::verify_server_cert_signed_by_trust_anchor(
            &cert,
            &self.roots,
            intermediates,
            now,
            self.provider.signature_verification_algorithms.all,
        )?;
        match SpiffeAuthorizer::extract_spiffe_id_from_der(end_entity.as_ref()) {
            Some(id) if id == self.expected => Ok(ServerCertVerified::assertion()),
            _ => Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Serve granted volume pulls on `listen` until `stop`.
pub async fn serve(
    listen: SocketAddr,
    volumes: Arc<VolumeManager>,
    identity: Arc<RwLock<NodeIdentity>>,
    stop: CancellationToken,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind(listen).await?;
    tracing::info!(%listen, "Volume transfer listener started");
    loop {
        let (tcp, peer) = tokio::select! {
            _ = stop.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted?,
        };
        let volumes = volumes.clone();
        let identity = identity.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_one(tcp, &volumes, &identity).await {
                tracing::warn!(%peer, error = %e, "Volume transfer failed");
            }
        });
    }
}

async fn serve_one(
    tcp: tokio::net::TcpStream,
    volumes: &VolumeManager,
    identity: &RwLock<NodeIdentity>,
) -> Result<(), TransferError> {
    let config = server_config(material(identity, volumes.ca_pem()).await?)?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let tls = tokio::time::timeout(STALL_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| TransferError::Stalled)??;
    let peer_id = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .and_then(|cert| SpiffeAuthorizer::extract_spiffe_id_from_der(cert.as_ref()))
        .ok_or_else(|| TransferError::Protocol("peer presented no SPIFFE ID".into()))?;
    let mut stream = BufReader::new(tls);
    let line = read_line(&mut stream).await?;
    let request: PullRequest = serde_json::from_str(&line)
        .map_err(|e| TransferError::Protocol(format!("bad request: {e}")))?;
    let service = request.service.clone();
    if crate::secrets::validate_name("service", &service).is_err()
        || !volumes.take_export(&service, &peer_id)
    {
        tracing::warn!(peer = %peer_id, service = %service, "Volume pull refused: not granted");
        return refuse(&mut stream, "no export of this service is granted to you").await;
    }
    let dir = volumes.service_dir(&service);
    let has_local = dir.is_dir();
    // Only the granted service's datasets, under this node's parent.
    let zfs_here = match volumes.zfs() {
        Some(zfs) => zfs
            .service_volumes(&service)
            .await
            .map_err(|e| TransferError::Io(std::io::Error::other(e.to_string())))?,
        None => Vec::new(),
    };
    if request.version < PROTOCOL_VERSION {
        if !zfs_here.is_empty() {
            return refuse(
                &mut stream,
                "the service has zfs volumes, which your agent cannot receive",
            )
            .await;
        }
        if !has_local {
            return refuse(&mut stream, "the service has no volumes here").await;
        }
        stream.write_all(b"OK\n").await?;
        let sent = send_tar(&mut stream, dir, false).await?;
        stream.shutdown().await?;
        tracing::info!(peer = %peer_id, service = %service, bytes = sent, "Volumes exported");
        return Ok(());
    }

    let mut wants: Vec<&ZfsWant> = Vec::new();
    for want in &request.zfs {
        if crate::secrets::validate_name("volume", &want.volume).is_err()
            || wants.iter().any(|w| w.volume == want.volume)
        {
            return refuse(&mut stream, "bad zfs volume list").await;
        }
        if zfs_here.contains(&want.volume) {
            wants.push(want);
        }
    }
    if !has_local && wants.is_empty() {
        return refuse(&mut stream, "the service has no volumes here").await;
    }
    stream.write_all(b"OK 2\n").await?;
    let mut sent: u64 = 0;
    if has_local {
        write_header(&mut stream, &Section::Tar).await?;
        sent += send_tar(&mut stream, dir, true).await?;
    }
    let mut snapshots = Vec::new();
    if let Some(zfs) = volumes.zfs() {
        for want in wants {
            let Some(send) = zfs
                .send(&service, &want.volume, Some(want.base_guid.as_str()))
                .await
                .map_err(|e| TransferError::Io(std::io::Error::other(e.to_string())))?
            else {
                continue;
            };
            write_header(
                &mut stream,
                &Section::Zfs {
                    volume: want.volume.clone(),
                    incremental: send.incremental,
                },
            )
            .await?;
            let mut stdout = send.stream.stdout;
            let bytes = copy_to_frames(&mut stdout, &mut stream).await?;
            // A failed send must not look complete: drop the connection
            // before the end section.
            send.stream
                .done
                .await
                .map_err(|e| TransferError::Io(std::io::Error::other(e.to_string())))?;
            write_frame(&mut stream, &[]).await?;
            tracing::info!(service = %service, volume = %want.volume, incremental = send.incremental, bytes, "ZFS volume sent");
            sent += bytes;
            snapshots.push((want.volume.clone(), send.snapshot));
        }
    }
    write_header(&mut stream, &Section::End).await?;
    stream.shutdown().await?;
    if let Some(zfs) = volumes.zfs() {
        for (volume, snapshot) in snapshots {
            zfs.finish_send(&service, &volume, &snapshot).await;
        }
    }
    tracing::info!(peer = %peer_id, service = %service, bytes = sent, "Volumes exported");
    Ok(())
}

async fn refuse<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    reason: &str,
) -> Result<(), TransferError> {
    stream
        .write_all(format!("ERR {reason}\n").as_bytes())
        .await?;
    stream.shutdown().await?;
    Err(TransferError::Refused(reason.to_string()))
}

/// Send a tar archive of `dir`: bare (version 1) or as frames ending in
/// an empty one. Bytes sent.
async fn send_tar<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    dir: std::path::PathBuf,
    framed: bool,
) -> Result<u64, TransferError> {
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(8);
    let packer = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut builder = tar::Builder::new(ChannelWriter::new(tx));
        builder.follow_symlinks(false);
        builder.append_dir_all(".", &dir)?;
        builder.into_inner()?.flush()
    });
    let mut sent: u64 = 0;
    while let Some(chunk) = rx.recv().await {
        if framed {
            write_frame(stream, &chunk).await?;
        } else {
            tokio::time::timeout(STALL_TIMEOUT, stream.write_all(&chunk))
                .await
                .map_err(|_| TransferError::Stalled)??;
        }
        sent += chunk.len() as u64;
    }
    // A failed archive must not look complete: drop the connection without
    // a TLS close (or the closing frame) so the receiver sees a truncated
    // stream.
    packer.await.map_err(std::io::Error::other)??;
    if framed {
        write_frame(stream, &[]).await?;
    }
    Ok(sent)
}

async fn write_header<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    section: &Section,
) -> Result<(), TransferError> {
    let mut line = serde_json::to_vec(section).map_err(std::io::Error::other)?;
    line.push(b'\n');
    tokio::time::timeout(STALL_TIMEOUT, stream.write_all(&line))
        .await
        .map_err(|_| TransferError::Stalled)??;
    Ok(())
}

async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    stream: &mut W,
    data: &[u8],
) -> Result<(), TransferError> {
    let len =
        u32::try_from(data.len()).map_err(|_| TransferError::Protocol("frame too large".into()))?;
    tokio::time::timeout(STALL_TIMEOUT, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(data).await
    })
    .await
    .map_err(|_| TransferError::Stalled)??;
    Ok(())
}

/// Copy `reader` to `stream` as frames (without the closing empty frame).
async fn copy_to_frames<R, W>(reader: &mut R, stream: &mut W) -> Result<u64, TransferError>
where
    R: tokio::io::AsyncRead + Unpin + ?Sized,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = tokio::time::timeout(STALL_TIMEOUT, reader.read(&mut buf))
            .await
            .map_err(|_| TransferError::Stalled)??;
        if n == 0 {
            return Ok(total);
        }
        write_frame(stream, &buf[..n]).await?;
        total += n as u64;
    }
}

/// The next frame of a body; `None` at its closing empty frame.
async fn read_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<Option<usize>, TransferError> {
    let mut len = [0u8; 4];
    tokio::time::timeout(STALL_TIMEOUT, stream.read_exact(&mut len))
        .await
        .map_err(|_| TransferError::Stalled)??;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > CHUNK {
        return Err(TransferError::Protocol(format!("frame of {len} bytes")));
    }
    buf.resize(len, 0);
    tokio::time::timeout(STALL_TIMEOUT, stream.read_exact(&mut buf[..len]))
        .await
        .map_err(|_| TransferError::Stalled)??;
    Ok(Some(len))
}

/// Unpack a tar archive fed through the returned sender into `target`.
fn start_unpack(
    target: std::path::PathBuf,
) -> (
    mpsc::Sender<Vec<u8>>,
    tokio::task::JoinHandle<std::io::Result<()>>,
) {
    let (tx, rx) = mpsc::channel::<Vec<u8>>(8);
    let unpacker = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let mut archive = tar::Archive::new(ChannelReader::new(rx));
        archive.set_preserve_permissions(true);
        archive.set_preserve_ownerships(true);
        archive.set_overwrite(true);
        // `unpack` refuses entries escaping `target` (`..`, absolute paths,
        // writes through symlinks).
        archive.unpack(&target)?;
        // Drain the end-of-archive padding.
        std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
        Ok(())
    });
    (tx, unpacker)
}

async fn fresh_incoming(
    volumes: &VolumeManager,
    service: &str,
) -> Result<std::path::PathBuf, TransferError> {
    let incoming = volumes.incoming_dir(service);
    match tokio::fs::remove_dir_all(&incoming).await {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    tokio::fs::create_dir_all(&incoming).await?;
    Ok(incoming)
}

fn volume_error(e: super::storage::VolumeError) -> TransferError {
    TransferError::Io(std::io::Error::other(e.to_string()))
}

/// Pull `service`'s volumes from the agent at `source_addr`, which must
/// present `source_id`, and install them in place of any local copy.
/// `declared` are the service's volumes: its zfs ones are received as
/// datasets. Returns the bytes received.
pub async fn pull(
    volumes: &VolumeManager,
    identity: &RwLock<NodeIdentity>,
    source_addr: &str,
    source_id: &str,
    service: &str,
    declared: &[VolumeMount],
) -> Result<u64, TransferError> {
    crate::secrets::validate_name("service", service).map_err(TransferError::Protocol)?;
    let mut zfs_volumes: Vec<&VolumeMount> = Vec::new();
    for volume in declared {
        match VolumeKind::of(volume) {
            Ok(VolumeKind::Zfs) => {
                crate::secrets::validate_name("volume", &volume.name)
                    .map_err(TransferError::Protocol)?;
                zfs_volumes.push(volume);
            }
            Ok(_) => {}
            Err(e) => return Err(volume_error(e)),
        }
    }
    let mut wants = Vec::new();
    if !zfs_volumes.is_empty() {
        let zfs = volumes.zfs().ok_or_else(|| {
            TransferError::Refused(
                "the service has zfs volumes and this node has no ZFS parent dataset".into(),
            )
        })?;
        for volume in &zfs_volumes {
            wants.push(ZfsWant {
                volume: volume.name.clone(),
                base_guid: zfs
                    .latest_guid(service, &volume.name)
                    .await
                    .map_err(volume_error)?
                    .unwrap_or_default(),
            });
        }
    }

    let config = client_config(material(identity, volumes.ca_pem()).await?, source_id)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::time::timeout(STALL_TIMEOUT, tokio::net::TcpStream::connect(source_addr))
        .await
        .map_err(|_| TransferError::Stalled)??;
    let name = ServerName::try_from("ekafleet-volumes").expect("static server name");
    let tls = tokio::time::timeout(STALL_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| TransferError::Stalled)??;
    let mut stream = BufReader::new(tls);
    let mut request = serde_json::to_vec(&PullRequest {
        service: service.to_string(),
        version: PROTOCOL_VERSION,
        zfs: wants.clone(),
    })
    .map_err(std::io::Error::other)?;
    request.push(b'\n');
    stream.write_all(&request).await?;
    stream.flush().await?;
    let status = read_line(&mut stream).await?;
    if let Some(reason) = status.strip_prefix("ERR ") {
        return Err(TransferError::Refused(reason.to_string()));
    }
    let received = match status.as_str() {
        // A source from before zfs volumes: a bare tar archive.
        "OK" if zfs_volumes.is_empty() => pull_tar(volumes, service, &mut stream).await?,
        "OK" => {
            return Err(TransferError::Refused(
                "the source's agent cannot send zfs volumes".into(),
            ));
        }
        "OK 2" => pull_sections(volumes, service, &zfs_volumes, &wants, &mut stream).await?,
        _ => {
            return Err(TransferError::Protocol(format!(
                "unexpected status {status:?}"
            )));
        }
    };
    tracing::info!(service, source = %source_id, bytes = received, "Volumes imported");
    Ok(received)
}

/// Version 1: a tar archive up to the TLS close.
async fn pull_tar<S: tokio::io::AsyncRead + Unpin>(
    volumes: &VolumeManager,
    service: &str,
    stream: &mut BufReader<S>,
) -> Result<u64, TransferError> {
    let incoming = fresh_incoming(volumes, service).await?;
    let (tx, unpacker) = start_unpack(incoming.clone());
    let mut received: u64 = 0;
    let mut buf = vec![0u8; CHUNK];
    let read_result: Result<(), TransferError> = async {
        loop {
            let n = tokio::time::timeout(STALL_TIMEOUT, stream.read(&mut buf))
                .await
                .map_err(|_| TransferError::Stalled)??;
            if n == 0 {
                return Ok(());
            }
            received += n as u64;
            if tx.send(buf[..n].to_vec()).await.is_err() {
                // The unpacker stopped; its error is reported below.
                return Ok(());
            }
        }
    }
    .await;
    drop(tx);
    let unpacked = unpacker.await.map_err(std::io::Error::other)?;
    if let Err(e) = read_result.and(unpacked.map_err(Into::into)) {
        let _ = tokio::fs::remove_dir_all(&incoming).await;
        return Err(e);
    }
    volumes
        .install_incoming(service)
        .await
        .map_err(volume_error)?;
    Ok(received)
}

/// Version 2: sections up to `end`, installed only once all arrived.
async fn pull_sections<S: tokio::io::AsyncRead + Unpin>(
    volumes: &VolumeManager,
    service: &str,
    zfs_volumes: &[&VolumeMount],
    wants: &[ZfsWant],
    stream: &mut BufReader<S>,
) -> Result<u64, TransferError> {
    let mut received_tar = false;
    let mut received_zfs: Vec<(&VolumeMount, bool)> = Vec::new();
    let mut bytes: u64 = 0;
    let result: Result<(), TransferError> = async {
        loop {
            let header = read_line(stream).await?;
            let section: Section = serde_json::from_str(&header)
                .map_err(|e| TransferError::Protocol(format!("bad section: {e}")))?;
            match section {
                Section::End => return Ok(()),
                Section::Tar => {
                    if received_tar {
                        return Err(TransferError::Protocol("two tar sections".into()));
                    }
                    received_tar = true;
                    bytes += receive_tar_section(volumes, service, stream).await?;
                }
                Section::Zfs {
                    volume,
                    incremental,
                } => {
                    let Some(declared) = zfs_volumes.iter().find(|v| v.name == volume) else {
                        return Err(TransferError::Protocol(format!(
                            "zfs volume '{volume}' was not asked for"
                        )));
                    };
                    if received_zfs.iter().any(|(v, _)| v.name == volume) {
                        return Err(TransferError::Protocol(format!(
                            "zfs volume '{volume}' sent twice"
                        )));
                    }
                    let offered = wants
                        .iter()
                        .any(|w| w.volume == volume && !w.base_guid.is_empty());
                    if incremental && !offered {
                        return Err(TransferError::Protocol(format!(
                            "incremental stream for '{volume}' without a base"
                        )));
                    }
                    let zfs = volumes.zfs().expect("zfs volumes need ZFS (checked)");
                    received_zfs.push((declared, incremental));
                    bytes +=
                        receive_zfs_section(zfs, service, &volume, incremental, stream).await?;
                }
            }
        }
    }
    .await;
    let installed = match result {
        Ok(()) => install_sections(volumes, service, received_tar, &received_zfs).await,
        Err(e) => Err(e),
    };
    if let Err(e) = installed {
        let _ = tokio::fs::remove_dir_all(volumes.incoming_dir(service)).await;
        if let Some(zfs) = volumes.zfs() {
            for (volume, incremental) in &received_zfs {
                if !incremental {
                    zfs.abort_receive(service, &volume.name).await;
                }
            }
        }
        return Err(e);
    }
    Ok(bytes)
}

async fn install_sections(
    volumes: &VolumeManager,
    service: &str,
    tar: bool,
    zfs_received: &[(&VolumeMount, bool)],
) -> Result<(), TransferError> {
    if let Some(zfs) = volumes.zfs() {
        for (volume, incremental) in zfs_received {
            zfs.finish_receive(service, volume, *incremental)
                .await
                .map_err(volume_error)?;
        }
    }
    if tar {
        volumes
            .install_incoming(service)
            .await
            .map_err(volume_error)?;
    }
    Ok(())
}

async fn receive_tar_section<S: tokio::io::AsyncRead + Unpin>(
    volumes: &VolumeManager,
    service: &str,
    stream: &mut S,
) -> Result<u64, TransferError> {
    let incoming = fresh_incoming(volumes, service).await?;
    let (tx, unpacker) = start_unpack(incoming);
    let mut buf = Vec::with_capacity(CHUNK);
    let mut received: u64 = 0;
    let read_result: Result<(), TransferError> = async {
        while let Some(n) = read_frame(stream, &mut buf).await? {
            received += n as u64;
            if tx.send(buf[..n].to_vec()).await.is_err() {
                return Err(TransferError::Protocol("tar section not unpacked".into()));
            }
        }
        Ok(())
    }
    .await;
    drop(tx);
    let unpacked = unpacker.await.map_err(std::io::Error::other)?;
    // The unpacker's error explains a refused chunk best.
    unpacked?;
    read_result?;
    Ok(received)
}

async fn receive_zfs_section<S: tokio::io::AsyncRead + Unpin>(
    zfs: &super::storage::zfs::Zfs,
    service: &str,
    volume: &str,
    incremental: bool,
    stream: &mut S,
) -> Result<u64, TransferError> {
    let receive = zfs
        .receive(service, volume, incremental)
        .await
        .map_err(volume_error)?;
    let mut stdin = receive.stdin;
    let mut buf = Vec::with_capacity(CHUNK);
    let mut received: u64 = 0;
    let fed: Result<(), TransferError> = async {
        while let Some(n) = read_frame(stream, &mut buf).await? {
            received += n as u64;
            tokio::time::timeout(STALL_TIMEOUT, stdin.write_all(&buf[..n]))
                .await
                .map_err(|_| TransferError::Stalled)??;
        }
        stdin.shutdown().await?;
        Ok(())
    }
    .await;
    drop(stdin);
    // zfs receive's own error explains a broken pipe best.
    receive
        .done
        .await
        .map_err(|e| TransferError::Io(std::io::Error::other(e.to_string())))?;
    fed?;
    tracing::info!(
        service,
        volume,
        incremental,
        bytes = received,
        "ZFS volume received"
    );
    Ok(received)
}

async fn read_line<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut BufReader<S>,
) -> Result<String, TransferError> {
    let mut line = Vec::new();
    let read = tokio::time::timeout(
        STALL_TIMEOUT,
        (&mut *stream)
            .take(MAX_LINE as u64)
            .read_until(b'\n', &mut line),
    )
    .await
    .map_err(|_| TransferError::Stalled)??;
    if read == 0 || line.last() != Some(&b'\n') {
        return Err(TransferError::Protocol("missing or overlong line".into()));
    }
    line.pop();
    String::from_utf8(line).map_err(|_| TransferError::Protocol("line is not UTF-8".into()))
}

/// A blocking writer feeding an async consumer in chunks.
struct ChannelWriter {
    tx: mpsc::Sender<Vec<u8>>,
    buf: Vec<u8>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx,
            buf: Vec::with_capacity(CHUNK),
        }
    }

    fn send(&mut self) -> std::io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = std::mem::replace(&mut self.buf, Vec::with_capacity(CHUNK));
        self.tx
            .blocking_send(chunk)
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        if self.buf.len() == CHUNK {
            self.send()?;
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.send()
    }
}

/// A blocking reader over chunks from an async producer; EOF once the
/// producer is gone.
struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    chunk: Vec<u8>,
    pos: usize,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Vec<u8>>) -> Self {
        Self {
            rx,
            chunk: Vec::new(),
            pos: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        while self.pos == self.chunk.len() {
            match self.rx.blocking_recv() {
                Some(chunk) => {
                    self.chunk = chunk;
                    self.pos = 0;
                }
                None => return Ok(0),
            }
        }
        let n = out.len().min(self.chunk.len() - self.pos);
        out[..n].copy_from_slice(&self.chunk[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::storage::runner::mock::MockRunner;
    use crate::ca::root::RootCa;
    use std::path::Path;

    async fn ca(domain: &str) -> RootCa {
        let ca = RootCa::new(domain);
        ca.initialize(None, None).await.unwrap();
        ca
    }

    struct Node {
        dir: tempfile::TempDir,
        volumes: Arc<VolumeManager>,
        identity: Arc<RwLock<NodeIdentity>>,
        id: String,
    }

    /// A node with an SVID for `name` issued by `ca`.
    async fn node(ca: &RootCa, name: &str) -> Node {
        node_with(ca, name, None).await
    }

    /// A node whose zfs commands (parent `tank/ek`) go to `runner`.
    async fn node_with(ca: &RootCa, name: &str, runner: Option<Arc<MockRunner>>) -> Node {
        let dir = tempfile::tempdir().unwrap();
        let csr = crate::ca::csr::generate_node_csr(None, name).unwrap();
        let (cert, chain, _) = ca
            .sign_csr(
                &csr.csr_der,
                &crate::ca::SvidSubject::Agent(name.into()),
                None,
            )
            .await
            .unwrap();
        let mut identity = NodeIdentity::new(dir.path());
        identity.cert_pem = Some(format!(
            "{}\n{}",
            String::from_utf8(cert).unwrap().trim_end(),
            String::from_utf8(chain).unwrap()
        ));
        identity.key_pem = Some(zeroize::Zeroizing::new(csr.keypair.serialize_pem()));
        let volumes = Arc::new(match runner {
            None => VolumeManager::new(dir.path(), ca.root_certificate_pem().await),
            Some(runner) => VolumeManager::with_storage(
                dir.path(),
                ca.root_certificate_pem().await,
                Some("tank/ek"),
                runner,
            )
            .unwrap(),
        });
        Node {
            volumes,
            identity: Arc::new(RwLock::new(identity)),
            id: format!("spiffe://{}/agent/{name}", ca.domain().await),
            dir,
        }
    }

    async fn listen(source: &Node, stop: &CancellationToken) -> String {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        tokio::spawn(serve(
            addr,
            source.volumes.clone(),
            source.identity.clone(),
            stop.child_token(),
        ));
        for _ in 0..100 {
            if tokio::net::TcpStream::connect(addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        addr.to_string()
    }

    #[tokio::test]
    async fn granted_destination_pulls_the_volumes_once() {
        let ca = ca("fleet.test").await;
        let (a, b, c) = (
            node(&ca, "a").await,
            node(&ca, "b").await,
            node(&ca, "c").await,
        );
        let data = a.volumes.service_dir("db").join("data");
        std::fs::create_dir_all(data.join("sub")).unwrap();
        std::fs::write(data.join("sub/table"), "rows").unwrap();
        std::fs::write(data.join("big"), vec![7u8; 3 * CHUNK + 5]).unwrap();
        std::os::unix::fs::symlink("sub/table", data.join("link")).unwrap();
        // B already holds a stale copy; it is replaced.
        let stale = b.volumes.service_dir("db").join("data");
        std::fs::create_dir_all(&stale).unwrap();
        std::fs::write(stale.join("old"), "stale").unwrap();

        let stop = CancellationToken::new();
        let addr = listen(&a, &stop).await;

        // Nothing granted yet.
        let err = pull(&b.volumes, &b.identity, &addr, &a.id, "db", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, TransferError::Refused(_)), "{err}");

        a.volumes.grant_export("db", &b.id, Duration::from_secs(60));
        // Another node cannot use B's grant.
        let err = pull(&c.volumes, &c.identity, &addr, &a.id, "db", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, TransferError::Refused(_)), "{err}");
        // B refuses a source presenting the wrong identity.
        let err = pull(&b.volumes, &b.identity, &addr, &c.id, "db", &[])
            .await
            .unwrap_err();
        assert!(
            matches!(err, TransferError::Io(_) | TransferError::Tls(_)),
            "{err}"
        );

        let bytes = pull(&b.volumes, &b.identity, &addr, &a.id, "db", &[])
            .await
            .unwrap();
        assert!(bytes > 3 * CHUNK as u64);
        let copied = b.volumes.service_dir("db").join("data");
        assert_eq!(
            std::fs::read_to_string(copied.join("sub/table")).unwrap(),
            "rows"
        );
        assert_eq!(
            std::fs::read(copied.join("big")).unwrap().len(),
            3 * CHUNK + 5
        );
        assert_eq!(
            std::fs::read_link(copied.join("link")).unwrap(),
            Path::new("sub/table")
        );
        assert!(!copied.join("old").exists());
        assert!(!b.volumes.incoming_dir("db").exists());

        // The grant was used up.
        let err = pull(&b.volumes, &b.identity, &addr, &a.id, "db", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, TransferError::Refused(_)), "{err}");
        // A refused pull leaves the installed copy alone.
        assert!(copied.join("sub/table").exists());
        stop.cancel();
    }

    #[tokio::test]
    async fn peers_from_another_ca_are_rejected() {
        let ca = ca("fleet.test").await;
        let other = self::ca("fleet.test").await;
        let a = node(&ca, "a").await;
        let mallory = node(&other, "b").await;
        let b_id = format!("spiffe://{}/agent/b", ca.domain().await);
        std::fs::create_dir_all(a.volumes.service_dir("db").join("data")).unwrap();
        a.volumes.grant_export("db", &b_id, Duration::from_secs(60));
        let stop = CancellationToken::new();
        let addr = listen(&a, &stop).await;

        // Mallory trusts its own CA, so it rejects A; and A rejects it.
        assert!(
            pull(&mallory.volumes, &mallory.identity, &addr, &a.id, "db", &[])
                .await
                .is_err()
        );
        let trusting = Arc::new(VolumeManager::new(
            mallory.dir.path(),
            ca.root_certificate_pem().await,
        ));
        assert!(
            pull(&trusting, &mallory.identity, &addr, &a.id, "db", &[])
                .await
                .is_err()
        );
        // The grant is still there for the real B.
        assert!(a.volumes.take_export("db", &b_id));
        stop.cancel();
    }

    fn zfs_volume(name: &str) -> VolumeMount {
        VolumeMount {
            name: name.into(),
            mount_path: format!("/var/lib/{name}"),
            size_mb: 64,
            storage_class: "zfs".into(),
            access_mode: "ReadWriteOnce".into(),
            reclaim_retain: true,
            nfs: None,
        }
    }

    /// A source with `tank/ek/db/data` and a move snapshot of GUID 4242,
    /// whose `zfs send` streams `stream` (or fails).
    fn source_zfs(stream: Result<String, String>) -> Arc<MockRunner> {
        Arc::new(MockRunner::new(move |cmd| {
            if cmd.contains("-t filesystem") {
                Ok("tank/ek/db\t0\tnone\tno\t-\ntank/ek/db/data\t0\t/x\tyes\toff\n".into())
            } else if cmd.contains("-t snapshot") {
                Ok("tank/ek/db/data@move-20240101T000000Z\t4242\t1\t1\n".into())
            } else if cmd.starts_with("zfs send") {
                stream.clone()
            } else {
                Ok(String::new())
            }
        }))
    }

    /// A destination whose copy of the volume has the snapshot `guid`
    /// (none: no copy).
    fn destination_zfs(guid: Option<&'static str>) -> Arc<MockRunner> {
        Arc::new(MockRunner::new(move |cmd| {
            if cmd.contains("-t snapshot") {
                Ok(guid
                    .map(|g| format!("tank/ek/db/data@move-20240101T000000Z\t{g}\t1\t1\n"))
                    .unwrap_or_default())
            } else if cmd.contains("-t filesystem") {
                Ok("tank/ek/db/data\t0\t/x\tno\toff\n".into())
            } else {
                Ok(String::new())
            }
        }))
    }

    async fn eventually(what: &str, check: impl Fn() -> bool) {
        for _ in 0..200 {
            if check() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    #[tokio::test]
    async fn zfs_volumes_move_as_send_streams_next_to_local_ones() {
        let ca = ca("fleet.test").await;
        let stream = "z".repeat(3 * CHUNK + 7);
        let a_zfs = source_zfs(Ok(stream.clone()));
        let a = node_with(&ca, "a", Some(a_zfs.clone())).await;
        let data = a.volumes.service_dir("db").join("cache");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::write(data.join("f"), "local").unwrap();
        let stop = CancellationToken::new();
        let addr = listen(&a, &stop).await;
        let declared = [zfs_volume("data")];

        // B has the snapshot the source moved from last time: incremental.
        let b_zfs = destination_zfs(Some("4242"));
        let b = node_with(&ca, "b", Some(b_zfs.clone())).await;
        a.volumes.grant_export("db", &b.id, Duration::from_secs(60));
        let bytes = pull(&b.volumes, &b.identity, &addr, &a.id, "db", &declared)
            .await
            .unwrap();
        assert!(bytes > stream.len() as u64);
        let mountpoint = b.volumes.zfs().unwrap().mountpoint("db", "data");
        assert_eq!(
            b_zfs
                .written(&format!(
                    "zfs receive -u -o mountpoint={} -F tank/ek/db/data",
                    mountpoint.display()
                ))
                .unwrap(),
            stream.as_bytes()
        );
        let calls = b_zfs.calls();
        assert!(
            calls.contains(&format!(
                "zfs set mountpoint={} quota=64M ekafleet:reclaim=off tank/ek/db/data",
                mountpoint.display()
            )),
            "{calls:?}"
        );
        assert!(
            calls.contains(&"zfs mount tank/ek/db/data".to_string()),
            "{calls:?}"
        );
        assert_eq!(
            std::fs::read_to_string(b.volumes.service_dir("db").join("cache/f")).unwrap(),
            "local"
        );
        let sent = a_zfs
            .calls()
            .into_iter()
            .find(|c| c.starts_with("zfs send"))
            .unwrap();
        assert!(
            sent.starts_with(
                "zfs send -i tank/ek/db/data@move-20240101T000000Z tank/ek/db/data@move-"
            ),
            "{sent}"
        );
        // The source keeps only the snapshot it sent as the next base.
        eventually("the old move snapshot to go", || {
            a_zfs
                .calls()
                .contains(&"zfs destroy tank/ek/db/data@move-20240101T000000Z".to_string())
        })
        .await;

        // C has no copy: a full stream, received aside and swapped in.
        let c_zfs = destination_zfs(None);
        let c = node_with(&ca, "c", Some(c_zfs.clone())).await;
        a.volumes.grant_export("db", &c.id, Duration::from_secs(60));
        pull(&c.volumes, &c.identity, &addr, &a.id, "db", &declared)
            .await
            .unwrap();
        assert_eq!(
            c_zfs
                .written("zfs receive -u -o mountpoint=none tank/ek/db/data:incoming")
                .unwrap(),
            stream.as_bytes()
        );
        let calls = c_zfs.calls();
        let rename = calls
            .iter()
            .position(|c| c == "zfs rename tank/ek/db/data:incoming tank/ek/db/data")
            .unwrap();
        let destroy = calls
            .iter()
            .position(|c| c == "zfs destroy -r tank/ek/db/data")
            .unwrap();
        assert!(destroy < rename, "{calls:?}");
        stop.cancel();
    }

    #[tokio::test]
    async fn a_failed_send_leaves_nothing_installed() {
        let ca = ca("fleet.test").await;
        let a = node_with(&ca, "a", Some(source_zfs(Err("I/O error".into())))).await;
        let stop = CancellationToken::new();
        let addr = listen(&a, &stop).await;
        let c_zfs = destination_zfs(None);
        let c = node_with(&ca, "c", Some(c_zfs.clone())).await;
        a.volumes.grant_export("db", &c.id, Duration::from_secs(60));
        assert!(
            pull(
                &c.volumes,
                &c.identity,
                &addr,
                &a.id,
                "db",
                &[zfs_volume("data")]
            )
            .await
            .is_err()
        );
        let calls = c_zfs.calls();
        assert!(
            !calls.iter().any(|c| c.starts_with("zfs rename")),
            "{calls:?}"
        );
        // The staged stream is dropped (once before receiving, once after).
        assert_eq!(
            calls
                .iter()
                .filter(|c| *c == "zfs destroy -r tank/ek/db/data:incoming")
                .count(),
            2,
            "{calls:?}"
        );

        // A destination without ZFS does not ask for zfs volumes.
        let plain = node(&ca, "d").await;
        let err = pull(
            &plain.volumes,
            &plain.identity,
            &addr,
            &a.id,
            "db",
            &[zfs_volume("data")],
        )
        .await
        .unwrap_err();
        assert!(matches!(err, TransferError::Refused(_)), "{err}");
        stop.cancel();
    }
}
