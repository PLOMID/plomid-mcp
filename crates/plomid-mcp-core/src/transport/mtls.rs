//
// © 2026 PLOMID Technologies INDIA
// Licensed under the Apache License, Version 2.0.
//
// Mutual-TLS HTTP acceptor: verifies client certificates against a configured
// CA bundle and forwards the SHA-256 certificate fingerprint into request
// extensions for identity mapping in the authentication middleware.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use anyhow::{Context as _, Result, bail};
use axum::http::Request;
use axum_server::{
    accept::Accept,
    tls_rustls::{RustlsAcceptor, RustlsConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tower_service::Service;

/// SHA-256 fingerprint of the verified client certificate presented on the
/// TLS connection, inserted into each request's extensions.
#[derive(Clone, Debug)]
pub struct ClientCertificate {
    pub sha256: String,
}

#[derive(Clone)]
pub struct MtlsAcceptor {
    inner: RustlsAcceptor,
}

impl MtlsAcceptor {
    pub fn new(config: RustlsConfig) -> Self {
        Self {
            inner: RustlsAcceptor::new(config),
        }
    }
}

#[derive(Clone)]
pub struct ClientCertificateService<S> {
    inner: S,
    fingerprint: Option<Arc<str>>,
}

impl<S, B> Service<Request<B>> for ClientCertificateService<S>
where
    S: Service<Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: Request<B>) -> Self::Future {
        if let Some(fingerprint) = &self.fingerprint {
            request.extensions_mut().insert(ClientCertificate {
                sha256: fingerprint.to_string(),
            });
        }
        self.inner.call(request)
    }
}

impl<S> Accept<TcpStream, S> for MtlsAcceptor
where
    S: Send + 'static,
{
    type Stream = TlsStream<TcpStream>;
    type Service = ClientCertificateService<S>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let inner = self.inner.clone();
        Box::pin(async move {
            let (tls_stream, service) = inner.accept(stream, service).await?;
            let fingerprint = tls_stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|certificates| certificates.first())
                .map(|certificate| certificate_fingerprint(certificate.as_ref()));
            Ok((
                tls_stream,
                ClientCertificateService {
                    inner: service,
                    fingerprint: fingerprint.map(Arc::from),
                },
            ))
        })
    }
}

fn certificate_fingerprint(certificate: &[u8]) -> String {
    Sha256::digest(certificate)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Build a rustls configuration that requires client certificates signed by
/// the supplied CA bundle.
pub fn rustls_config_with_client_ca(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
    client_ca_path: &std::path::Path,
) -> Result<RustlsConfig> {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
    let cert_bytes = std::fs::read(cert_path)
        .with_context(|| format!("cannot read TLS certificate {}", cert_path.display()))?;
    let certificates = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("TLS certificate file is not valid PEM"))?;
    if certificates.is_empty() {
        bail!("TLS certificate file contains no certificates");
    }
    let key_bytes = std::fs::read(key_path)
        .with_context(|| format!("cannot read TLS private key {}", key_path.display()))?;
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|_| anyhow::anyhow!("TLS private key file is not valid PEM"))?;
    let ca_bytes = std::fs::read(client_ca_path)
        .with_context(|| format!("cannot read TLS client CA {}", client_ca_path.display()))?;
    let ca_certificates = CertificateDer::pem_slice_iter(&ca_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| anyhow::anyhow!("TLS client CA file is not valid PEM"))?;
    if ca_certificates.is_empty() {
        bail!("TLS client CA file contains no certificates");
    }
    let mut roots = RootCertStore::empty();
    for certificate in ca_certificates {
        roots
            .add(certificate)
            .map_err(|_| anyhow::anyhow!("TLS client CA certificate is invalid"))?;
    }
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .map_err(|_| anyhow::anyhow!("failed to build TLS client certificate verifier"))?;
    let server_config = rustls::ServerConfig::builder()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certificates, key)
        .map_err(|_| anyhow::anyhow!("TLS certificate and private key do not match"))?;
    Ok(RustlsConfig::from_config(Arc::new(server_config)))
}
