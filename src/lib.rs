use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use halo::{DISCOVERY_ALPN, encode_observed_addr};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

/// Minimal QUIC external-address discovery server for HALO nodes.
///
/// Accepts QUIC connections on IPv6 and replies on a unidirectional stream with
/// the peer's observed external `SocketAddr`.
pub struct DiscoveryServer {
    endpoint: quinn::Endpoint,
}

impl DiscoveryServer {
    pub fn bind(bind: SocketAddr) -> Result<Self> {
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".into(), "::1".into()])
                .context("failed to generate self-signed certificate")?;
        let cert_der = certified.cert.der().clone();
        let key_der =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der()));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        tls.alpn_protocols = vec![DISCOVERY_ALPN.to_vec()];

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let endpoint = quinn::Endpoint::server(server_config, bind)
            .with_context(|| format!("failed to bind discovery server on {bind}"))?;

        tracing::info!(listen = %endpoint.local_addr()?, "halo-discovery listening");
        Ok(Self { endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        while let Some(incoming) = self.endpoint.accept().await {
            tokio::spawn(async move {
                if let Err(err) = handle_peer(incoming).await {
                    tracing::warn!("discovery session failed: {err:#}");
                }
            });
        }
        Ok(())
    }
}

async fn handle_peer(incoming: quinn::Incoming) -> Result<()> {
    let conn = incoming.await.context("QUIC handshake failed")?;
    let remote = conn.remote_address();
    tracing::info!(%remote, "observed peer external address");

    let mut stream = conn.open_uni().await.context("failed to open uni stream")?;
    stream
        .write_all(&encode_observed_addr(remote))
        .await
        .context("failed to write observed address")?;
    stream.finish().context("failed to finish uni stream")?;

    // Wait briefly for the client to receive the stream and close cleanly.
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv6Addr, UdpSocket};

    #[tokio::test]
    async fn discovers_client_ipv6_socket_addr() {
        let server =
            DiscoveryServer::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(server.run());

        let client_sock = UdpSocket::bind("[::1]:0").unwrap();
        let expected = client_sock.local_addr().unwrap();

        let observed = halo::discover_external_addr(&client_sock, server_addr)
            .await
            .unwrap();
        assert_eq!(observed, expected);

        server_task.abort();
    }
}
