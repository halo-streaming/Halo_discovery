use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};
use halo::{
    ClientMsg, DISCOVERY_ALPN, ServerMsg, read_client_msg, write_server_msg,
};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::sync::mpsc;

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const NOTIFY_CHANNEL_CAPACITY: usize = 64;

struct StreamerEntry {
    session_id: u64,
    moq_addr: SocketAddr,
    notify_tx: mpsc::Sender<SocketAddr>,
}

#[derive(Default)]
struct Registry {
    streamers: RwLock<HashMap<[u8; 32], StreamerEntry>>,
    next_session_id: AtomicU64,
}

impl Registry {
    fn register(
        &self,
        node_id: [u8; 32],
        moq_addr: SocketAddr,
    ) -> (u64, mpsc::Receiver<SocketAddr>) {
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let (notify_tx, notify_rx) = mpsc::channel(NOTIFY_CHANNEL_CAPACITY);
        let mut map = self.streamers.write().expect("registry lock poisoned");
        map.insert(
            node_id,
            StreamerEntry {
                session_id,
                moq_addr,
                notify_tx,
            },
        );
        (session_id, notify_rx)
    }

    fn lookup(&self, node_id: &[u8; 32]) -> Option<(SocketAddr, mpsc::Sender<SocketAddr>)> {
        let map = self.streamers.read().expect("registry lock poisoned");
        map.get(node_id)
            .map(|entry| (entry.moq_addr, entry.notify_tx.clone()))
    }

    fn unregister_if_matches(&self, node_id: &[u8; 32], session_id: u64) {
        let mut map = self.streamers.write().expect("registry lock poisoned");
        if map
            .get(node_id)
            .is_some_and(|entry| entry.session_id == session_id)
        {
            map.remove(node_id);
        }
    }
}

struct RegistrationGuard {
    registry: Arc<Registry>,
    node_id: [u8; 32],
    session_id: u64,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        self.registry
            .unregister_if_matches(&self.node_id, self.session_id);
    }
}

/// QUIC external-address discovery and rendezvous server for HALO nodes.
///
/// Handles:
/// - `Probe`: replies with the peer's observed external `SocketAddr` (STUN).
/// - `Register`: keeps a persistent control stream for active publishers and pushes
///   `IncomingPeer(sub_addr)` notifications when viewers request a connection.
/// - `ConnectRequest`: stateless viewer lookup that notifies the publisher and replies
///   with `ConnectOk(moq_addr)` or `NotFound`.
pub struct DiscoveryServer {
    endpoint: quinn::Endpoint,
    registry: Arc<Registry>,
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
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(IDLE_TIMEOUT.try_into()?));
        transport.max_concurrent_bidi_streams(4u32.into());
        transport.max_concurrent_uni_streams(0u32.into());
        // Keep per-publisher idle RAM minimal since control messages are <= 52 bytes.
        transport.stream_receive_window(4096u32.into());
        transport.receive_window(8192u32.into());

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_config.transport_config(Arc::new(transport));

        let endpoint = quinn::Endpoint::server(server_config, bind)
            .with_context(|| format!("failed to bind discovery server on {bind}"))?;

        tracing::info!(listen = %endpoint.local_addr()?, "halo-discovery listening");
        Ok(Self {
            endpoint,
            registry: Arc::new(Registry::default()),
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    pub async fn run(self) -> Result<()> {
        while let Some(incoming) = self.endpoint.accept().await {
            let registry = self.registry.clone();
            tokio::spawn(async move {
                if let Err(err) = handle_peer(incoming, registry).await {
                    tracing::warn!("discovery session failed: {err:#}");
                }
            });
        }
        Ok(())
    }
}

async fn handle_peer(incoming: quinn::Incoming, registry: Arc<Registry>) -> Result<()> {
    let conn = incoming.await.context("QUIC handshake failed")?;
    let remote = conn.remote_address();

    let (mut send, mut recv) = tokio::time::timeout(REQUEST_TIMEOUT, conn.accept_bi())
        .await
        .context("timed out waiting for client control stream")?
        .context("failed to accept bidi stream")?;

    let msg = tokio::time::timeout(REQUEST_TIMEOUT, read_client_msg(&mut recv))
        .await
        .context("timed out reading client message")?
        .context("failed to read client message")?;

    match msg {
        ClientMsg::Probe => {
            tracing::info!(%remote, "observed peer external address");
            write_server_msg(&mut send, &ServerMsg::ProbeOk(remote)).await?;
            send.finish().context("failed to finish ProbeOk stream")?;
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        }
        ClientMsg::ConnectRequest { target_node_id } => {
            if let Some((moq_addr, notify_tx)) = registry.lookup(&target_node_id) {
                tracing::info!(%remote, %moq_addr, "rendezvous match; notifying publisher");
                if let Err(err) = notify_tx.try_send(remote) {
                    tracing::warn!(%remote, "failed to notify publisher: {err}");
                }
                write_server_msg(&mut send, &ServerMsg::ConnectOk(moq_addr)).await?;
            } else {
                tracing::info!(%remote, "rendezvous target not found");
                write_server_msg(&mut send, &ServerMsg::NotFound).await?;
            }
            send.finish()
                .context("failed to finish ConnectRequest response stream")?;
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        }
        ClientMsg::Register { node_id, moq_addr } => {
            // shortcut: no proof-of-possession or IP token on Register yet; add in phase 2 crypto hardening
            let (session_id, mut notify_rx) = registry.register(node_id, moq_addr);
            let _guard = RegistrationGuard {
                registry,
                node_id,
                session_id,
            };
            tracing::info!(%remote, %moq_addr, session_id, "publisher registered");

            write_server_msg(&mut send, &ServerMsg::RegisterOk).await?;

            loop {
                tokio::select! {
                    maybe_peer = notify_rx.recv() => {
                        match maybe_peer {
                            Some(sub_addr) => {
                                if let Err(err) = write_server_msg(&mut send, &ServerMsg::IncomingPeer(sub_addr)).await {
                                    tracing::debug!(session_id, "failed pushing IncomingPeer: {err:#}");
                                    break;
                                }
                            }
                            None => {
                                // Replaced by a newer registration for the same node_id.
                                conn.close(0u32.into(), b"replaced");
                                break;
                            }
                        }
                    }
                    _ = conn.closed() => break,
                }
            }
            tracing::info!(%moq_addr, session_id, "publisher unregistered");
        }
    }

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

    #[tokio::test]
    async fn rendezvous_registers_notifies_and_cleans_up() {
        let server =
            DiscoveryServer::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(server.run());

        let pub_node_id = [0x42u8; 32];
        let pub_moq_addr: SocketAddr = "[::1]:4443".parse().unwrap();

        // Unknown node fails cleanly before registration.
        let sub_sock = UdpSocket::bind("[::1]:0").unwrap();
        let sub_addr = sub_sock.local_addr().unwrap();
        assert!(
            halo::request_peer_connect(&sub_sock, server_addr, pub_node_id)
                .await
                .is_err()
        );

        // Publisher registers, subscriber requests connect, both learn each other's addr.
        let mut reg = halo::register_publisher(server_addr, pub_node_id, pub_moq_addr)
            .await
            .unwrap();

        let resolved = halo::request_peer_connect(&sub_sock, server_addr, pub_node_id)
            .await
            .unwrap();
        assert_eq!(resolved, pub_moq_addr);

        let notified = tokio::time::timeout(Duration::from_secs(2), reg.next_incoming_peer())
            .await
            .expect("timed out waiting for IncomingPeer")
            .unwrap();
        assert_eq!(notified, Some(sub_addr));

        // Dropping registration removes the streamer from the registry.
        drop(reg);
        let mut cleaned = false;
        for _ in 0..20 {
            if halo::request_peer_connect(&sub_sock, server_addr, pub_node_id)
                .await
                .is_err()
            {
                cleaned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(cleaned, "publisher entry was not removed after disconnect");

        server_task.abort();
    }

    #[tokio::test]
    async fn registry_reconnect_does_not_delete_newer_session() {
        let registry = Arc::new(Registry::default());
        let node_id = [0x55u8; 32];
        let addr1: SocketAddr = "[::1]:4443".parse().unwrap();
        let addr2: SocketAddr = "[::1]:4444".parse().unwrap();

        let (sid1, mut rx1) = registry.register(node_id, addr1);
        let guard1 = RegistrationGuard {
            registry: registry.clone(),
            node_id,
            session_id: sid1,
        };

        // Fast reconnect overwrites the same node_id before the old session closes.
        let (sid2, _rx2) = registry.register(node_id, addr2);
        let guard2 = RegistrationGuard {
            registry: registry.clone(),
            node_id,
            session_id: sid2,
        };

        // Old session's channel closes immediately so its task can exit.
        assert_eq!(rx1.recv().await, None);

        // Dropping old guard must NOT remove the newer session.
        drop(guard1);
        let (looked_up, _) = registry
            .lookup(&node_id)
            .expect("newer session should still be registered");
        assert_eq!(looked_up, addr2);

        // Dropping the newer guard removes the entry cleanly.
        drop(guard2);
        assert!(registry.lookup(&node_id).is_none());
    }

    #[tokio::test]
    async fn rendezvous_notifies_publisher_for_multiple_viewers() {
        let server =
            DiscoveryServer::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(server.run());

        let pub_node_id = [0x77u8; 32];
        let pub_moq_addr: SocketAddr = "[::1]:4443".parse().unwrap();
        let mut reg = halo::register_publisher(server_addr, pub_node_id, pub_moq_addr)
            .await
            .unwrap();

        let sub1 = UdpSocket::bind("[::1]:0").unwrap();
        let sub1_addr = sub1.local_addr().unwrap();
        let sub2 = UdpSocket::bind("[::1]:0").unwrap();
        let sub2_addr = sub2.local_addr().unwrap();

        assert_eq!(
            halo::request_peer_connect(&sub1, server_addr, pub_node_id)
                .await
                .unwrap(),
            pub_moq_addr
        );
        assert_eq!(
            halo::request_peer_connect(&sub2, server_addr, pub_node_id)
                .await
                .unwrap(),
            pub_moq_addr
        );

        let first = tokio::time::timeout(Duration::from_secs(2), reg.next_incoming_peer())
            .await
            .unwrap()
            .unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), reg.next_incoming_peer())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first, Some(sub1_addr));
        assert_eq!(second, Some(sub2_addr));

        server_task.abort();
    }

    #[tokio::test]
    #[ignore = "requires ../halod/vid/test.mp4, ffmpeg, and free UDP port 4443"]
    async fn end_to_end_rendezvous_punches_and_streams_fmp4() {
        use tokio::io::AsyncReadExt;

        let server =
            DiscoveryServer::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).unwrap();
        let server_addr = server.local_addr().unwrap();
        let server_task = tokio::spawn(server.run());

        let pub_node_id = [0x11u8; 32];
        let sub_node_id = [0x22u8; 32];
        let video = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../halod/vid/test.mp4");

        let publisher = halo::Publisher::bind_with_discovery(&video, pub_node_id, Some(server_addr))
            .await
            .unwrap();
        let ticket = halo::decode_ticket(publisher.ticket()).unwrap();
        let pub_task = tokio::spawn(publisher.run());

        let (mut reader, writer) = tokio::io::duplex(64 * 1024);
        let sub_task = tokio::spawn(async move {
            halo::subscribe_with_discovery(&ticket, sub_node_id, writer, Some(server_addr)).await
        });

        let mut header = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut header))
            .await
            .expect("timed out waiting for fMP4 stream over rendezvous")
            .expect("failed to read fMP4 header");
        assert_eq!(&header[4..8], b"ftyp");

        sub_task.abort();
        pub_task.abort();
        server_task.abort();
    }
}
