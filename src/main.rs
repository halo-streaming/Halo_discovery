use std::net::{IpAddr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use clap::Parser;
use halo::DEFAULT_DISCOVERY_PORT;
use halo_discovery::DiscoveryServer;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "halo-discovery")]
struct Cli {
    /// IPv6 UDP address to listen on
    #[arg(long, default_value_t = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_DISCOVERY_PORT))]
    bind: SocketAddr,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .init();

    let server = DiscoveryServer::bind(cli.bind)?;
    tokio::select! {
        res = server.run() => res?,
        _ = tokio::signal::ctrl_c() => {}
    }
    Ok(())
}
