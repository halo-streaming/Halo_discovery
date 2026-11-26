# halo-discovery

Minimal QUIC external-address discovery server for HALO nodes (IPv6).

## Usage

```bash
# Start the discovery server (default: [::]:4444)
cargo run -- --bind [::]:4444

# Publish using the discovery server from halo-cli
cargo run --manifest-path ../halo-cli/Cargo.toml -- publish ../halod/vid/test.mp4 --discovery [<SERVER_IPV6>]:4444
```
