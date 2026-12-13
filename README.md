# SNI TLS Router

A lightweight, asynchronous Layer-4 TLS SNI (Server Name Indication) router written in Rust. It inspects the initial TLS `ClientHello` packet without terminating SSL/TLS encryption, extracts the requested hostname, and transparently proxies raw TCP traffic to the matching internal backend service.

## Features

- **Zero TLS Termination:** Routes encrypted traffic directly to backend services, letting each microservice handle its own SSL/TLS certificates.
- **Fragmented Handshake Support:** Peeks at the 5-byte TLS record header to ensure the full `ClientHello` payload arrives before parsing.
- **Connection Safeguards:** Built-in timeouts for slow handshakes (5s) and backend connections (3s), plus a 64 KB buffer cap against memory exhaustion.
- **Low Latency:** Enables `TCP_NODELAY` on both client and backend sockets for fast handshake and game-server responsiveness.
- **Environment-Driven Configuration:** Easily configurable via `.env` files or system environment variables.

## Quick Start

![Build Status](https://img.shields.io/badge/build-passed-green?logo=github&logoColor=white)

### Prerequisites

- [Rust](https://rust-lang.org) (edition 2021 or newer)

### Installation & Running

1. Clone the repository:
   ```bash
   git clone https://github.com
   cd sni-router
   ```

2. Create your environment file from the example:
   ```bash
   cp .env.example .env
   ```

3. Build and run in release mode:
   ```bash
   cargo build --release
   ./target/release/sni-router
   ```

## Configuration

Configure the router using a `.env` file in the working directory or via environment variables:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `LISTEN_ADDR` | IP address and port to bind to | `0.0.0.0:8443` |
| `SNI_ROUTES` | Comma-separated `domain=ip:port` mappings | `account.test.local=127.0.0.1:8001,dauth.test.local=127.0.0.1:8002` |

## Testing Locally

You can verify routing behavior without modifying your `/etc/hosts` file by using `curl --resolve`:

```bash
curl -k --resolve account.test.local:8443:127.0.0.1 https://test.local
```

## Deploying on Linux (systemd)

To bind to privileged port `443` without running as `root`, grant `CAP_NET_BIND_SERVICE` to the compiled binary:

```bash
sudo cp target/release/sni-router /usr/local/bin/sni-router
sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/sni-router
```

Then create `/etc/systemd/system/sni-router.service`:

```ini
[Unit]
Description=SNI TLS Router
After=network.target

[Service]
Type=simple
User=nobody
WorkingDirectory=/etc/sni-router
EnvironmentFile=/etc/sni-router/.env
ExecStart=/usr/local/bin/sni-router
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

Enable and start the service:

```bash
sudo systemctl enable --now sni-router
```

## License

AGPL 3.0
