use std::collections::HashMap;
use std::env;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const MAX_CLIENT_HELLO_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS_LIMIT: usize = 1_000_000;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const IDLE_TUNNEL_TIMEOUT: Duration = Duration::from_secs(120);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

/// per-ip connection counter. the guard decrements on drop, so the slot is
/// released on every exit path (error, panic, normal close).
struct IpLimiter {
    max_per_ip: usize,
    counts: Mutex<HashMap<IpAddr, usize>>,
}

struct IpGuard {
    limiter: Arc<IpLimiter>,
    ip: IpAddr,
}

impl IpLimiter {
    fn try_acquire(self: &Arc<Self>, ip: IpAddr) -> Option<IpGuard> {
        // a poisoned lock only means another thread panicked; the map is still valid.
        let mut counts = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(ip).or_insert(0);
        if *count >= self.max_per_ip {
            return None;
        }
        *count += 1;
        Some(IpGuard {
            limiter: Arc::clone(self),
            ip,
        })
    }
}

impl Drop for IpGuard {
    fn drop(&mut self) {
        let mut counts = self
            .limiter
            .counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(c) = counts.get_mut(&self.ip) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                // remove empty entries so the map doesn't grow with every ip ever seen.
                counts.remove(&self.ip);
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    dotenvy::dotenv().ok();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let listen_addr = env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8443".to_string());

    let max_connections: usize = match env::var("MAX_CONNECTIONS") {
        Ok(v) => v
            .trim()
            .parse()
            .map_err(|_| format!("MAX_CONNECTIONS invalid: {v:?}"))?,
        Err(_) => 512,
    };
    if max_connections == 0 || max_connections > MAX_CONNECTIONS_LIMIT {
        return Err(
            format!("MAX_CONNECTIONS must be between 1 and {MAX_CONNECTIONS_LIMIT}").into(),
        );
    }

    // many clients behind one nat share an ip, so keep this generous.
    let max_per_ip: usize = match env::var("MAX_CONNECTIONS_PER_IP") {
        Ok(v) => v
            .trim()
            .parse()
            .map_err(|_| format!("MAX_CONNECTIONS_PER_IP invalid: {v:?}"))?,
        Err(_) => 128,
    };
    if max_per_ip == 0 {
        return Err("MAX_CONNECTIONS_PER_IP must be >= 1".into());
    }
    let ip_limiter = Arc::new(IpLimiter {
        max_per_ip,
        counts: Mutex::new(HashMap::new()),
    });

    // in production routes are required: no default test routes.
    let raw_routes = env::var("SNI_ROUTES")
        .map_err(|_| "SNI_ROUTES is mandatory (format: domain=host:puerto,dominio2=host:puerto)")?;
    let routes = Arc::new(parse_routes(&raw_routes)?);

    let conn_semaphore = Arc::new(Semaphore::new(max_connections));

    let listener = TcpListener::bind(&listen_addr).await?;
    info!(
        listen_addr = %listen_addr,
        max_connections,
        max_per_ip,
        routes_count = routes.len(),
        "SNI router listening"
    );

    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        let (client_socket, peer_addr) = tokio::select! {
            res = &mut shutdown => {
                match res {
                    Ok(()) => warn!("Shutdown signal received, stopping new connections..."),
                    Err(e) => error!(error = %e, "Signal handler failed, shutting down"),
                }
                break;
            }
            res = listener.accept() => match res {
                Ok(conn) => conn,
                Err(e) => {
                    error!(error = %e, "Transient accept error, backing off briefly");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };

        // if at the limit, drop the connection instead of leaving it hanging in the backlog.
        let permit = match Arc::clone(&conn_semaphore).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                warn!(client = %peer_addr, "Connection limit reached, rejecting");
                drop(client_socket);
                continue;
            }
        };

        // canonical form so ::ffff:1.2.3.4 and 1.2.3.4 count as the same client.
        let Some(ip_guard) = ip_limiter.try_acquire(peer_addr.ip().to_canonical()) else {
            // debug on purpose: a flooding client would otherwise flood the logs too.
            debug!(client = %peer_addr, "Per-IP connection limit reached, rejecting");
            drop(client_socket);
            continue;
        };

        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
            let _permit = permit;
            let _ip_guard = ip_guard;
            if let Err(e) = handle_connection(client_socket, peer_addr, routes).await {
                // resets / broken pipes are normal internet noise, not warnings.
                let benign = e.downcast_ref::<std::io::Error>().is_some_and(|io| {
                    matches!(
                        io.kind(),
                        ErrorKind::ConnectionReset
                            | ErrorKind::BrokenPipe
                            | ErrorKind::UnexpectedEof
                    )
                });
                if benign {
                    debug!(client = %peer_addr, error = %e, "Connection closed");
                } else {
                    warn!(client = %peer_addr, error = %e, "Connection closed with error");
                }
            }
        });
    }

    // stop accepting (close the port) and wait for active connections to finish.
    drop(listener);
    info!(
        drain_timeout_secs = SHUTDOWN_DRAIN_TIMEOUT.as_secs(),
        "Waiting for active connections to drain..."
    );

    let drain = timeout(SHUTDOWN_DRAIN_TIMEOUT, async {
        let _ = conn_semaphore.acquire_many(max_connections as u32).await;
    })
    .await;

    if drain.is_err() {
        warn!("Shutdown drain timeout reached, dropping remaining connections");
    }

    info!("SNI router stopped cleanly");
    Ok(())
}

fn parse_routes(raw: &str) -> Result<HashMap<String, String>, BoxError> {
    let mut routes = HashMap::new();
    for pair in raw.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (domain, target) = pair
            .split_once('=')
            .ok_or_else(|| format!("Invalid SNI routes: {pair:?}"))?;
        let domain = normalize_hostname(domain.trim())
            .ok_or_else(|| format!("Invalid domain on SNI routes: {domain:?}"))?;
        let target = target.trim();
        let valid_target = target
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
        if !valid_target {
            return Err(format!("Invalid destiny (host:puerto is expected): {target:?}").into());
        }
        routes.insert(domain, target.to_string());
    }
    if routes.is_empty() {
        return Err("SNI_ROUTES does not contain any valid route".into());
    }
    Ok(routes)
}

/// lowercase, no trailing dot, and only safe hostname characters.
/// avoids control character injection in logs and absurd values.
fn normalize_hostname(name: &str) -> Option<String> {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    let ok = name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'));
    ok.then_some(name)
}

async fn shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res?,
            _ = sigterm.recv() => {}
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

async fn handle_connection(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    routes: Arc<HashMap<String, String>>,
) -> Result<(), BoxError> {
    let Some((hello_buf, record_len)) = timeout(HELLO_TIMEOUT, read_client_hello(&mut client))
        .await
        .map_err(|_| "Timed out waiting for TLS ClientHello")??
    else {
        return Ok(()); // client closed without sending anything
    };

    let sni = extract_sni(&hello_buf[..record_len])
        .ok_or("SNI extension not found or invalid in TLS ClientHello")?;

    let target_addr = routes
        .get(&sni)
        .ok_or_else(|| format!("Domain not registered: {sni}"))?;

    info!(client = %peer_addr, sni = %sni, target = %target_addr, "Routing TLS connection");

    let mut backend = timeout(
        BACKEND_CONNECT_TIMEOUT,
        TcpStream::connect(target_addr.as_str()),
    )
    .await
    .map_err(|_| "Backend connection timed out")??;

    let _ = client.set_nodelay(true);
    let _ = backend.set_nodelay(true);

    // forward to the backend everything already read (the ClientHello and,
    // if present, any trailing bytes).
    timeout(IDLE_TUNNEL_TIMEOUT, backend.write_all(&hello_buf))
        .await
        .map_err(|_| "Backend write timeout")??;

    relay_with_idle_timeout(&mut client, &mut backend).await
}

/// reads (consuming) until the first TLS record is complete.
/// returns all bytes read and the length of the first record.
/// avoids `peek`: with `peek` + `readable()` the loop busy-waited when a
/// partial ClientHello arrived, because the socket stayed readable.
async fn read_client_hello(client: &mut TcpStream) -> Result<Option<(Vec<u8>, usize)>, BoxError> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);

    loop {
        if buf.len() >= 5 {
            if buf[0] != 0x16 || buf[1] != 0x03 {
                return Err("Incoming traffic is not a TLS Handshake record".into());
            }
            let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let total = 5 + record_len;
            if total > MAX_CLIENT_HELLO_BYTES {
                return Err("TLS record exceeds maximum allowed size".into());
            }
            if buf.len() >= total {
                return Ok(Some((buf, total)));
            }
        }

        let n = client.read_buf(&mut buf).await?;
        if n == 0 {
            return if buf.is_empty() {
                Ok(None)
            } else {
                Err("Connection closed during TLS ClientHello".into())
            };
        }
    }
}

/// bidirectional tunnel. the idle timeout is shared: the tunnel only closes
/// if there is no traffic in either direction during IDLE_TUNNEL_TIMEOUT
/// (previously, a long upload without a backend response cut it off).
async fn relay_with_idle_timeout(
    client: &mut TcpStream,
    backend: &mut TcpStream,
) -> Result<(), BoxError> {
    let start = Instant::now();
    let last_activity_ms = AtomicU64::new(0);

    let (mut c_read, mut c_write) = client.split();
    let (mut b_read, mut b_write) = backend.split();

    tokio::try_join!(
        pump(&mut c_read, &mut b_write, start, &last_activity_ms),
        pump(&mut b_read, &mut c_write, start, &last_activity_ms),
    )?;
    Ok(())
}

async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    start: Instant,
    last_activity_ms: &AtomicU64,
) -> Result<(), BoxError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let idle_ms = IDLE_TUNNEL_TIMEOUT.as_millis() as u64;
    let mut buf = vec![0u8; 16 * 1024];

    loop {
        let n = match timeout(IDLE_TUNNEL_TIMEOUT, reader.read(&mut buf)).await {
            Ok(res) => res?,
            Err(_) => {
                let now = start.elapsed().as_millis() as u64;
                let last = last_activity_ms.load(Ordering::Relaxed);
                if now.saturating_sub(last) >= idle_ms {
                    return Err("Tunnel idle timeout".into());
                }
                continue; // the other direction is still active
            }
        };

        if n == 0 {
            let _ = timeout(Duration::from_secs(5), writer.shutdown()).await;
            return Ok(());
        }

        last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);

        // without a timeout, a peer that does not read would block the tunnel forever.
        timeout(IDLE_TUNNEL_TIMEOUT, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| "Write timeout (peer not reading)")??;

        last_activity_ms.store(start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

fn extract_sni(data: &[u8]) -> Option<String> {
    let (_, record) = parse_tls_plaintext(data).ok()?;
    for msg in record.msg {
        if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)) = msg {
            let (_, extensions) = parse_tls_extensions(hello.ext?).ok()?;
            for ext in extensions {
                if let TlsExtension::SNI(sni_list) = ext {
                    // type 0 = host_name
                    for (name_type, name) in sni_list {
                        if name_type.0 == 0 {
                            return normalize_hostname(std::str::from_utf8(name).ok()?);
                        }
                    }
                    return None;
                }
            }
        }
    }
    None
}
