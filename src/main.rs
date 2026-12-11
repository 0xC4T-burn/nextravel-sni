use std::collections::HashMap;
use std::env;
use std::sync::Arc;
use std::time::Duration;
use tls_parser::{
    TlsExtension, TlsMessage, TlsMessageHandshake, parse_tls_extensions, parse_tls_plaintext,
};
use tokio::net::{TcpListener, TcpStream};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // load environment variables from .env if available
    dotenvy::dotenv().ok();

    let listen_addr = env::var("LISTEN_ADDR").unwrap_or_else(|_| "0.0.0.0:8443".to_string());

    // map SNI domains to internal backend addresses
    let mut routes = HashMap::new();
    if let Ok(raw_routes) = env::var("SNI_ROUTES") {
        for pair in raw_routes.split(',') {
            if let Some((domain, target)) = pair.split_once('=') {
                routes.insert(domain.trim().to_string(), target.trim().to_string());
            }
        }
    }

    if routes.is_empty() {
        routes.insert(
            "account.test.local".to_string(),
            "127.0.0.1:8001".to_string(),
        );
        routes.insert("dauth.test.local".to_string(), "127.0.0.1:8002".to_string());
    }

    // wrap routes in Arc so every spawned task can share read access safely
    let routes = Arc::new(routes);

    let listener = TcpListener::bind(&listen_addr).await?;
    println!("SNI router listening on {}...", listen_addr);

    loop {
        let (client_socket, addr) = listener.accept().await?;
        let routes = Arc::clone(&routes);

        tokio::spawn(async move {
            if let Err(e) = handle_connection(client_socket, routes).await {
                eprintln!("client error {}: {}", addr, e);
            }
        });
    }
}

async fn handle_connection(
    mut client: TcpStream,
    routes: Arc<HashMap<String, String>>,
) -> Result<(), Box<dyn std::error::Error>> {
    // peek ClientHello bytes with a 5-second timeout to prevent stalled connections
    let hello_bytes = tokio::time::timeout(Duration::from_secs(5), peek_client_hello(&mut client))
        .await
        .map_err(|_| "Timed out waiting for TLS ClientHello")??;

    if hello_bytes.is_empty() {
        return Ok(());
    }

    // extract the SNI server name from the TLS ClientHello
    let sni = extract_sni(&hello_bytes).ok_or("SNI extension not found in TLS ClientHello")?;
    println!("incoming connection for domain: {}", sni);

    // look up the target backend for the requested domain
    let target_addr = routes.get(&sni).ok_or("Domain not registered")?;

    // connect to the backend service and copy traffic in both directions
    let mut backend = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(target_addr))
        .await
        .map_err(|_| "Backend connection timed out")??;
    client.set_nodelay(true)?;
    backend.set_nodelay(true)?;
    tokio::io::copy_bidirectional(&mut client, &mut backend).await?;

    Ok(())
}

async fn peek_client_hello(client: &mut TcpStream) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = vec![0u8; 2048];
    let max_bytes = 64 * 1024; // safety cap to avoid excessive memory growth

    loop {
        let n = client.peek(&mut tmp).await?;
        if n == 0 {
            break;
        }

        buf.clear();
        buf.extend_from_slice(&tmp[..n]);

        // once the 5-byte TLS record header is available, check full record length
        if buf.len() >= 5 {
            let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            let total_needed = 5 + record_len;

            if buf.len() >= total_needed {
                return Ok(buf[..total_needed].to_vec());
            }
        }

        // grow `tmp` when full so `peek` can inspect more bytes on the next iteration
        if n == tmp.len() {
            if tmp.len() >= max_bytes {
                break;
            }
            let next_len = (tmp.len() * 2).min(max_bytes);
            tmp.resize(next_len, 0);
        } else {
            // if fewer bytes arrived than buffer capacity, wait briefly (to reduce cpu use if no bytes arrived) and retry
            tokio::time::sleep(Duration::from_millis(5)).await
        }
    }

    Ok(buf)
}

fn extract_sni(data: &[u8]) -> Option<String> {
    let (_, record) = parse_tls_plaintext(data).ok()?;
    for msg in record.msg {
        if let TlsMessage::Handshake(TlsMessageHandshake::ClientHello(hello)) = msg {
            let ext_data = hello.ext?;
            let (_, extensions) = parse_tls_extensions(ext_data).ok()?;
            for ext in extensions {
                if let TlsExtension::SNI(sni_list) = ext {
                    if let Some((_, name)) = sni_list.first() {
                        return std::str::from_utf8(name).ok().map(|s| s.to_string());
                    }
                }
            }
        }
    }
    None
}
