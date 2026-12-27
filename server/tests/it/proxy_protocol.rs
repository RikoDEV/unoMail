//! The HTTPS listener behind a proxy that passes TLS through and names clients with the PROXY
//! protocol.

use crate::common;

use std::net::SocketAddr;

use common::TestEnv;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use unomail::{api, http};

/// Serves HTTPS as main does, with loopback (where the tests connect from) as the proxy.
async fn https(proxy_protocol: bool, trusted: &str) -> (TestEnv, SocketAddr) {
    let env = TestEnv::start_with(|cfg| cfg.trusted_proxies = vec![trusted.parse().unwrap()]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let tls = env.app.tls.server_config(&[b"http/1.1"]);
    tokio::spawn(http::serve(listener, api::router(env.app.clone()), Some(tls), env.app.cfg.trusted_proxies.clone(), proxy_protocol));
    (env, addr)
}

/// Fails to sign in after sending `prefix` ahead of TLS; `None` if the server hangs up.
async fn failed_login(addr: SocketAddr, prefix: &[u8]) -> Option<String> {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    tcp.write_all(prefix).await.unwrap();
    let connector = tokio_rustls::TlsConnector::from(unomail::smtp::client::tls_config(false));
    let mut tls = connector.connect(ServerName::try_from("mail.test.example").unwrap(), tcp).await.ok()?;
    let body = r#"{"email":"bob@example.org","password":"nope"}"#;
    let request = format!(
        "POST /api/auth/login HTTP/1.1\r\nhost: mail.test.example\r\ncontent-type: application/json\r\nx-forwarded-for: 192.0.2.66\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = tls.read_to_end(&mut reply).await;
    Some(String::from_utf8_lossy(&reply).into_owned())
}

async fn logged_ips(env: &TestEnv) -> Vec<String> {
    sqlx::query_scalar("SELECT ip FROM audit_log WHERE action = 'login.failed' ORDER BY id").fetch_all(&env.app.db).await.unwrap()
}

#[tokio::test]
async fn the_client_named_by_a_trusted_proxy_is_logged() {
    let (env, addr) = https(true, "127.0.0.1/32").await;
    let reply = failed_login(addr, b"PROXY TCP4 203.0.113.9 192.0.2.1 40000 443\r\n").await.unwrap();
    assert!(reply.starts_with("HTTP/1.1 401"), "{reply}");
    let v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\xcb\x00\x71\x0a\xc0\x00\x02\x01\x9c\x40\x01\xbb";
    assert!(failed_login(addr, v2).await.is_some());
    assert_eq!(logged_ips(&env).await, ["203.0.113.9", "203.0.113.10"], "and not the client's own X-Forwarded-For");
}

#[tokio::test]
async fn a_trusted_proxy_must_send_the_header() {
    let (env, addr) = https(true, "127.0.0.1/32").await;
    assert!(failed_login(addr, b"").await.is_none());
    assert!(logged_ips(&env).await.is_empty());
}

#[tokio::test]
async fn others_cannot_name_a_client() {
    // Not a listed proxy: an ordinary client, whose header is no TLS handshake.
    let (env, addr) = https(true, "198.51.100.0/24").await;
    assert!(failed_login(addr, b"PROXY TCP4 203.0.113.9 192.0.2.1 40000 443\r\n").await.is_none());
    assert!(failed_login(addr, b"").await.is_some());
    assert_eq!(logged_ips(&env).await, ["127.0.0.1"]);

    // Switched off, not even a listed proxy may.
    let (env, addr) = https(false, "127.0.0.1/32").await;
    assert!(failed_login(addr, b"PROXY TCP4 203.0.113.9 192.0.2.1 40000 443\r\n").await.is_none());
    assert!(logged_ips(&env).await.is_empty());
}
