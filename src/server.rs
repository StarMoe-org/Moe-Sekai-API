//! HTTP/1 accept loop used instead of `axum::serve`.
//!
//! `axum::serve` neither enables TCP keepalive on accepted sockets nor bounds
//! how long a connection may sit without sending a complete request head. A
//! client that vanishes without a FIN (NAT timeout, crashed host) therefore
//! keeps its socket and task forever, and enough of them exhaust the process'
//! file descriptors. This loop sets keepalive on every accepted socket and a
//! header-read timeout, which also acts as the idle timeout between requests
//! on a kept-alive connection. There is deliberately no total-request timeout:
//! slow upstream calls and large responses must still complete.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, error, info, trace};

pub const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
pub const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
pub const TCP_KEEPALIVE_RETRIES: u32 = 6;
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(180);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub keepalive: TcpKeepalive,
    pub header_read_timeout: Duration,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            keepalive: default_keepalive(),
            header_read_timeout: HEADER_READ_TIMEOUT,
        }
    }
}

pub fn default_keepalive() -> TcpKeepalive {
    TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES)
}

pub fn set_tcp_keepalive(stream: &TcpStream, keepalive: &TcpKeepalive) -> io::Result<()> {
    SockRef::from(stream).set_tcp_keepalive(keepalive)
}

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting
/// and wait for in-flight connections to finish.
pub async fn serve<F>(listener: TcpListener, app: Router, shutdown: F)
where
    F: Future<Output = ()>,
{
    serve_with(listener, app, shutdown, ServerOptions::default()).await;
}

pub async fn serve_with<F>(listener: TcpListener, app: Router, shutdown: F, options: ServerOptions)
where
    F: Future<Output = ()>,
{
    let mut http = http1::Builder::new();
    http.timer(TokioTimer::new())
        .header_read_timeout(options.header_read_timeout);
    let graceful = GracefulShutdown::new();
    let mut accept_failing = false;
    let mut shutdown = std::pin::pin!(shutdown);

    loop {
        let (stream, remote) = tokio::select! {
            accepted = accept(&listener, &mut accept_failing) => accepted,
            () = &mut shutdown => break,
        };
        if let Err(e) = set_tcp_keepalive(&stream, &options.keepalive) {
            debug!("Failed to enable TCP keepalive for {}: {}", remote, e);
        }
        let service = TowerToHyperService::new(app.clone());
        let conn = http.serve_connection(TokioIo::new(stream), service);
        let conn = graceful.watch(conn);
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                trace!("Connection from {} ended with an error: {}", remote, e);
            }
        });
    }

    drop(listener);
    graceful.shutdown().await;
}

async fn accept(listener: &TcpListener, failing: &mut bool) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => {
                if std::mem::take(failing) {
                    info!("Accepting connections again");
                }
                return accepted;
            }
            // A peer that reset during the handshake is its own problem.
            Err(e) if is_connection_error(&e) => {}
            // EMFILE and friends: back off instead of spinning on accept.
            Err(e) => {
                if !std::mem::replace(failing, true) {
                    error!(
                        "Accept failed, retrying every {:?} until it recovers: {}",
                        ACCEPT_ERROR_BACKOFF, e
                    );
                }
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
            }
        }
    }
}

fn is_connection_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn keepalive_is_set_on_a_connected_socket() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(listener.local_addr()?).await?;
        let (server, _) = listener.accept().await?;
        assert!(!SockRef::from(&server).keepalive()?);

        set_tcp_keepalive(&server, &default_keepalive())?;
        let sock = SockRef::from(&server);
        assert!(sock.keepalive()?);
        assert_eq!(sock.tcp_keepalive_time()?, TCP_KEEPALIVE_TIME);
        assert_eq!(sock.tcp_keepalive_interval()?, TCP_KEEPALIVE_INTERVAL);
        assert_eq!(sock.tcp_keepalive_retries()?, TCP_KEEPALIVE_RETRIES);
        drop(client);
        Ok(())
    }

    #[test]
    fn reset_handshakes_are_not_accept_failures() {
        assert!(is_connection_error(
            &io::ErrorKind::ConnectionAborted.into()
        ));
        assert!(is_connection_error(&io::ErrorKind::ConnectionReset.into()));
        assert!(!is_connection_error(&io::ErrorKind::Other.into()));
    }

    #[tokio::test]
    async fn idle_connection_is_closed_and_requests_still_work() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let app = Router::new().route("/ok", axum::routing::get(|| async { "ok" }));
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let options = ServerOptions {
            keepalive: default_keepalive(),
            header_read_timeout: Duration::from_millis(300),
        };
        let server = tokio::spawn(serve_with(
            listener,
            app,
            async {
                let _ = stop_rx.await;
            },
            options,
        ));

        // A connection that never sends a request head is closed by the
        // server (the read ends) well before the 5 s guard fires.
        let mut idle = TcpStream::connect(addr).await?;
        let mut sink = Vec::new();
        let started = std::time::Instant::now();
        // The outer `?` fails the test if the server never closed the socket.
        let _ = tokio::time::timeout(Duration::from_secs(5), idle.read_to_end(&mut sink)).await?;
        assert!(started.elapsed() < Duration::from_secs(5));

        // A real request is answered.
        let mut conn = TcpStream::connect(addr).await?;
        conn.write_all(b"GET /ok HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await?;
        let mut response = Vec::new();
        conn.read_to_end(&mut response).await?;
        let text = String::from_utf8_lossy(&response);
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        assert!(text.ends_with("ok"));

        let _ = stop_tx.send(());
        tokio::time::timeout(Duration::from_secs(5), server).await??;
        Ok(())
    }
}
