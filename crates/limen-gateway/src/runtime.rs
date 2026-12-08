//! Process runtime: TLS termination, graceful shutdown, and readiness.
//!
//! Two production concerns stay invisible until they hurt. A process that
//! cannot be restarted without dropping in-flight requests turns every deploy
//! into a burst of client errors. Traffic that crosses the network in plaintext
//! hands the credential from the previous module to anyone on the path.
//!
//! Both live here so `main` stays a thin dispatcher:
//!
//! * [`serve`] binds the listener, optionally wraps it in rustls, and drains on
//!   `SIGTERM` / `Ctrl-C` with a bounded timeout.
//! * [`Readiness`] is the flag `/readyz` reads. It flips to "draining" the
//!   moment the signal arrives, so a load balancer stops sending new requests
//!   *before* the listener closes instead of discovering it through timeouts.
//! * [`install_crypto_provider`] installs the `ring` provider that rustls 0.23
//!   requires when built without a default backend.

use crate::config::TlsConfig;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use axum_server::Handle;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// How long a draining process waits for in-flight requests before exiting.
pub const DRAIN_TIMEOUT: Duration = Duration::from_secs(20);

/// Shared readiness flag: `true` while accepting traffic, `false` once the
/// shutdown signal has been observed.
#[derive(Debug)]
pub struct Readiness {
    ready: AtomicBool,
}

impl Default for Readiness {
    fn default() -> Self {
        Self::new()
    }
}

impl Readiness {
    pub fn new() -> Self {
        Self {
            ready: AtomicBool::new(true),
        }
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Relaxed)
    }

    /// Stop advertising readiness. Idempotent.
    pub fn begin_drain(&self) {
        self.ready.store(false, Ordering::Relaxed);
    }
}

/// Install the process-wide rustls crypto provider.
///
/// `axum-server` is built with `tls-rustls-no-provider`, so exactly one provider
/// must be installed before any TLS config is constructed. `ring` is already
/// linked for identity HMACs, which keeps the crypto stack to one implementation
/// and avoids a second C build. Calling this more than once is harmless.
///
/// rustls marks the `ring` provider deprecated because it has no post-quantum
/// key exchange; the alternative is `aws-lc-rs`, which adds a large C/CMake
/// build. Limen keeps `ring` deliberately: X25519 is negotiated for the TLS 1.3
/// handshake, and the provider can be swapped here in one line if a deployment
/// needs PQ hybrid key exchange.
#[allow(deprecated)]
pub fn install_crypto_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Resolve a `host:port` string into a socket address.
fn resolve(listen: &str) -> std::io::Result<SocketAddr> {
    listen.to_socket_addrs()?.next().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("listen address {listen:?} did not resolve to a socket address"),
        )
    })
}

/// True when the listen address is only reachable from this host, in which case
/// plaintext HTTP is not a network exposure.
pub fn is_loopback(listen: &str) -> bool {
    let host = match listen.rsplit_once(':') {
        Some((host, _)) => host,
        None => listen,
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .to_ascii_lowercase();
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

/// Serve `app` until a shutdown signal arrives, then drain.
pub async fn serve(
    listen: &str,
    app: Router,
    tls: Option<&TlsConfig>,
    readiness: Arc<Readiness>,
    drain_grace: Duration,
) -> std::io::Result<()> {
    let addr = resolve(listen)?;
    let handle = Handle::new();

    let drain = {
        let handle = handle.clone();
        let readiness = readiness.clone();
        async move {
            wait_for_shutdown_signal().await;
            // Flip readiness first, then keep accepting connections for the
            // grace window. A load balancer that polls `/readyz` sees "draining"
            // and removes this instance while it can still answer, instead of
            // discovering the change through connection refused.
            readiness.begin_drain();
            crate::logging::info(
                "gateway.shutdown.begin",
                serde_json::json!({
                    "drain_grace_ms": drain_grace.as_millis() as u64,
                    "drain_timeout_s": DRAIN_TIMEOUT.as_secs(),
                }),
            );
            tokio::time::sleep(drain_grace).await;
            handle.graceful_shutdown(Some(DRAIN_TIMEOUT));
        }
    };
    tokio::spawn(drain);

    let result = match tls {
        Some(tls) => {
            let config = RustlsConfig::from_pem_file(&tls.cert_path, &tls.key_path).await?;
            axum_server::bind_rustls(addr, config)
                .handle(handle)
                .serve(app.into_make_service())
                .await
        }
        None => {
            axum_server::bind(addr)
                .handle(handle)
                .serve(app.into_make_service())
                .await
        }
    };
    if result.is_ok() {
        crate::logging::info("gateway.shutdown.complete", serde_json::json!({}));
    }
    result
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut terminate) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = terminate.recv() => return,
                _ = tokio::signal::ctrl_c() => return,
            }
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readiness_starts_true_and_drains_once() {
        let readiness = Readiness::new();
        assert!(readiness.is_ready());
        readiness.begin_drain();
        assert!(!readiness.is_ready());
        // Idempotent: a second signal must not resurrect readiness.
        readiness.begin_drain();
        assert!(!readiness.is_ready());
    }

    #[test]
    fn loopback_detection_covers_the_common_spellings() {
        for listen in [
            "127.0.0.1:8080",
            "localhost:8080",
            "[::1]:8080",
            "127.0.0.5:9000",
        ] {
            assert!(is_loopback(listen), "{listen} should be loopback");
        }
        for listen in [
            "0.0.0.0:8080",
            "[::]:8080",
            "10.1.2.3:8080",
            "limen.internal:8080",
        ] {
            assert!(!is_loopback(listen), "{listen} should not be loopback");
        }
    }

    #[test]
    fn resolve_accepts_host_and_port() {
        assert_eq!(
            resolve("127.0.0.1:8080").unwrap(),
            "127.0.0.1:8080".parse::<SocketAddr>().unwrap()
        );
        assert!(resolve("not a host").is_err());
    }
}
