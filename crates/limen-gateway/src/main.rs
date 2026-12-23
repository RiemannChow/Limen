//! Limen CLI: run the gateway, fuzz the policy, or simulate the cache scheduler.

mod admission;
mod auditlog;
mod budget;
mod config;
mod console;
mod eval;
mod feedback;
mod fleet;
mod golden;
mod logging;
mod metrics;
mod pipeline;
mod provenance;
mod providers;
mod runtime;
mod security;
mod server;
mod sse;
mod state;
mod stream;
mod tenant;
mod upstream;

use clap::{Parser, Subcommand};
use config::GatewayConfig;
use limen_audit::{greybox_fuzz, FuzzConfig, Policy, ToolGraph};
use limen_cache::{simulate, SimConfig};
use pipeline::Gateway;
use serde_json::json;
use std::error::Error;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "limen",
    version,
    about = "Limen: execution boundary for agent traffic"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP gateway.
    Serve {
        #[arg(long, default_value = "127.0.0.1:8080", env = "LIMEN_LISTEN")]
        listen: String,
        #[arg(long)]
        config: Option<String>,
    },
    /// Run grey-box semantic fuzzing against the demo policy.
    Fuzz {
        #[arg(long, default_value_t = 1024)]
        iterations: usize,
        #[arg(long, default_value_t = 0x004c_494d_454e)]
        seed: u64,
    },
    /// Compare joint KV scheduling with price-first routing.
    Simulate {
        #[arg(long, default_value_t = 4096)]
        requests: usize,
        #[arg(long, default_value_t = 42)]
        seed: u64,
    },
    /// Validate configuration and print module status.
    Doctor {
        #[arg(long)]
        config: Option<String>,
    },
    /// Probe a running gateway. Exits 0 when the endpoint answers 2xx.
    ///
    /// Intended for container and orchestrator probes: it uses the same HTTP
    /// client the gateway already links, so the image needs no `curl`.
    Healthcheck {
        #[arg(
            long,
            default_value = "http://127.0.0.1:8080/readyz",
            env = "LIMEN_HEALTHCHECK_URL"
        )]
        url: String,
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    logging::init();
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { listen, config } => {
            let config = load_config(config)?;
            // Must run before any rustls config is built.
            runtime::install_crypto_provider();
            let gateway = Arc::new(Gateway::new(&config)?);
            let readiness = gateway.readiness.clone();
            #[cfg(unix)]
            spawn_reload_on_sighup(gateway.clone());
            let app = server::router(gateway);
            let scheme = if config.tls.is_some() {
                "https"
            } else {
                "http"
            };
            logging::debug(
                "gateway.logging",
                json!({
                    "level": logging::level_name(logging::configured_level()),
                    "format": match logging::configured_format() {
                        logging::Format::Json => "json",
                        logging::Format::Text => "text",
                    },
                }),
            );
            logging::info(
                "gateway.start",
                json!({
                    "listen": listen,
                    "scheme": scheme,
                    "version": env!("CARGO_PKG_VERSION"),
                    "git_sha": provenance::git_sha(),
                    "build_time": provenance::build_time(),
                    "profile": provenance::profile(),
                    "config_path": config.source_path,
                    "policy_version": config.policy().version,
                    "policy_digest": config.policy().digest(),
                    "graph_digest": config.tool_graph().digest(),
                    "auth": config.security.require_auth,
                    "tokens": config.security.tokens.len(),
                    "max_body_bytes": config.security.max_body_bytes,
                    "max_concurrency": config.security.max_concurrency,
                    "rate_limit_rps": config.security.rate_limit_rps,
                    "tls": config.tls.is_some(),
                    "drain_grace_ms": config.runtime.drain_grace_ms,
                }),
            );
            if config.tls.is_none() && !runtime::is_loopback(&listen) {
                logging::warn(
                    "gateway.insecure_listen",
                    json!({
                        "listen": listen,
                        "hint": "set tls.cert_path/tls.key_path (LIMEN_TLS_CERT/LIMEN_TLS_KEY) \
                                 or terminate TLS in front of Limen",
                    }),
                );
            }
            if let Err(error) = runtime::serve(
                &listen,
                app,
                config.tls.as_ref(),
                readiness,
                std::time::Duration::from_millis(config.runtime.drain_grace_ms),
            )
            .await
            {
                logging::error("gateway.serve_failed", json!({"error": error.to_string()}));
                return Err(error.into());
            }
        }
        Commands::Fuzz { iterations, seed } => {
            let config = FuzzConfig {
                iterations,
                seed,
                ..FuzzConfig::default()
            };
            let report = greybox_fuzz(&ToolGraph::demo(), &Policy::demo(), &config);
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Simulate { requests, seed } => {
            let config = SimConfig {
                requests,
                seed,
                ..SimConfig::default()
            };
            let report = simulate(&config);
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        Commands::Healthcheck { url, timeout_ms } => {
            let agent = ureq::AgentBuilder::new()
                .timeout(std::time::Duration::from_millis(timeout_ms))
                .build();
            match agent.get(&url).call() {
                Ok(response) if response.status() < 400 => {
                    println!("ok {}", response.status());
                }
                Ok(response) => {
                    return Err(format!("{} returned {}", url, response.status()).into());
                }
                Err(error) => {
                    return Err(format!("{url} is not healthy: {error}").into());
                }
            }
        }
        Commands::Doctor { config } => {
            let config = load_config(config)?;
            println!("limen {}", env!("CARGO_PKG_VERSION"));
            println!("modules: limen-audit, limen-cache, limen-mcp, limen-bus, limen-trace");
            println!("config: ok ({} configured tools)", config.tools.len());
            println!("{}", describe_security(&config));
        }
    }
    Ok(())
}

/// One-line security posture, printed at startup and by `limen doctor` so an
/// operator can see at a glance whether the deployment is locked down.
fn describe_security(config: &GatewayConfig) -> String {
    let auth = if config.security.require_auth {
        format!("on ({} token(s))", config.security.tokens.len())
    } else {
        "off (demo mode: any caller can reach /v1)".to_string()
    };
    let rate = if config.security.rate_limit_rps == 0 {
        "unlimited".to_string()
    } else {
        format!(
            "{} rps, burst {}",
            config.security.rate_limit_rps, config.security.rate_limit_burst
        )
    };
    let transport = match &config.tls {
        Some(tls) => format!("tls on (cert {})", tls.cert_path),
        None => "tls off (plaintext http)".to_string(),
    };
    format!(
        "security: auth {auth}; body<={} bytes; concurrency<={}; rate {rate}; {transport}",
        config.security.max_body_bytes, config.security.max_concurrency
    )
}

fn load_config(path: Option<String>) -> Result<GatewayConfig, Box<dyn Error>> {
    Ok(GatewayConfig::load(path.as_deref())?)
}

/// `SIGHUP` re-reads credentials, the convention operators already expect from
/// `nginx` and `haproxy`. A failed reload logs and keeps the previous set: a bad
/// edit must never be able to lock the whole fleet out.
#[cfg(unix)]
fn spawn_reload_on_sighup(gateway: Arc<Gateway>) {
    tokio::spawn(async move {
        let mut hangup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        {
            Ok(signal) => signal,
            Err(error) => {
                logging::warn(
                    "security.reload_unavailable",
                    json!({"error": error.to_string()}),
                );
                return;
            }
        };
        while hangup.recv().await.is_some() {
            match gateway.reload_credentials() {
                Ok(report) => logging::info(
                    "security.reload",
                    json!({
                        "trigger": "sighup",
                        "tokens": report.tokens,
                        "principals": report.principals,
                        "added": report.added,
                        "removed": report.removed,
                    }),
                ),
                Err(error) => logging::error(
                    "security.reload_failed",
                    json!({"trigger": "sighup", "error": error.to_string()}),
                ),
            }
        }
    });
}
