//! Limen CLI: run the gateway, fuzz the policy, or simulate the cache scheduler.

mod admission;
mod budget;
mod config;
mod console;
mod eval;
mod feedback;
mod fleet;
mod golden;
mod metrics;
mod pipeline;
mod runtime;
mod security;
mod server;
mod sse;
mod stream;
mod tenant;
mod upstream;

use clap::{Parser, Subcommand};
use config::GatewayConfig;
use limen_audit::{greybox_fuzz, FuzzConfig, Policy, ToolGraph};
use limen_cache::{simulate, SimConfig};
use pipeline::Gateway;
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
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { listen, config } => {
            let config = load_config(config)?;
            // Must run before any rustls config is built.
            runtime::install_crypto_provider();
            let gateway = Arc::new(Gateway::new(&config)?);
            let readiness = gateway.readiness.clone();
            let app = server::router(gateway);
            let scheme = if config.tls.is_some() {
                "https"
            } else {
                "http"
            };
            println!("Limen listening on {scheme}://{listen}");
            println!("{}", describe_security(&config));
            if config.tls.is_none() && !runtime::is_loopback(&listen) {
                eprintln!(
                    "warning: serving plaintext HTTP on a non-loopback address; \
                     set tls.cert_path/tls.key_path (LIMEN_TLS_CERT/LIMEN_TLS_KEY) \
                     or terminate TLS in front of Limen"
                );
            }
            runtime::serve(
                &listen,
                app,
                config.tls.as_ref(),
                readiness,
                std::time::Duration::from_millis(config.runtime.drain_grace_ms),
            )
            .await?;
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
