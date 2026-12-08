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
        #[arg(long, default_value = "127.0.0.1:8080")]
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
            let gateway = Arc::new(Gateway::new(&config)?);
            let app = server::router(gateway);
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            println!("Limen listening on http://{listen}");
            axum::serve(listener, app).await?;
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
        }
    }
    Ok(())
}

fn load_config(path: Option<String>) -> Result<GatewayConfig, Box<dyn Error>> {
    match path {
        Some(path) => Ok(GatewayConfig::from_file(path)?),
        None => Ok(GatewayConfig::default()),
    }
}
