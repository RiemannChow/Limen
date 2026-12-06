//! `limen-cache` — KV cache as a first-class scheduling object.
//!
//! Routing and cache reuse are one decision, not two layers. The router scores
//! every (model, cache action) pair with price, prefill time and SLO penalty,
//! so it can prefer a pricier model whose KV state is already warm.

pub mod compat;
pub mod engine;
pub mod model;
pub mod sim;

pub use compat::{KvCompatibility, KvPin, KvRegistry, KvRegistryStats};
pub use engine::{KvAction, Router, RoutingRequest};
pub use model::{CacheEntry, CacheStats, CacheStore, ModelSpec, KV_BYTES_PER_TOKEN};
pub use sim::{simulate, SimConfig, SimulationReport};
