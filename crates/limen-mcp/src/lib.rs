//! `limen-mcp` — semantic convergence of the MCP tool surface.
//!
//! Clients see two meta-tools (`tool_search`, `execute_tool`). The gateway
//! owns the hybrid index and returns only the top-k relevant tool schemas,
//! keeping thousands of tools out of every model context.

pub mod openapi;
pub mod registry;
pub mod retrieval;

pub use openapi::from_openapi;
pub use registry::{EchoExecutor, SearchHit, ToolDescriptor, ToolExecutor, ToolRegistry};
pub use retrieval::{tokenize, HybridIndex, Match};
