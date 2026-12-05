//! `limen-audit` — the semantic firewall.
//!
//! Request-level checks are not enough for agent traffic. A sequence of
//! individually harmless tool calls can still cross an authorization boundary.
//! This crate models tools as a state transition graph and denies any call
//! from which a forbidden state remains reachable within a bounded horizon.

pub mod engine;
pub mod fuzz;
pub mod graph;
pub mod policy;

pub use engine::{AuditEngine, AuditReport, SessionState, Verdict, Violation};
pub use fuzz::{greybox_fuzz, FuzzConfig, FuzzExample, FuzzReport};
pub use graph::{Edge, Fact, Facts, ToolGraph, ToolSpec};
pub use policy::{HiddenState, Invariant, ObservationModel, Policy};
