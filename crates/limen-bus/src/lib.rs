//! `limen-bus` — A2A delegation with message-bus semantics.
//!
//! Each A2A task owns a bounded, replayable channel. Backpressure travels back
//! to the upstream agent as an explicit signal, and every delegation, state
//! transition and artifact lands in one durable log.

pub mod bus;
pub mod model;

pub use bus::Bus;
pub use model::{Backpressure, BusStats, Message, MessageKind, SendOutcome, Task, TaskState};
