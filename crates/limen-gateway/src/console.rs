//! Zero-dependency interactive test console served by the gateway itself.
//!
//! The page calls the same HTTP endpoints as any other client, so what you
//! click here is exactly what an agent would get from the data plane.

/// Single-file HTML/CSS/JS console embedded at compile time.
pub const HTML: &str = include_str!("../assets/console.html");
