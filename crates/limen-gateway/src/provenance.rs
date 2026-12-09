//! Build and runtime provenance for operators.
//!
//! The first question after a deploy is never "is it up" — it is "which build
//! is up, and what configuration did it actually load". A version string alone
//! cannot answer that: the same crate version can be built from different
//! commits, and the effective config is the file plus every `LIMEN_*`
//! override applied on top.
//!
//! `git_sha` and `build_time` are injected at compile time. They stay
//! `unknown` for local `cargo build`, which is honest — a local binary has no
//! CI provenance to report — while the release pipeline sets them through
//! `LIMEN_GIT_SHA` / `LIMEN_BUILD_TIME`.

/// Crate version, as published.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Commit the binary was built from. `unknown` outside CI.
pub fn git_sha() -> &'static str {
    option_env!("LIMEN_GIT_SHA").unwrap_or("unknown")
}

/// RFC 3339 build timestamp injected by CI. `unknown` outside CI.
pub fn build_time() -> &'static str {
    option_env!("LIMEN_BUILD_TIME").unwrap_or("unknown")
}

/// `debug` or `release`, so a profile mistake is visible without `file(1)`.
pub fn profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

/// Target triple-ish label: `aarch64-macos`, `x86_64-linux`, and so on.
pub fn target() -> String {
    format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_is_never_empty() {
        assert!(!VERSION.is_empty());
        assert!(!profile().is_empty());
        assert!(target().contains('-'));
    }

    #[test]
    fn unset_build_metadata_degrades_to_unknown() {
        // Locally built binaries have no CI stamp; the endpoint must say so
        // rather than inventing a commit id.
        assert!(!git_sha().is_empty());
        assert!(!build_time().is_empty());
    }
}
