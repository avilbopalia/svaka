//! SVAKA pure-Rust core. No JNI or Android dependencies; host-testable and fuzzable.
//!
//! Security-sensitive buffers are zeroized with `zeroize::Zeroizing`/`ZeroizeOnDrop`.
//! All exported functionality is deterministic and platform-independent.

pub mod kdf;
pub mod mls;

use zeroize::Zeroizing;

/// Version of the native core ABI. Kept in sync with Kotlin `NativeCore.ABI_VERSION`.
pub const ABI_VERSION: u32 = 1;

/// Returns a fixed diagnostic banner. Never includes secrets.
pub fn hello() -> String {
    format!("svaka-core/{}", env!("CARGO_PKG_VERSION"))
}

/// Runs a self-check of core primitives; returns zeroized proof-of-life bytes.
pub fn self_test() -> Result<Zeroizing<Vec<u8>>, CoreError> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(hello().as_bytes());
    Ok(Zeroizing::new(digest.to_vec()))
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid input: {0}")]
    InvalidInput(&'static str),
    #[error("authentication failed")]
    AuthenticationFailed,
    #[error("staged transaction not found")]
    StagedNotFound,
    #[error("internal error")]
    Internal,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_test_is_stable_and_32_bytes() {
        let a = self_test().unwrap();
        let b = self_test().unwrap();
        assert_eq!(a.len(), 32);
        assert_eq!(*a, *b);
    }
}
