//! Argon2id password KDF for recovery passphrases, backup containers and sync bundles.
//!
//! Parameters are bounded before execution to prevent malicious container headers from
//! triggering OOM or ANR (productmap 8.6, E-5006, TC-BKP-02).

use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::CoreError;

/// Hard safety bounds checked before calling Argon2id.
pub const MIN_MEMORY_KIB: u32 = 8 * 1024;
pub const MAX_MEMORY_KIB: u32 = 512 * 1024;
pub const MIN_ITERATIONS: u32 = 2;
pub const MAX_ITERATIONS: u32 = 10;
pub const MIN_PARALLELISM: u32 = 1;
pub const MAX_PARALLELISM: u32 = 1;
pub const MIN_SALT_BYTES: usize = 16;
pub const MAX_SALT_BYTES: usize = 64;
pub const MIN_OUT_BYTES: usize = 16;
pub const MAX_OUT_BYTES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Params {
    pub fn new(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Self, CoreError> {
        if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib) {
            return Err(CoreError::InvalidInput("argon2 memory out of bounds"));
        }
        if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
            return Err(CoreError::InvalidInput("argon2 iterations out of bounds"));
        }
        if !(MIN_PARALLELISM..=MAX_PARALLELISM).contains(&parallelism) {
            return Err(CoreError::InvalidInput("argon2 parallelism out of bounds"));
        }
        Ok(Self {
            memory_kib,
            iterations,
            parallelism,
        })
    }
}

/// Derives an Argon2id key. Caller-provided `password` is never modified; output is zeroized
/// when dropped by the caller (`Zeroizing<Vec<u8>>`).
pub fn derive_argon2id(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if !(MIN_SALT_BYTES..=MAX_SALT_BYTES).contains(&salt.len()) {
        return Err(CoreError::InvalidInput("argon2 salt length out of bounds"));
    }
    if !(MIN_OUT_BYTES..=MAX_OUT_BYTES).contains(&out_len) {
        return Err(CoreError::InvalidInput(
            "argon2 output length out of bounds",
        ));
    }
    if password.is_empty() {
        return Err(CoreError::InvalidInput("argon2 password required"));
    }
    let p = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(out_len),
    )
    .map_err(|_| CoreError::InvalidInput("invalid argon2 params"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    argon
        .hash_password_into(password, salt, &mut out)
        .map_err(|_| CoreError::Internal)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use argon2::{Algorithm, Argon2, Params, Version};

    #[test]
    fn test_vector_matches_reference_implementation() {
        let salt = b"0123456789abcdef";
        let params = Argon2Params::new(8 * 1024, 2, 1).unwrap();
        let out = derive_argon2id(b"correct horse battery staple", salt, params, 32).unwrap();
        // Independent construction using defaults for the same version/algorithm.
        let reference = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(8 * 1024, 2, 1, Some(32)).unwrap(),
        );
        let mut expected = [0u8; 32];
        reference
            .hash_password_into(b"correct horse battery staple", salt, &mut expected)
            .unwrap();
        assert_eq!(*out, expected);
        assert_eq!(out.len(), 32);
        assert_ne!(*out, vec![0u8; 32]);
    }

    #[test]
    fn rfc9106_like_vectors_differ_by_salt_password_and_params() {
        let salt_a = [0x11u8; 16];
        let salt_b = [0x22u8; 16];
        let p = Argon2Params::new(8 * 1024, 2, 1).unwrap();
        let a = derive_argon2id(b"passphrase-a", &salt_a, p, 32).unwrap();
        let same = derive_argon2id(b"passphrase-a", &salt_a, p, 32).unwrap();
        let other_salt = derive_argon2id(b"passphrase-a", &salt_b, p, 32).unwrap();
        let other_pwd = derive_argon2id(b"passphrase-b", &salt_a, p, 32).unwrap();
        let other_t = derive_argon2id(
            b"passphrase-a",
            &salt_a,
            Argon2Params::new(8 * 1024, 3, 1).unwrap(),
            32,
        )
        .unwrap();
        let other_m = derive_argon2id(
            b"passphrase-a",
            &salt_a,
            Argon2Params::new(16 * 1024, 2, 1).unwrap(),
            32,
        )
        .unwrap();
        assert_eq!(*a, *same);
        assert_ne!(*a, *other_salt);
        assert_ne!(*a, *other_pwd);
        assert_ne!(*a, *other_t);
        assert_ne!(*a, *other_m);
        assert_eq!(derive_argon2id(b"p", &salt_a, p, 64).unwrap().len(), 64);
    }

    #[test]
    fn malicious_or_unsafe_parameters_are_rejected_before_kdf() {
        let salt = [7u8; 16];
        for (m, t, p) in [
            (4_000_000u32, 2u32, 1u32),
            (8 * 1024, 1_000_000, 1),
            (8 * 1024 - 1, 2, 1),
            (512 * 1024 + 1, 2, 1),
            (8 * 1024, 1, 1),
            (8 * 1024, 11, 1),
            (8 * 1024, 2, 2),
            (8 * 1024, 2, 0),
        ] {
            assert!(
                Argon2Params::new(m, t, p).is_err(),
                "accepted m={m} t={t} p={p}"
            );
        }
        let p = Argon2Params::new(8 * 1024, 2, 1).unwrap();
        assert!(derive_argon2id(b"x", &[0u8; 15], p, 32).is_err());
        assert!(derive_argon2id(b"x", &[0u8; 65], p, 32).is_err());
        assert!(derive_argon2id(b"", &salt, p, 32).is_err());
        assert!(derive_argon2id(b"x", &salt, p, 15).is_err());
        assert!(derive_argon2id(b"x", &salt, p, 65).is_err());
    }

    #[test]
    fn argon2id_matches_c_reference_argon2_cffi_vector() {
        // Vector computed by C reference libargon2 via argon2-cffi:
        // password=b"svaka-kdf-test-vector", salt=0x00..0x0f, m=16384 KiB, t=3, p=1, out=32B.
        let salt: Vec<u8> = (0u8..16u8).collect();
        let params = Argon2Params::new(16_384, 3, 1).unwrap();
        let out = derive_argon2id(b"svaka-kdf-test-vector", &salt, params, 32).unwrap();
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "86d1364c3b4fc25e64732c0531c1214b653118043f6e0264a36e21196b57bf26"
        );
    }
}
