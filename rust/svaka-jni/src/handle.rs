//! Opaque random 64-bit handle registry (never raw pointers, never sequential IDs).
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroize;

pub const MAX_HANDLES: usize = 1_000_000;

pub struct Registry<T> {
    map: Mutex<HashMap<u64, T>>,
}

impl<T> Registry<T> {
    pub fn new() -> Self {
        Self { map: Mutex::new(HashMap::new()) }
    }

    /// Recover from a poisoned mutex by taking the inner map (contents still structurally valid).
    fn lock(&self) -> MutexGuard<'_, HashMap<u64, T>> {
        self.map.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn insert(&self, value: T) -> Result<u64, &'static str> {
        let mut map = self.lock();
        if map.len() >= MAX_HANDLES {
            return Err("handle table full");
        }
        let mut rng = OsRng;
        loop {
            let id = rng.next_u64();
            if id != 0 && !map.contains_key(&id) {
                map.insert(id, value);
                return Ok(id);
            }
        }
    }

    pub fn with_mut<R>(&self, id: u64, f: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut map = self.lock();
        map.get_mut(&id).map(f)
    }

    pub fn remove(&self, id: u64) -> Option<T> {
        self.lock().remove(&id)
    }

    pub fn clear(&self) {
        self.lock().clear();
    }
}

/// Wrapper that zeroizes a Vec<u8> on drop.
pub struct SecretVec(pub Vec<u8>);
impl Drop for SecretVec {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
