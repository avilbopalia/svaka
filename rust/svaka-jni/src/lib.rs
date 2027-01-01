//! Thin JNI adapter for `svaka-core`.
//!
//! Security rules enforced here: every export is wrapped in `catch_unwind`; no
//! `JNIEnv`/`JObject` is cached in static state; byte arrays are copied, never pinned;
//! no file paths cross JNI; handles are random 64-bit IDs, never raw pointers;
//! outputs are byte arrays, never `NewStringUTF` for binary data.

use jni::objects::{JByteArray, JClass};
use jni::sys::jbyteArray;
use jni::JNIEnv;
use std::panic::{catch_unwind, AssertUnwindSafe};
use zeroize::Zeroize;

mod handle;
mod kdf;
mod memfd;
mod mls;

type BridgeResult = Result<Vec<u8>, (&'static str, &'static str)>;

fn panic_guard<F: FnOnce() -> BridgeResult>(env: &mut JNIEnv, f: F) -> jbyteArray {
    let outcome = catch_unwind(AssertUnwindSafe(f));
    let (code, message) = match outcome {
        Ok(Ok(mut bytes)) => {
            if env.exception_check().unwrap_or(false) {
                bytes.zeroize();
                return std::ptr::null_mut();
            }
            let res = match env.byte_array_from_slice(&bytes) {
                Ok(a) => {
                    bytes.zeroize();
                    return a.into_raw();
                }
                Err(_) => ("E-3009", "jni allocation failed"),
            };
            bytes.zeroize();
            res
        }
        Ok(Err((code, message))) => (code, message),
        Err(_) => ("E-3009", "native bridge panic caught"),
    };
    let mut text = format!("ERR|{}|{}", code, message).into_bytes();
    let arr = env
        .byte_array_from_slice(&text)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut());
    text.zeroize();
    arr
}

#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeCore_hello(
    mut env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    panic_guard(&mut env, || Ok(svaka_core::hello().into_bytes()))
}

#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeCore_abiVersion(
    _env: JNIEnv,
    _class: JClass,
) -> i32 {
    svaka_core::ABI_VERSION as i32
}

#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeCore_selfTest(
    mut env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    panic_guard(&mut env, || match svaka_core::self_test() {
        Ok(v) => Ok(v.to_vec()),
        Err(_) => Err(("E-3009", "self test failed")),
    })
}

/// Region-copy helper: never pins input arrays. Re-checks length in Rust.
pub(crate) fn copy_byte_array(
    env: &mut JNIEnv,
    arr: &JByteArray,
    max_len: usize,
) -> Result<Vec<u8>, &'static str> {
    if arr.as_raw().is_null() {
        return Err("null byte array");
    }
    let len = env.get_array_length(arr).map_err(|_| "array length")?;
    if len < 0 || (len as usize) > max_len {
        return Err("byte array exceeds limit");
    }
    let mut out = vec![0i8; len as usize];
    env.get_byte_array_region(arr, 0, &mut out)
        .map_err(|_| "byte array copy")?;
    // SAFETY: i8 and u8 have identical size/alignment; bytes are copied out and owned.
    let result =
        unsafe { std::slice::from_raw_parts(out.as_ptr() as *const u8, out.len()) }.to_vec();
    out.zeroize();
    Ok(result)
}
