use jni::sys::jbyteArray;
use jni::JNIEnv;
use zeroize::Zeroize;

/// Structured error envelope: `ERR|<code>|<message>` UTF-8 bytes, never secret-bearing.
pub fn err_envelope_env(env: &mut JNIEnv, code: &str, message: &str) -> jbyteArray {
    let mut text = format!("ERR|{}|{}", code, message).into_bytes();
    let out = env
        .byte_array_from_slice(&text)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut());
    text.zeroize();
    out
}
