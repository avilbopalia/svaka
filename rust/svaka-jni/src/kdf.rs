//! Argon2id KDF JNI dispatcher. Single packed-byte entry point; password bytes are copied,
//! passed to `svaka-core` and zeroized in this module before return.

use jni::objects::{JByteArray, JClass};
use jni::sys::jbyteArray;
use jni::JNIEnv;
use svaka_core::kdf::{derive_argon2id, Argon2Params};
use svaka_core::CoreError;
use zeroize::Zeroizing;

const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_PASSWORD_BYTES: usize = 4096;

fn fail(code: u16, msg: &str) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(7 + msg.len()));
    out.push(1u8);
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(&(msg.len() as u32).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out
}

fn take<'a>(buf: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], &'static str> {
    let end = pos.checked_add(n).ok_or("length overflow")?;
    if end > buf.len() {
        return Err("truncated request");
    }
    let s = &buf[*pos..end];
    *pos = end;
    Ok(s)
}

fn u32_be(buf: &[u8], pos: &mut usize) -> Result<u32, &'static str> {
    let bytes: [u8; 4] = take(buf, pos, 4)?
        .try_into()
        .map_err(|_| "truncated request")?;
    Ok(u32::from_be_bytes(bytes))
}

fn dispatch(req: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut pos = 0usize;
    let version = match take(req, &mut pos, 1) {
        Ok(b) => b[0],
        Err(e) => return fail(4001, e),
    };
    if version != 1 {
        return fail(4001, "unsupported kdf request version");
    }
    let memory_kib = match u32_be(req, &mut pos) {
        Ok(v) => v,
        Err(e) => return fail(4001, e),
    };
    let iterations = match u32_be(req, &mut pos) {
        Ok(v) => v,
        Err(e) => return fail(4001, e),
    };
    let parallelism = match u32_be(req, &mut pos) {
        Ok(v) => v,
        Err(e) => return fail(4001, e),
    };
    let out_len = match u32_be(req, &mut pos) {
        Ok(v) => v as usize,
        Err(e) => return fail(4001, e),
    };
    let salt_len = match u32_be(req, &mut pos) {
        Ok(v) => v as usize,
        Err(e) => return fail(4001, e),
    };
    if salt_len > 64 {
        return fail(4001, "salt exceeds cap");
    }
    let salt = match take(req, &mut pos, salt_len) {
        Ok(v) => v,
        Err(e) => return fail(4001, e),
    };
    let pwd_len = match u32_be(req, &mut pos) {
        Ok(v) => v as usize,
        Err(e) => return fail(4001, e),
    };
    if pwd_len == 0 || pwd_len > MAX_PASSWORD_BYTES {
        return fail(4001, "password length out of bounds");
    }
    let password = match take(req, &mut pos, pwd_len) {
        Ok(v) => Zeroizing::new(v.to_vec()),
        Err(e) => return fail(4001, e),
    };
    if pos != req.len() {
        return fail(4001, "trailing request bytes");
    }
    let params = match Argon2Params::new(memory_kib, iterations, parallelism) {
        Ok(p) => p,
        Err(CoreError::InvalidInput(m)) => return fail(4002, m),
        Err(_) => return fail(3009, "internal error"),
    };
    let result = derive_argon2id(&password, salt, params, out_len);
    drop(password);
    match result {
        Ok(out) => {
            let mut resp = Zeroizing::new(Vec::with_capacity(out.len() + 1));
            resp.push(0u8);
            resp.extend_from_slice(&out);
            resp
        }
        Err(CoreError::InvalidInput(m)) => fail(4001, m),
        Err(_) => fail(3009, "argon2 derivation failed"),
    }
}

#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeKdfJni_invoke(
    mut env: JNIEnv,
    _class: JClass,
    args: JByteArray,
) -> jbyteArray {
    let request = match crate::copy_byte_array(&mut env, &args, MAX_REQUEST_BYTES) {
        Ok(v) => Zeroizing::new(v),
        Err(_) => {
            let out = fail(4001, "request copy failed");
            if env.exception_check().unwrap_or(false) {
                return std::ptr::null_mut();
            }
            return env
                .byte_array_from_slice(&out)
                .map(|a| a.into_raw())
                .unwrap_or(std::ptr::null_mut());
        }
    };
    let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dispatch(&request)))
        .unwrap_or_else(|_| fail(3009, "native kdf panic caught"));
    drop(request);
    if env.exception_check().unwrap_or(false) {
        return std::ptr::null_mut();
    }
    match env.byte_array_from_slice(&out) {
        Ok(a) => a.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}
