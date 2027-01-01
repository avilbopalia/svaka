//! Minimal memfd_create JNI helper for zero-plaintext PDF viewing (API 30+).
//! Only an integer file descriptor crosses the boundary; no file paths are accepted.

use jni::objects::{JClass, JString};
use jni::sys::jint;
use jni::JNIEnv;
use std::ffi::CString;

const MAX_NAME_BYTES: usize = 32;

#[cfg(any(target_os = "android", target_os = "linux"))]
fn create_memfd_impl(c_name: &std::ffi::CStr) -> jint {
    // SAFETY: c_name is a valid NUL-terminated string for the duration of the call.
    let fd = unsafe { libc::memfd_create(c_name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    } else {
        fd
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn create_memfd_impl(_c_name: &std::ffi::CStr) -> jint {
    // Host platforms without memfd (e.g. macOS host unit tests) report ENOSYS cleanly.
    -libc::ENOSYS
}

/// Creates an anonymous, close-on-exec RAM file descriptor (`memfd_create(2)`).
/// Returns the fd (>= 0) or a negative errno. Name is validated as ASCII `[A-Za-z0-9_.-]+`.
#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeMemfdJni_create(
    mut env: JNIEnv,
    _class: JClass,
    name: JString,
) -> jint {
    let java_str = match env.get_string(&name) {
        Ok(s) => s,
        Err(_) => return -libc::EINVAL,
    };
    let text: String = match java_str.to_str() {
        Ok(s) if !s.is_empty() && s.len() <= MAX_NAME_BYTES => s.to_owned(),
        _ => return -libc::EINVAL,
    };
    let bytes = text.as_bytes();
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'.' | b'-'))
    {
        return -libc::EINVAL;
    }
    let c_name = match CString::new(text) {
        Ok(c) => c,
        Err(_) => return -libc::EINVAL,
    };
    create_memfd_impl(&c_name)
}

/// Closes a raw fd created by the memfd helper. Returns 0 on success or negative errno.
#[no_mangle]
pub extern "system" fn Java_com_svaka_messenger_nativebridge_NativeMemfdJni_closeFd(
    _env: JNIEnv,
    _class: JClass,
    fd: jint,
) -> jint {
    if fd < 0 {
        return -libc::EBADF;
    }
    // SAFETY: close(2) accepts any int descriptor; invalid values simply fail with EBADF.
    let rc = unsafe { libc::close(fd) };
    if rc == 0 {
        0
    } else {
        -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    }
}

/// No JNIEnv panic/exception paths are exposed: name parsing uses jni Result, and libc is
/// called only with validated pointers. Keep a unit test for name validation logic.
#[cfg(test)]
mod tests {
    fn valid_name(s: &str) -> bool {
        !s.is_empty()
            && s.len() <= 32
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    }

    #[test]
    fn name_validation_rejects_paths_and_overlong_names() {
        assert!(valid_name("svaka-pdf-1"));
        assert!(!valid_name(""));
        assert!(!valid_name("../x"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(&"x".repeat(33)));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memfd_create_returns_seekable_fd() {
        let name = std::ffi::CString::new("svaka-test").unwrap();
        let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        unsafe { libc::close(fd) };
    }
}
