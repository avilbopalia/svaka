#![no_main]
use libfuzzer_sys::fuzz_target;
fuzz_target!(|data: &[u8]| {
    // Core parser entry points are exercised here as they are added.
    let _ = svaka_core::hello();
    let _ = data.len();
});
