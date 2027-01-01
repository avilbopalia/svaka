#!/usr/bin/env bash
# Builds svaka-jni for Android ABIs without relying on cargo-ndk.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CARGO_BIN="$(rustup which cargo --toolchain 1.98.1)"
export RUSTC="$(rustup which rustc --toolchain 1.98.1)"
NDK="${ANDROID_NDK_HOME:-/Users/AViL/Library/Android/sdk/ndk/28.2.13676358}"
case "$(uname -s)" in
  Darwin) HOST_TAG="darwin-x86_64" ;;
  Linux) HOST_TAG="linux-x86_64" ;;
  *) echo "Unsupported host OS: $(uname -s)" >&2; exit 2 ;;
esac
TOOLCHAIN="$NDK/toolchains/llvm/prebuilt/$HOST_TAG/bin"
OUT="$ROOT/app/build/generated/jniLibs"
mkdir -p "$OUT"
build_abi() {
  local abi="$1" target="$2" cc_prefix="$3" clang_triple="$4"
  local dir="$OUT/$abi"
  mkdir -p "$dir"
  local linker="$TOOLCHAIN/${clang_triple}${API_LEVEL:-29}-clang"
  local cc="$linker"
  local ar="$TOOLCHAIN/llvm-ar"
  local upper
  upper="$(echo "$target" | tr '[:lower:]-' '[:upper:]_')"
  env \
    "CARGO_TARGET_${upper}_LINKER=$linker" \
    "CC_${target//-/_}=$cc" \
    "AR_${target//-/_}=$ar" \
    "CARGO_TARGET_${upper}_RUSTFLAGS=-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384" \
    "$CARGO_BIN" build --locked --manifest-path "$ROOT/rust/Cargo.toml" -p svaka-jni --target "$target" --release
  cp "$ROOT/rust/target/$target/release/libsvaka_jni.so" "$dir/libsvaka_jni.so"
  echo "Built $dir/libsvaka_jni.so"
}
for arg in "$@"; do
  case "$arg" in
    arm64-v8a) build_abi arm64-v8a aarch64-linux-android aarch64 aarch64-linux-android ;;
    x86_64) build_abi x86_64 x86_64-linux-android x86_64 x86_64-linux-android ;;
    *) echo "Unknown ABI: $arg" >&2; exit 2 ;;
  esac
done
