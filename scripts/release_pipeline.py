#!/usr/bin/env python3
"""SVAKA local release pipeline — productmap.md Section 10.1 Stages R1–R7.

Runs every stage through explicit bounded subprocess timeouts. Never pushes artifacts
anywhere. R6 signs ONLY when maintainer signing env vars are provided; otherwise the
pipeline reports unsigned local verification output explicitly (never silently calls
an unsigned APK signed).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GRADLE_RUN = Path("/Users/AViL/.agents/skills/gradle-run/scripts/gradle_run.py")
WORKFLOW_ID = "0de36680ceffbfaa6f07d464d8419c37"


def run(cmd: list[str], timeout: int = 600, env: dict | None = None, input_text: str | None = None) -> str:
    print("+", " ".join(cmd), flush=True)
    res = subprocess.run(cmd, cwd=ROOT, env=env, input=input_text, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        sys.stderr.write(res.stdout[-3000:] + "\n" + res.stderr[-3000:] + "\n")
        raise SystemExit(f"stage command failed ({res.returncode}): {cmd[0]}")
    return res.stdout


def gradle(tasks: list[str], skip_rust: bool) -> None:
    args = ["./gradlew", *tasks, "--console=plain"]
    if skip_rust:
        args.append("-PskipRust=true")
    if GRADLE_RUN.exists():
        run(["python3", str(GRADLE_RUN), "run", "--scope", "targeted", "--workflow", WORKFLOW_ID,
             "--question", "Release pipeline gradle stage", "--", *args], timeout=900)
    else:
        run(args, timeout=900)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _is_jdk17_executable(java_bin: Path) -> bool:
    if not java_bin.exists():
        return False
    res = subprocess.run([str(java_bin), "-version"], capture_output=True, text=True, timeout=15)
    out = f"{res.stdout}\n{res.stderr}"
    return bool(re.search(r'(?:version\s+"|openjdk\s+|java\s+)17(?:\.|"|\s|$)', out))


def _verify_jdk17() -> Path:
    candidates: list[Path] = []
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidates.append(Path(java_home) / "bin" / "java")
    path_java = shutil.which("java")
    if path_java:
        candidates.append(Path(path_java))
    candidates.extend([
        Path("/opt/homebrew/opt/openjdk@17/bin/java"),
        Path("/usr/local/opt/openjdk@17/bin/java"),
    ])
    seen: set[Path] = set()
    for candidate in candidates:
        if candidate in seen:
            continue
        seen.add(candidate)
        if _is_jdk17_executable(candidate):
            return candidate
    raise AssertionError("JDK 17 not found via JAVA_HOME, PATH, or Homebrew fallback")


def r1(toolchain_skip: bool) -> None:
    _verify_jdk17()
    assert (ROOT / "gradle/libs.versions.toml").exists()
    assert (ROOT / "Cargo.lock").exists() or (ROOT / "rust/Cargo.lock").exists()
    toolchain = (ROOT / "rust-toolchain.toml").read_text()
    assert "1.98.1" in toolchain, "rust-toolchain.toml pin changed without review"
    if not toolchain_skip:
        out = run(["cargo", "--version"], timeout=30, env={**os.environ, "RUSTUP_TOOLCHAIN": "1.98.1"})
        assert "1.98.1" in out, f"unexpected cargo version: {out.strip()}"
    print("R1 PASS: toolchain pins verified")


def r2(skip_rust: bool) -> None:
    gradle([":app:writeRuntimeArtifacts"], skip_rust=True)
    run(["python3", "scripts/ci_gates.py", "licenses"])
    run(["python3", "scripts/ci_gates.py", "mpl-bundle"])
    run(["python3", "scripts/ci_gates.py", "sbom"])
    run(["python3", "scripts/gen_notices.py"])
    print("R2 PASS: license, MPL source bundle, SBOM, notices gates")


def r3(skip_rust: bool) -> None:
    run(["python3", "scripts/ci_gates.py", "self-test"])
    gradle([":app:ktlintCheck", ":app:detekt", ":app:testDebugUnitTest"], skip_rust=True)
    if not skip_rust:
        run(["cargo", "clippy", "--manifest-path", "rust/Cargo.toml", "--workspace", "--all-targets",
             "--locked", "--", "-D", "warnings"], env={**os.environ, "RUSTUP_TOOLCHAIN": "1.98.1"})
    print("R3 PASS: quality, static analysis, unit tests, gate self-tests")


def r4(skip_rust: bool) -> None:
    gradle([":app:assembleRelease"], skip_rust=skip_rust)
    print("R4 PASS: release compilation")


def find_apks() -> list[Path]:
    apks = sorted((ROOT / "app/build/outputs/apk/release").glob("*.apk"))
    if not apks:
        raise SystemExit("no release APKs produced")
    return apks


def r5(skip_rust: bool) -> None:
    so = ROOT / "app/build/generated/jniLibs/arm64-v8a/libsvaka_jni.so"
    run(["python3", "scripts/ci_gates.py", "symbols", str(so)])
    for apk in find_apks():
        run(["python3", "scripts/ci_gates.py", "elf16k", str(apk)])
        with zipfile.ZipFile(apk) as zf:
            names = zf.namelist()
            # Test attestation roots/fixtures must never be packaged into production APK.
            leaked = [n for n in names if "test/resources/attestation" in n or "leaf_tee.der" in n or "leaf_software" in n]
            assert not leaked, f"test fixture leaked into APK: {leaked}"
            assert "THIRD_PARTY_NOTICES.md" in names or "legal/THIRD_PARTY_NOTICES.md" in names or any(
                n.endswith("THIRD_PARTY_NOTICES.md") for n in names
            ), "THIRD_PARTY_NOTICES.md missing from APK"
            # NFR-STOR-03: arm64-v8a release APK <= 60 MB budget; NFR-STOR-02: only arm64-v8a ABI libs.
            assert apk.stat().st_size <= 60 * 1024 * 1024, f"APK exceeds 60 MB budget: {apk.stat().st_size}"
            sos = [n for n in names if n.endswith(".so")]
            assert all(n.startswith("lib/arm64-v8a/") for n in sos), f"unexpected ABI libraries packaged: {sos}"
    print("R5 PASS: symbols, 16 KB ELF alignment, fixture isolation, notices packaging")


def r6(skip_rust: bool, unsigned_out: Path) -> None:
    ks = os.environ.get("SVAKA_KEYSTORE")
    alias = os.environ.get("SVAKA_KEY_ALIAS")
    store_pw = os.environ.get("SVAKA_KEYSTORE_PASSWORD")
    key_pw = os.environ.get("SVAKA_KEY_PASSWORD") or store_pw or ""
    unsigned_out.mkdir(parents=True, exist_ok=True)
    for apk in find_apks():
        target = unsigned_out / apk.name
        target.write_bytes(apk.read_bytes())
        if ks and alias and store_pw:
            sdk = Path(
                os.environ.get("ANDROID_HOME")
                or os.environ.get("ANDROID_SDK_ROOT")
                or "/Users/AViL/Library/Android/sdk"
            )
            apksigners = sorted((sdk / "build-tools").glob("*/apksigner"))
            if not apksigners:
                raise SystemExit(f"apksigner not found under {sdk / 'build-tools'}")
            apksigner = apksigners[-1]
            run(
                [
                    str(apksigner),
                    "sign",
                    "--ks",
                    ks,
                    "--ks-key-alias",
                    alias,
                    "--ks-pass",
                    "env:SVAKA_KEYSTORE_PASSWORD",
                    "--key-pass",
                    "stdin",
                    str(target),
                ],
                env={**os.environ, "SVAKA_KEYSTORE_PASSWORD": store_pw},
                input_text=f"{key_pw}\n",
                timeout=120,
            )
            run([str(apksigner), "verify", "--verbose", str(target)], timeout=60)
            print(f"R6: signed {target.name}")
        else:
            print(f"R6: UNSIGNED local verification copy {target.name} (maintainer key not supplied)")


def r7(skip_rust: bool, work_dir: Path) -> None:
    before = {p.name: sha256(p) for p in find_apks()}
    gradle([":app:assembleRelease"], skip_rust=skip_rust)
    after = {p.name: sha256(p) for p in find_apks()}
    if before != after:
        raise SystemExit(f"reproducibility mismatch: {before} != {after}")
    sums = work_dir / "SHA256SUMS"
    sums.write_text("".join(f"{h}  {name}\n" for name, h in sorted(after.items())))
    print(f"R7 PASS: reproducible release hashes recorded in {sums}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-rust", action="store_true", help="use prebuilt app/build/generated/jniLibs")
    ap.add_argument("--skip-r1-toolchain", action="store_true")
    ap.add_argument("--through", type=int, default=5, choices=range(1, 8), help="last stage to run (1..7)")
    ap.add_argument("--repro-check", action="store_true", help="also run R7 reproducibility rebuild")
    ap.add_argument("--out", default=str(ROOT / "dist/local-release"))
    args = ap.parse_args()
    out = Path(args.out)
    if args.through >= 1:
        r1(args.skip_r1_toolchain or args.skip_rust)
    if args.through >= 2:
        r2(args.skip_rust)
    if args.through >= 3:
        r3(args.skip_rust)
    if args.through >= 4:
        r4(args.skip_rust)
    if args.through >= 5:
        r5(args.skip_rust)
    if args.through >= 6:
        r6(args.skip_rust, out)
    if args.through >= 7 or args.repro_check:
        r7(args.skip_rust, out)


if __name__ == "__main__":
    main()
