#!/usr/bin/env python3
"""Fail-closed verification of the signed release APK before it is published.

Checks (all fatal on mismatch):
  * apksigner verifies the APK and the signer certificate SHA-256 matches the pinned
    release certificate (so a wrong/rotated key can never be published silently);
  * package name, versionName (matches the release tag) and versionCode are expected;
  * release is not debuggable and ships only the arm64-v8a ABI;
  * native JNI library and generated third-party notices are packaged;
  * no attestation test fixtures leaked into the APK;
  * APK size is within the 60 MB release budget.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import zipfile
from pathlib import Path

ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PACKAGE = "com.svaka.messenger"
MAX_APK_BYTES = 60 * 1024 * 1024
REQUIRED_ABIS = ["arm64-v8a"]


def fail(msg: str) -> None:
    print(f"VERIFY FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def find_build_tools(sdk: Path) -> Path:
    candidates = [
        p
        for p in (sdk / "build-tools").glob("*")
        if (p / "apksigner").is_file() and (p / "aapt2").is_file()
    ]
    if not candidates:
        fail(f"no build-tools with apksigner and aapt2 found under {sdk / 'build-tools'}")
    return sorted(candidates, key=lambda p: [int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", p.name)])[-1]


def clean_output(text: str) -> str:
    text = ANSI_ESCAPE.sub("", text)
    return text.replace("\r\n", "\n").replace("\r", "\n")


def run_tool(cmd: list[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    out = clean_output(f"{res.stdout}\n{res.stderr}")
    if res.returncode != 0:
        fail(f"{Path(cmd[0]).name} exited {res.returncode}: {out.strip()[-1200:]}")
    return out


def verify_signature(apksigner: Path, apk: Path, expected_sha256: str) -> str:
    out = run_tool([str(apksigner), "verify", "--verbose", "--print-certs", str(apk)])
    if not re.search(r"^\s*Verifies\s*$", out, re.M):
        fail(f"apksigner did not report Verifies; output:\n{out[-1200:]}")
    if not re.search(r"Verified using v2 scheme \(APK Signature Scheme v2\):\s*true\b", out):
        fail(f"APK Signature Scheme v2 verification did not pass; output:\n{out[-1200:]}")
    signers = re.search(r"Number of signers:\s*(\d+)", out)
    if not signers or signers.group(1) != "1":
        fail(f"expected exactly one signer, got {signers.group(1) if signers else 'unknown'}; output:\n{out[-1200:]}")
    # Newer build-tools label signers by scheme ("V2 Signer: certificate SHA-256 digest: ...")
    # when the APK has no v1 signature; older ones use "Signer #1 certificate SHA-256 digest: ...".
    # Collect every certificate digest line and require a single unique signer identity.
    digests = {
        m.lower()
        for m in re.findall(r"certificate SHA-256 digest:\s*([0-9a-fA-F]{64})", out)
    }
    if len(digests) != 1:
        fail(f"expected exactly one signer certificate digest, found {len(digests)}; output:\n{out[-1200:]}")
    actual = next(iter(digests))
    if actual != expected_sha256.lower():
        fail(f"signer certificate SHA-256 mismatch: got {actual}, expected {expected_sha256.lower()}")
    dn = re.search(r"certificate DN:\s*(.+)", out)
    return f"signer={dn.group(1).strip() if dn else 'unknown'} cert_sha256={actual}"


def verify_badging(aapt2: Path, apk: Path, tag: str, version_code: str) -> str:
    out = run_tool([str(aapt2), "dump", "badging", str(apk)])
    lines = out.splitlines()
    pkg_line = next((l for l in lines if l.startswith("package:")), None)
    if pkg_line is None:
        fail("aapt2 badging did not include a package line")
    name_m = re.search(r"name='([^']+)'", pkg_line)
    code_m = re.search(r"versionCode='(\d+)'", pkg_line)
    vname_m = re.search(r"versionName='([^']*)'", pkg_line)
    if not name_m or name_m.group(1) != PACKAGE:
        fail(f"package mismatch: {pkg_line}")
    expected_name = tag[1:] if tag.startswith("v") else tag
    if not vname_m or vname_m.group(1) != expected_name:
        fail(f"versionName mismatch: got {vname_m.group(1) if vname_m else None}, expected {expected_name}")
    if not code_m or code_m.group(1) != str(version_code):
        fail(f"versionCode mismatch: got {code_m.group(1) if code_m else None}, expected {version_code}")
    if any(l.startswith("application-debuggable") for l in lines):
        fail("release APK is marked debuggable")
    native_line = next((l for l in lines if l.startswith("native-code:")), None)
    if native_line is None:
        fail("APK contains no native-code entry")
    abis = re.findall(r"'([^']+)'", native_line)
    if abis != REQUIRED_ABIS:
        fail(f"unexpected native ABIs packaged: {abis} (expected {REQUIRED_ABIS})")
    return f"package={PACKAGE} versionName={expected_name} versionCode={code_m.group(1)} abis={','.join(abis)}"


def verify_zip(apk: Path) -> str:
    size = apk.stat().st_size
    if size > MAX_APK_BYTES:
        fail(f"APK exceeds 60 MB budget: {size} bytes")
    with zipfile.ZipFile(apk) as zf:
        corrupt = zf.testzip()
        if corrupt is not None:
            fail(f"corrupt ZIP entry: {corrupt}")
        names = zf.namelist()
        notices = next((n for n in names if n == "assets/legal/THIRD_PARTY_NOTICES.md"), None)
        if notices is None or zf.getinfo(notices).file_size == 0:
            fail("assets/legal/THIRD_PARTY_NOTICES.md missing or empty")
        jni = "lib/arm64-v8a/libsvaka_jni.so"
        if jni not in names or zf.getinfo(jni).file_size == 0:
            fail(f"{jni} missing or empty")
        unexpected_libs = [n for n in names if n.startswith("lib/") and not n.startswith("lib/arm64-v8a/")]
        if unexpected_libs:
            fail(f"unexpected ABI libraries packaged: {unexpected_libs[:5]}")
        leaked = [
            n
            for n in names
            if "test/resources/attestation" in n or n.endswith("leaf_tee.der") or "leaf_software" in n
        ]
        if leaked:
            fail(f"test fixtures leaked into APK: {leaked[:5]}")
    return f"size={size} bytes ({size / (1024 * 1024):.2f} MiB)"


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify the signed SVAKA release APK before publishing.")
    parser.add_argument("--apk", required=True, type=Path)
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v1.0.5")
    parser.add_argument("--version-code", required=True)
    parser.add_argument("--cert-sha256", required=True, help="Pinned release certificate SHA-256 (hex)")
    parser.add_argument("--sdk", default=None, help="Android SDK root (defaults to ANDROID_HOME)")
    args = parser.parse_args()

    apk: Path = args.apk
    if not apk.is_file() or apk.stat().st_size == 0:
        fail(f"APK not found or empty: {apk}")
    sdk = Path(args.sdk or __import__("os").environ.get("ANDROID_HOME") or __import__("os").environ.get("ANDROID_SDK_ROOT") or "")
    if not sdk.is_dir():
        fail(f"Android SDK directory not found: {sdk}")
    build_tools = find_build_tools(sdk)

    sig = verify_signature(build_tools / "apksigner", apk, args.cert_sha256)
    pkg = verify_badging(build_tools / "aapt2", apk, args.tag, args.version_code)
    z = verify_zip(apk)
    print(f"VERIFY PASS: {apk.name}: {sig}; {pkg}; {z}")


if __name__ == "__main__":
    main()
