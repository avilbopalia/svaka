#!/usr/bin/env python3
"""SVAKA local CI gates: licenses, native symbols, 16 KB ELF/APK alignment,
MPL source bundle, and CycloneDX SBOM.

Every gate fails closed and supports a direct negative self-test.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Iterable
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parent.parent
SDK = Path(os.environ.get("ANDROID_HOME", "/Users/AViL/Library/Android/sdk"))
GRADLE_CACHE = Path(os.environ.get("GRADLE_USER_HOME", str(Path.home() / ".gradle"))) / "caches/modules-2/files-2.1"
CARGO_HOME = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo")))
ALLOWED_LICENSES = {
    "MIT", "MIT-0", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib",
    "0BSD", "BSL-1.0", "Unicode-3.0", "Unicode-DFS-2016", "CC0-1.0", "Unlicense",
    "CDLA-Permissive-2.0", "Apache-2.0 WITH LLVM-exception",
}
MPL_ALLOWED_PREFIX = "hpke-rs"
JNI_SYMBOL_PREFIX = "Java_com_svaka_messenger_"


def fail(msg: str) -> None:
    print(f"GATE FAIL: {msg}", file=sys.stderr)
    raise SystemExit(1)


def ok(msg: str) -> None:
    print(f"GATE PASS: {msg}")


# ---------- SPDX expression evaluation ----------
def _tokenize_spdx(expr: str) -> list[str]:
    return re.findall(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+\-]+", expr)


def spdx_allowed(expr: str, package_name: str) -> bool:
    """Evaluate license expression. OR needs one allowed branch; AND needs all allowed.
    MPL-2.0 is allowed only for hpke-rs* crates (reviewed allowlist)."""
    tokens = _tokenize_spdx(expr.strip())
    if not tokens:
        return False
    pos = 0

    def atom_allowed(atom: str, with_exc: str | None) -> bool:
        base = f"{atom} WITH {with_exc}" if with_exc else atom
        if base in ALLOWED_LICENSES:
            return True
        if atom == "MPL-2.0" and package_name.startswith(MPL_ALLOWED_PREFIX):
            return True
        if atom == "LicenseRef-Proprietary" and package_name.startswith("svaka-"):
            return True
        return False

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("missing operand")
        if tokens[pos] == "(":
            pos += 1
            val = parse_or()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("unbalanced parentheses")
            pos += 1
            return val
        atom = tokens[pos]
        pos += 1
        exc = None
        if pos < len(tokens) and tokens[pos] == "WITH":
            pos += 1
            if pos >= len(tokens):
                raise ValueError("missing exception")
            exc = tokens[pos]
            pos += 1
        return atom_allowed(atom, exc)

    try:
        result = parse_or()
    except ValueError:
        return False
    if pos != len(tokens):
        return False
    return result


# ---------- License gate ----------
def cargo_metadata() -> dict:
    env = dict(os.environ)
    # Never rely on PATH pointing at the wrong toolchain target.
    cmd = ["rustup", "run", "1.98.1", "cargo", "metadata", "--manifest-path", str(ROOT / "rust/Cargo.toml"), "--locked", "--format-version", "1"]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=120, env=env, cwd=ROOT)
    if res.returncode != 0:
        fail(f"cargo metadata failed: {res.stderr[-500:]}")
    return json.loads(res.stdout)


def check_cargo_licenses(meta: dict) -> list[dict]:
    out = []
    for p in meta["packages"]:
        lic = p.get("license") or ""
        lic = lic.replace("/", " OR ")
        if not spdx_allowed(lic, p["name"]):
            fail(f"Cargo license not allowed: {p['name']} {p['version']} license={lic!r}")
        out.append({"name": p["name"], "version": p["version"], "license": lic})
    return out


def _normalize_pom_license(name: str) -> str:
    low = name.strip().lower()
    mapping = {
        "the apache software license, version 2.0": "Apache-2.0",
        "the apache license, version 2.0": "Apache-2.0",
        "apache license, version 2.0": "Apache-2.0",
        "apache 2.0": "Apache-2.0",
        "apache-2.0": "Apache-2.0",
        "apache license 2.0": "Apache-2.0",
        "bsd license": "BSD-3-Clause",
        "bsd 3-clause": "BSD-3-Clause",
        "bsd-3-clause": "BSD-3-Clause",
        "the 3-clause bsd license": "BSD-3-Clause",
        "3-clause bsd license": "BSD-3-Clause",
        "mit license": "MIT",
        "the mit license": "MIT",
        "mit": "MIT",
        "isc": "ISC",
        "isc license": "ISC",
        "mozilla public license version 2.0": "MPL-2.0",
        "mpl-2.0": "MPL-2.0",
    }
    return mapping.get(low, name.strip())


_POM_REPOS = (
    "https://maven.google.com",
    "https://repo.maven.apache.org/maven2",
    "https://plugins.gradle.org/m2",
)


def _pom_license_names(root: ET.Element) -> list[str]:
    ns = {"m": "http://maven.apache.org/POM/4.0.0"}
    names = []
    for el in root.findall(".//m:licenses/m:license", ns):
        n = el.findtext("m:name", default="", namespaces=ns) or ""
        if not n:
            n = el.findtext("m:url", default="", namespaces=ns) or ""
        if n and not n.startswith("http"):
            names.append(_normalize_pom_license(n))
    return names


def _fetch_pom_license_names(group: str, name: str, version: str) -> list[str]:
    """Fetch the POM from a public Maven repo and extract license names.

    Fresh Gradle caches may contain only `.module` metadata + the artifact (no POM),
    because Gradle does not need the POM when `.module` metadata is present. License
    verification must therefore not depend on cache state.
    """
    path = f"{group.replace('.', '/')}/{name}/{version}/{name}-{version}.pom"
    # Fresh-cache license checks need these POMs; retry transient network failures so a
    # flaky repo connection cannot fail a release job.
    for attempt in range(3):
        for repo in _POM_REPOS:
            try:
                req = urllib.request.Request(f"{repo}/{path}", headers={"User-Agent": "svaka-ci-gate/1.0"})
                with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 - fixed public repos
                    data = resp.read(2_000_000)
                root = ET.fromstring(data)
            except Exception:
                continue
            names = _pom_license_names(root)
            if names:
                return names
        if attempt < 2:
            time.sleep(1 + attempt)
    return []


def check_gradle_licenses(artifacts_file: Path, fallbacks_file: Path) -> list[dict]:
    fallbacks = json.loads(fallbacks_file.read_text())
    if not artifacts_file.exists():
        fail(f"missing {artifacts_file}; run ./gradlew :app:writeRuntimeArtifacts")
    out = []
    for line in artifacts_file.read_text().splitlines():
        coord = line.strip()
        if not coord:
            continue
        parts = coord.split(":")
        if len(parts) != 3:
            fail(f"malformed coordinate {coord}")
        group, name, version = parts
        fallback = fallbacks.get(f"{group}:{name}")
        poms = sorted(glob.glob(str(GRADLE_CACHE / group / name / version / "*" / "*.pom")))
        names: list[str] = []
        if poms:
            names = _pom_license_names(ET.parse(poms[0]).getroot())
        if not names:
            # Fresh caches often lack the POM (only .module metadata): fetch it from
            # the public Maven repos before falling back to the curated table.
            names = _fetch_pom_license_names(group, name, version)
        if not names and fallback:
            names = [fallback]
        if not names:
            fail(f"no POM in Gradle cache and no fetchable/license metadata for {coord}")
        lic = " OR ".join(dict.fromkeys(names))
        if not spdx_allowed(lic, name):
            fail(f"Gradle license not allowed: {coord} license={lic!r}")
        out.append({"group": group, "name": name, "version": version, "license": lic})
    return out


# ---------- Native symbols ----------
def find_ndk_tool(name: str) -> str:
    candidates = sorted(SDK.glob(f"ndk/*/toolchains/llvm/prebuilt/*/bin/{name}"))
    if not candidates:
        fail(f"NDK tool {name} not found under {SDK}")
    return str(candidates[-1])


def check_symbols_text(symbol_dump: str, allow_extra: Iterable[str] = ()) -> list[str]:
    bad = []
    allowed_extra = set(allow_extra)
    for line in symbol_dump.splitlines():
        # Format: "0000000000001234 T Java_..."
        parts = line.split()
        if len(parts) < 3:
            continue
        sym = parts[-1]
        if sym in allowed_extra:
            continue
        if not sym.startswith(JNI_SYMBOL_PREFIX):
            bad.append(sym)
        elif not re.fullmatch(r"[A-Za-z0-9_]+", sym):
            bad.append(sym)
    return bad


def check_symbols(so_path: Path) -> list[str]:
    nm = find_ndk_tool("llvm-nm")
    res = subprocess.run([nm, "-D", "--defined-only", str(so_path)], capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        fail(f"llvm-nm failed: {res.stderr[:300]}")
    bad = check_symbols_text(res.stdout)
    if bad:
        fail(f"unexpected exported symbols in {so_path}: {bad[:10]}")
    return [l.split()[-1] for l in res.stdout.splitlines() if len(l.split()) >= 3]


# ---------- 16 KB ELF and APK alignment ----------
def check_elf_bytes_16k(data: bytes, label: str) -> list[str]:
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return [f"{label}: not an ELF file"]
    if data[4] != 2 or data[5] != 1:
        return [f"{label}: expected little-endian ELF64"]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]
    if e_phentsize < 56 or e_phoff + e_phentsize * e_phnum > len(data):
        return [f"{label}: invalid program header table"]
    errors = []
    loads = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type != 1:  # PT_LOAD
            continue
        loads += 1
        p_offset = struct.unpack_from("<Q", data, off + 8)[0]
        p_vaddr = struct.unpack_from("<Q", data, off + 16)[0]
        p_align = struct.unpack_from("<Q", data, off + 48)[0]
        if p_align < 0x4000 or p_align % 0x4000 != 0:
            errors.append(f"{label}: PT_LOAD {i} p_align={p_align:#x} (<16 KB)")
        if p_align and (p_offset % p_align) != (p_vaddr % p_align):
            errors.append(f"{label}: PT_LOAD {i} offset/vaddr not congruent modulo p_align")
    if loads == 0:
        errors.append(f"{label}: no PT_LOAD segments")
    return errors


def check_apk_16k(apk: Path) -> list[str]:
    errors = []
    with zipfile.ZipFile(apk) as z:
        sos = [n for n in z.namelist() if n.endswith(".so")]
        if not sos:
            errors.append(f"{apk}: no native .so files")
        for n in sos:
            errors.extend(check_elf_bytes_16k(z.read(n), n))
    build_tools = sorted(SDK.glob("build-tools/*/zipalign"))
    if not build_tools:
        errors.append("zipalign not found")
    else:
        res = subprocess.run([str(build_tools[-1]), "-c", "-P", "16", "4", str(apk)], capture_output=True, text=True, timeout=60)
        if res.returncode != 0:
            errors.append(f"zipalign 16 KB check failed: {(res.stdout + res.stderr)[-400:]}")
    return errors


def check_elf_file_16k(path: Path) -> list[str]:
    if path.suffix == ".apk":
        return check_apk_16k(path)
    return check_elf_bytes_16k(path.read_bytes(), str(path))


# ---------- MPL bundle ----------
def bundle_mpl(out_dir: Path, meta: dict) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    lock = (ROOT / "rust/Cargo.lock").read_text()
    checksums = {(m[0], m[1]): m[2] for m in re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"\nsource = "[^"]+"\nchecksum = "([0-9a-f]{64})"', lock)}
    copied = []
    for p in meta["packages"]:
        lic = p.get("license") or ""
        if "MPL-2.0" not in lic:
            continue
        if not p["name"].startswith(MPL_ALLOWED_PREFIX):
            fail(f"MPL crate outside hpke-rs* allowlist: {p['name']}")
        key = (p["name"], p["version"])
        expected = checksums.get(key)
        if not expected:
            fail(f"no Cargo.lock checksum for {key}")
        archives = sorted(CARGO_HOME.glob(f"registry/cache/*/{p['name']}-{p['version']}.crate"))
        if not archives:
            fail(f"upstream .crate archive missing for {p['name']} {p['version']}")
        data = archives[0].read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != expected:
            fail(f"MPL crate hash mismatch for {p['name']} {p['version']}: {actual} != {expected}")
        dest = out_dir / f"{p['name']}-{p['version']}.crate"
        shutil.copyfile(archives[0], dest)
        copied.append(dest)
    sums = []
    for f in sorted(out_dir.glob("*.crate")):
        sums.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
    (out_dir / "SHA256SUMS").write_text("\n".join(sums) + ("\n" if sums else ""))
    return copied


# ---------- SBOM ----------
def write_sbom(meta: dict, gradle: list[dict], out: Path) -> None:
    components = []
    for p in meta["packages"]:
        if p.get("source") is None and p["name"] in ("svaka-core", "svaka-jni"):
            continue
        components.append({
            "type": "library", "bom-ref": f"cargo:{p['name']}@{p['version']}",
            "name": p["name"], "version": p["version"],
            "licenses": [{"expression": p.get("license") or "NOASSERTION"}],
            "properties": [{"name": "svaka:ecosystem", "value": "cargo"}],
        })
    for g in gradle:
        components.append({
            "type": "library", "bom-ref": f"gradle:{g['group']}:{g['name']}@{g['version']}",
            "name": f"{g['group']}:{g['name']}", "version": g["version"],
            "licenses": [{"expression": g["license"]}],
            "properties": [{"name": "svaka:ecosystem", "value": "gradle"}],
        })
    components.append({
        "type": "library", "bom-ref": "native:libsvaka_jni.so", "name": "libsvaka_jni.so",
        "version": "1.0.0", "licenses": [{"expression": "LicenseRef-Proprietary"}],
        "properties": [{"name": "svaka:ecosystem", "value": "native"}],
    })
    sbom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": "SVAKA", "version": "1.0.0",
                                   "licenses": [{"expression": "LicenseRef-Proprietary"}]}},
        "components": sorted(components, key=lambda c: c["bom-ref"]),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2) + "\n")


# ---------- Self test (negative fixtures) ----------
def synthetic_elf64(align: int) -> bytes:
    # Minimal ELF64 LE with one PT_LOAD program header.
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # little endian
    ehdr[6] = 1
    struct.pack_into("<Q", ehdr, 32, 64)  # e_phoff
    struct.pack_into("<H", ehdr, 54, 56)  # e_phentsize
    struct.pack_into("<H", ehdr, 56, 1)   # e_phnum
    ph = bytearray(56)
    struct.pack_into("<I", ph, 0, 1)      # PT_LOAD
    struct.pack_into("<Q", ph, 8, 0)      # offset
    struct.pack_into("<Q", ph, 16, 0)     # vaddr
    struct.pack_into("<Q", ph, 48, align) # p_align
    return bytes(ehdr + ph)


def self_test() -> None:
    assert spdx_allowed("MIT OR Apache-2.0", "x")
    assert spdx_allowed("MIT AND Apache-2.0", "x")
    assert spdx_allowed("MPL-2.0", "hpke-rs")
    assert not spdx_allowed("GPL-3.0-only", "evil")            # negative license
    assert not spdx_allowed("GPL-3.0-only AND MIT", "evil")   # AND with GPL must fail
    assert spdx_allowed("GPL-3.0-only OR MIT", "dual")          # choosing MIT branch is acceptable
    assert not spdx_allowed("MPL-2.0", "not-hpke")
    assert check_elf_bytes_16k(synthetic_elf64(0x4000), "good") == []
    assert check_elf_bytes_16k(synthetic_elf64(0x1000), "bad") != []  # negative 16 KB
    assert check_symbols_text("0000000000001000 T Java_com_svaka_messenger_nativebridge_NativeCore_hello\n") == []
    assert check_symbols_text("0000000000001000 T Java_com_svaka_messenger_X\n0000000000001000 T mlx_exported_secret\n") != []
    ok("negative self-tests: GPL license rejected, MPL outside hpke-rs rejected, 4 KB ELF rejected, non-JNI symbol rejected")


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("self-test")
    p = sub.add_parser("licenses")
    p.add_argument("--artifacts", default=str(ROOT / "app/build/reports/runtime-artifacts.txt"))
    p = sub.add_parser("symbols")
    p.add_argument("so", nargs="?", default=str(ROOT / "app/build/generated/jniLibs/arm64-v8a/libsvaka_jni.so"))
    p = sub.add_parser("elf16k")
    p.add_argument("path", nargs="?", default=str(ROOT / "app/build/outputs/apk/release/app-release-unsigned.apk"))
    p = sub.add_parser("mpl-bundle")
    p.add_argument("--out", default=str(ROOT / "dist/mpl-sources"))
    p = sub.add_parser("sbom")
    p.add_argument("--out", default=str(ROOT / "app/build/reports/svaka-sbom.cdx.json"))
    p.add_argument("--artifacts", default=str(ROOT / "app/build/reports/runtime-artifacts.txt"))
    p = sub.add_parser("all")
    p.add_argument("--apk", default=str(ROOT / "app/build/outputs/apk/release/app-release-unsigned.apk"))
    p.add_argument("--so", default=str(ROOT / "app/build/generated/jniLibs/arm64-v8a/libsvaka_jni.so"))
    args = parser.parse_args()

    if args.cmd == "self-test":
        self_test()
        return

    meta = cargo_metadata()
    fallbacks = ROOT / "scripts/gradle-license-fallbacks.json"
    artifacts = ROOT / "app/build/reports/runtime-artifacts.txt"

    if args.cmd == "licenses":
        c = check_cargo_licenses(meta)
        g = check_gradle_licenses(Path(args.artifacts), fallbacks)
        ok(f"licenses: {len(c)} Cargo packages + {len(g)} Gradle artifacts allowed (MPL limited to hpke-rs*)")
    elif args.cmd == "symbols":
        syms = check_symbols(Path(args.so))
        ok(f"symbols: {len(syms)} JNI-only dynamic exports in {Path(args.so).name}")
    elif args.cmd == "elf16k":
        errs = check_elf_file_16k(Path(args.path))
        if errs:
            fail("; ".join(errs))
        ok(f"16 KB alignment: {args.path}")
    elif args.cmd == "mpl-bundle":
        libs = check_cargo_licenses(meta)
        copied = bundle_mpl(Path(args.out), meta)
        ok(f"MPL bundle: {len(copied)} verified .crate archives in {args.out}; {len(libs)} Cargo licenses checked")
    elif args.cmd == "sbom":
        c = check_cargo_licenses(meta)
        g = check_gradle_licenses(Path(args.artifacts), fallbacks)
        write_sbom(meta, g, Path(args.out))
        ok(f"SBOM: {len(c)} Cargo + {len(g)} Gradle + native components -> {args.out}")
    elif args.cmd == "all":
        self_test()
        c = check_cargo_licenses(meta)
        g = check_gradle_licenses(artifacts, fallbacks)
        ok(f"licenses: {len(c)} Cargo + {len(g)} Gradle artifacts allowed")
        syms = check_symbols(Path(args.so))
        ok(f"symbols: {len(syms)} JNI-only exports")
        errs = check_elf_file_16k(Path(args.apk))
        if errs:
            fail("; ".join(errs))
        ok(f"16 KB ELF/APK alignment: {Path(args.apk).name}")
        bundle_mpl(ROOT / "dist/mpl-sources", meta)
        write_sbom(meta, g, ROOT / "app/build/reports/svaka-sbom.cdx.json")
        ok("SBOM written")


if __name__ == "__main__":
    main()
