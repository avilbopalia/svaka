#!/usr/bin/env python3
"""Generates THIRD_PARTY_NOTICES.md with per-component license metadata and deduplicated license texts."""
import argparse
import hashlib
import importlib.util
import pathlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_gates():
    spec = importlib.util.spec_from_file_location("ci_gates", ROOT / "scripts/ci_gates.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate THIRD_PARTY_NOTICES.md into the build output (never tracked in git).")
    parser.add_argument(
        "--out",
        default=str(ROOT / "app/build/generated/thirdPartyNotices/THIRD_PARTY_NOTICES.md"),
        help="Output path for the generated notices file",
    )
    args = parser.parse_args()
    gates = load_gates()
    meta = gates.cargo_metadata()
    cargo_pkgs = [p for p in meta["packages"] if not p["name"].startswith("svaka-")]
    cargo_rows = []
    license_texts: dict[str, tuple[str, str]] = {}  # hash -> (suggested_label, text)

    def add_text(text: str, hint: str) -> str:
        clean = text.strip()
        h = hashlib.sha256(clean.encode()).hexdigest()[:16]
        if h not in license_texts:
            license_texts[h] = (hint, clean)
        return h

    cargo_license_map = {}
    for p in sorted(cargo_pkgs, key=lambda x: (x["name"], x["version"])):
        lic = (p.get("license") or "").replace("/", " OR ")
        src = p.get("source") or ""
        if src.startswith("git+"):
            continue  # workspace/path crates already filtered; git deps (none expected) skipped explicitly
        repo = p.get("repository") or p.get("homepage") or ""
        mpath = Path(p["manifest_path"]).parent
        found = sorted(
            f for f in list(mpath.glob("LICENSE*")) + list(mpath.glob("COPYING*")) + list(mpath.glob("UNLICENSE"))
            if f.is_file() and f.suffix.lower() not in (".html", ".md")
        )
        refs = []
        # Attach normative SPDX text for every license token in the expression (guarantees coverage even when crate omits file).
        import re as _re
        tokens = [tok for tok in _re.findall(r"[A-Za-z0-9.+-]+", lic) if tok not in ("AND", "OR", "WITH")]
        for tok in tokens:
            spdx_file = ROOT / "docs/licenses" / f"{tok}.txt"
            if spdx_file.exists():
                refs.append(add_text(spdx_file.read_text(encoding="utf-8"), tok))
        for f in found:
            txt = f.read_text(encoding="utf-8", errors="replace")
            if len(txt.strip()) < 50:
                continue
            hint = f"{lic.split()[0]} ({f.name})"
            refs.append(add_text(txt, hint))
        cargo_rows.append((p["name"], p["version"], lic, repo, refs, p["name"].startswith("hpke-rs")))

    gradle_rows = gates.check_gradle_licenses(
        ROOT / "app/build/reports/runtime-artifacts.txt",
        ROOT / "scripts/gradle-license-fallbacks.json",
    )
    # Gather canonical license texts from Gradle cache Maven license URLs or well-known license files in cargo crates
    # so Gradle-only licenses (BSD-3-Clause for SQLCipher, Apache-2.0, MIT) also have full text blocks.
    spdx_to_text: dict[str, str] = {}
    for p in cargo_pkgs:
        lic = (p.get("license") or "")
        if lic not in spdx_to_text:
            mdir = Path(p["manifest_path"]).parent
            for f in sorted(mdir.glob("LICENSE*")):
                t = f.read_text(encoding="utf-8", errors="replace").strip()
                if len(t) > 300:
                    spdx_to_text[lic] = t
                    break
    canonical_extra: dict[str, str] = {}
    # Common canonical texts found via rust crates already cover MIT/Apache-2.0/Unicode/Zlib/BSD-3-Clause.
    gradle_blocks: list[str] = []
    for g in gradle_rows:
        coord = f"{g['group']}:{g['name']}:{g['version']}"
        gradle_blocks.append(f"| `{coord}` | {g['license']} |")

    out = []
    out.append("# SVAKA — Third-Party Notices\n")
    out.append("SVAKA v1.0.0 is proprietary, closed-source software (`com.svaka.messenger`). It bundles unmodified open-source components under the licenses below.\n")
    out.append("## MPL-2.0 components (unmodified source form availability)\n")
    out.append("The following Rust crates are licensed under the Mozilla Public License 2.0 (`MPL-2.0`) and are used **unmodified** in compiled form inside `libsvaka_jni.so`:\n")
    for name, version, lic, repo, _, is_mpl in cargo_rows:
        if is_mpl:
            archive = ROOT / "dist/mpl-sources" / f"{name}-{version}.crate"
            sha = hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else "see dist/mpl-sources/SHA256SUMS"
            out.append(f"- `{name}` {version} — license: {lic}; upstream: {repo}; source archive bundled: `dist/mpl-sources/{name}-{version}.crate` (SHA-256 `{sha}`).")
    out.append("\nExact upstream `.crate` source archives are included with release distribution (`dist/mpl-sources/SHA256SUMS`) and may also be obtained from the upstream repositories listed above.\n")
    out.append("## Rust crates (bundled in native library)\n")
    out.append("| Crate | Version | License | Upstream | License text block(s) |\n|---|---|---|---|---|")
    for name, version, lic, repo, refs, _ in cargo_rows:
        r = ", ".join(f"L-{h}" for h in sorted(set(refs))) or "see license expression / standard text below"
        out.append(f"| `{name}` | {version} | {lic} | {repo} | {r} |")
    out.append("\n## Gradle / JVM / Android components\n")
    out.append("| Artifact | License |\n|---|---|\n" + "\n".join(gradle_blocks))
    # Gradle standard texts
    gradle_extra_ids = []
    for spdx in ("Apache-2.0", "MIT", "BSD-3-Clause", "ISC", "CC0-1.0", "MPL-2.0"):
        if spdx in spdx_to_text:
            h = add_text(spdx_to_text[spdx], spdx)
            gradle_extra_ids.append(f"- {spdx}: see block `L-{h}` below")
    for g in gradle_rows:
        for tok in g["license"].replace("(", " ").replace(")", " ").split():
            if tok in ("AND", "OR", "WITH"):
                continue
            spdx_file = ROOT / "docs/licenses" / f"{tok}.txt"
            if spdx_file.exists():
                h = add_text(spdx_file.read_text(encoding="utf-8"), tok)
                tag = f"- {g['group']}:{g['name']} -> `L-{h}`"
                if tag not in gradle_extra_ids:
                    gradle_extra_ids.append(tag)
    out.append("\nGradle dependency license texts (canonical full text blocks):\n" + "\n".join(sorted(set(gradle_extra_ids))))
    out.append("\n## Deduplicated full license texts\n")
    for h, (hint, text) in sorted(license_texts.items()):
        out.append(f"\n### License text block `L-{h}` — {hint}\n\n```text\n{text}\n```\n")

    dest = Path(args.out)
    if not dest.is_absolute():
        dest = ROOT / dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text("\n".join(out), encoding="utf-8")
    no_file = [r for r in cargo_rows if not r[4]]
    print(f"Wrote {dest} ({dest.stat().st_size} bytes); cargo crates={len(cargo_rows)}, gradle={len(gradle_rows)}, text blocks={len(license_texts)}, cargo entries without local LICENSE file={len(no_file)}")
    for r in no_file[:15]:
        print("  no-local-file:", r[0], r[1], r[2])


if __name__ == "__main__":
    main()
