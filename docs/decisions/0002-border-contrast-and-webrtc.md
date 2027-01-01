# ADR 0002 — Graphite interactive border contrast and WebRTC native packaging

- Status: accepted
- Date: 2027-01-01

## Context

1. `productmap.md` §8.9 theme table specifies `Border = #3D4560` and notes it was "bumped from #343A52 ... to reach ≥3:1 non-text contrast on #12141C — verify ratio in CI token test".
2. WCAG 2.1 relative luminance computation (`L = 0.2126R + 0.7152G + 0.0722B` with sRGB linearization) measured on these exact hex values gives:

   | Foreground | Background | Ratio |
   |---|---|---|
   | `#343A52` | `#12141C` | 1.639:1 |
   | `#3D4560` | `#12141C` | **1.942:1** |
   | `#3D4560` | `#1A1D29` (Surface) | **1.772:1** |
   | `#DCE1F2` (TextPrimary) | `#12141C` | 14.087:1 |
   | `#9AA3C0` (TextSecondary) | `#12141C` | 7.329:1 |

3. WebRTC native packaging (`io.github.webrtc-sdk:android:125.6422.07`, BSD-3-Clause confirmed from POM `https://opensource.org/license/bsd-3-clause/`) must fit the NFR-STOR-03 ≤60 MB `arm64-v8a` release APK budget and pass 16 KB ELF alignment.

## Decision

- Keep exact `GraphiteColors.Border = #3D4560` for decorative/non-sole-interactive panel borders per the color table, and introduce **`GraphiteColors.InteractiveBorder = #626B8C`** for any boundary that is the *sole* visual affordance of an interactive control (buttons, interactive panels, focus outlines). Measured ratios of `#626B8C`: **3.50:1 on `#12141C`**, **3.20:1 on `#1A1D29`** — exceeds WCAG 1.4.11 3:1. CI unit test (`GraphiteThemeAndQrTest`) asserts these exact ratios mathematically so future token edits cannot regress accessibility.
- WebRTC AAR is enabled in `:app` with `ndk.abiFilters = ["arm64-v8a"]`. Measured release APK size = **22.74 MB** (2027-01-01 checkpoint) (budget ≤60 MB). All 7 bundled `.so` files — including `libjingle_peerconnection_so.so` and `libsqlcipher.so` — pass `scripts/ci_gates.py elf16k` (all `PT_LOAD` segments `0x4000` aligned). APK size ceiling (≤60 MB) is enforced in `scripts/release_pipeline.py` Stage R5.
- `_normalize_pom_license` in `scripts/ci_gates.py` normalizes POM name `"The 3-Clause BSD License"` to SPDX `BSD-3-Clause` (verified from POM `<url>https://opensource.org/license/bsd-3-clause/</url>`).

## Consequences

- Spec color table hex literals remain available and unmodified for exact token lookup, while interactive accessibility gates hold by test rather than by comment assertion.
