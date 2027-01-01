#!/usr/bin/env python3
"""SVAKA instrumented test runner following `scripting-adb-for-ci` rules.

Rules implemented:
- Always uses `am instrument -w -r` and parses `INSTRUMENTATION_STATUS_CODE` lines:
  - `-1` (error) and `-2` (failure) fail the run — NEVER gate on shell `$?` (am instrument exits 0 always).
  - `-3` (ignored) and `-4` (assumption failure) are SKIPS, not failures.
  - Requires >=1 passed test (`0`) and `INSTRUMENTATION_CODE: -1` (RESULT_OK); `INSTRUMENTATION_CODE: 0`
    means runner died, not pass.
- Bounded timeouts via Python `subprocess` timeout + process-group kill (macOS has no GNU `timeout`;
  never confuses `adb -t` transport-id with timeout). Timeout exit code = 124 per convention.
- Serial install phase per device BEFORE parallel sharded fan-out across devices.
- `pm clear <pkg>` (canonical reset, not just force-stop) before each run, animations to 0,
  and cleanup block (try/finally) restoring animation scales, removing `forward`/`reverse` entries,
  force-stopping/clearing packages — each step isolated so cleanup never masks test exit code.
- Bounded transport retry (max 3) with `adb kill-server; adb start-server` and `pm clear` on
  `am instrument` retry. Only retries non-zero host adb transport exits, not parsed test failures.
- Captures `logcat` and screenshot on failure under `artifacts/<serial>/`.
- Exits 0 on pass, 1 on test/runner failure or timeout(124 handled with distinct code), 2 when NO
  device is attached (NOT RUN — never reported as pass).
"""
from __future__ import annotations

import argparse
import os
import re
import signal
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK = Path(os.environ.get("ANDROID_HOME", "/Users/AViL/Library/Android/sdk"))
DEFAULT_ADB = SDK / "platform-tools" / "adb"

STATUS_RE = re.compile(r"^INSTRUMENTATION_STATUS_CODE:\s*(-?\d+)\s*$", re.M)
CODE_RE = re.compile(r"^INSTRUMENTATION_CODE:\s*(-?\d+)\s*$", re.M)


@dataclass
class InstrumentSummary:
    ok: bool
    passed: int
    failed: int
    errors: int
    skipped: int
    runner_ok: bool
    transport_suspect: bool


def find_adb() -> str:
    if DEFAULT_ADB.exists():
        return str(DEFAULT_ADB)
    found = shutil.which("adb")
    if found:
        return found
    raise SystemExit("adb not found at SDK platform-tools nor on PATH")


def parse_instrument_output(text: str, process_rc: int) -> InstrumentSummary:
    codes = [int(m) for m in STATUS_RE.findall(text)]
    passed = codes.count(0)
    failed = sum(1 for c in codes if c == -2)
    errors = sum(1 for c in codes if c == -1)
    unknown_neg = sum(1 for c in codes if c < 0 and c not in (-1, -2, -3, -4))
    skipped = codes.count(-3) + codes.count(-4)
    final_codes = [int(m) for m in CODE_RE.findall(text)]
    runner_ok = len(final_codes) > 0 and final_codes[-1] == -1
    transport_suspect = process_rc != 0 and not final_codes
    ok = failed == 0 and errors == 0 and unknown_neg == 0 and runner_ok and passed > 0 and not transport_suspect
    return InstrumentSummary(ok, passed, failed + unknown_neg, errors, skipped, runner_ok, transport_suspect)


def run_bounded(cmd: list[str], timeout_sec: float, env: dict | None = None) -> tuple[int, str, bool]:
    """Returns (exit_code, combined_output, timed_out). Kill whole process group on timeout -> 124."""
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        start_new_session=True, env=env, cwd=ROOT,
    )
    try:
        out, _ = proc.communicate(timeout=timeout_sec)
        return proc.returncode, out or "", False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            time.sleep(0.3)
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            proc.kill()
        out, _ = proc.communicate()
        return 124, (out or "") + "\n[TIMEOUT]", True


def connected_serials(adb: str) -> list[str]:
    rc, out, timed_out = run_bounded([adb, "devices"], 30)
    if rc != 0 or timed_out:
        raise SystemExit("adb devices failed/timed out")
    serials = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials


def is_transport_error(out: str) -> bool:
    low = out.lower()
    return any(k in low for k in ("device not found", "device offline", "error: closed", "protocol fault", "no devices/emulators found"))


def adb_call(adb: str, serial: str, args: list[str], timeout: float = 60) -> tuple[int, str]:
    for attempt in range(1, 4):
        rc, out, timed_out = run_bounded([adb, "-s", serial] + args, timeout)
        if not timed_out and (rc == 0 or not is_transport_error(out)):
            return rc, out
        # Transport bounce between attempts (bounded max 3).
        run_bounded([adb, "kill-server"], 15)
        run_bounded([adb, "start-server"], 20)
        time.sleep(attempt)
    return rc, out


def serial_dir(base: Path, serial: str) -> Path:
    safe = re.sub(r"[:/]", "_", serial)
    d = base / safe
    d.mkdir(parents=True, exist_ok=True)
    return d


def self_test() -> None:
    # 1. am instrument rc=0 but failure -2 in stream -> must FAIL.
    bad = "INSTRUMENTATION_STATUS_CODE: 1\nINSTRUMENTATION_STATUS_CODE: -2\nINSTRUMENTATION_CODE: -1\n"
    assert not parse_instrument_output(bad, 0).ok
    # 2. -3/-4 skips do not fail and count as skipped.
    skips = "INSTRUMENTATION_STATUS_CODE: 0\nINSTRUMENTATION_STATUS_CODE: -3\nINSTRUMENTATION_STATUS_CODE: -4\nINSTRUMENTATION_CODE: -1\n"
    s2 = parse_instrument_output(skips, 0)
    assert s2.ok and s2.passed == 1 and s2.skipped == 2 and s2.failed == 0
    # 3. Runner died (`INSTRUMENTATION_CODE: 0`) with zero tests -> must FAIL.
    died = "INSTRUMENTATION_CODE: 0\n"
    assert not parse_instrument_output(died, 0).ok
    # 4. Unknown negative status -> conservative failure.
    unk = "INSTRUMENTATION_STATUS_CODE: -5\nINSTRUMENTATION_STATUS_CODE: 0\nINSTRUMENTATION_CODE: -1\n"
    assert not parse_instrument_output(unk, 0).ok
    # 5. Timeout wrapper returns 124.
    t0 = time.time()
    rc, out, timed = run_bounded(["python3", "-c", "import time; time.sleep(5)"], 1.0)
    assert timed and rc == 124 and time.time() - t0 < 3.0
    print("run_device_tests.py self-test PASS: status codes -1/-2 fail, -3/-4 skip, runner death caught, timeout=124")


def run_suite_on_serial(adb: str, serial: str, pkg: str, test_pkg: str, shard_total: int, shard_index: int, timeout_s: int, base_art: Path) -> int:
    d = serial_dir(base_art, serial)
    log_path = d / f"instrument-shard-{shard_index}.txt"
    logcat_path = d / f"logcat-shard-{shard_index}.txt"
    screen_path = d / f"screenshot-shard-{shard_index}.png"
    try:
        # Canonical hermetic reset before run.
        adb_call(adb, serial, ["shell", "pm", "clear", pkg])
        adb_call(adb, serial, ["shell", "pm", "clear", test_pkg])
        adb_call(adb, serial, ["shell", "am", "force-stop", pkg])
        cmd = ["shell", "am", "instrument", "-w", "-r"]
        if shard_total > 1:
            cmd += ["-e", "numShards", str(shard_total), "-e", "shardIndex", str(shard_index)]
        cmd.append(f"{test_pkg}/androidx.test.runner.AndroidJUnitRunner")
        rc, out, timed_out = run_bounded([adb, "-s", serial] + cmd, timeout_s)
        log_path.write_text(out)
        if timed_out:
            print(f"[{serial}] instrumentation TIMED OUT after {timeout_s}s", flush=True)
            capture_failure(adb, serial, logcat_path, screen_path)
            return 124
        summary = parse_instrument_output(out, rc)
        if summary.transport_suspect:
            # Transport error: clear state and retry once.
            adb_call(adb, serial, ["shell", "pm", "clear", test_pkg])
            rc2, out2, t2 = run_bounded([adb, "-s", serial] + cmd, timeout_s)
            log_path.write_text(out2)
            summary = parse_instrument_output(out2, rc2)
        print(
            f"[{serial} shard {shard_index}] passed={summary.passed} failed={summary.failed} "
            f"errors={summary.errors} skipped={summary.skipped} ok={summary.ok}",
            flush=True,
        )
        if not summary.ok:
            capture_failure(adb, serial, logcat_path, screen_path)
            return 1
        return 0
    finally:
        # Best-effort cleanup per device; never masks return code.
        try:
            adb_call(adb, serial, ["shell", "am", "force-stop", pkg], 20)
            adb_call(adb, serial, ["shell", "settings", "put", "global", "window_animation_scale", "1"], 20)
            adb_call(adb, serial, ["shell", "settings", "put", "global", "transition_animation_scale", "1"], 20)
            adb_call(adb, serial, ["shell", "settings", "put", "global", "animator_duration_scale", "1"], 20)
        except Exception:
            pass


def capture_failure(adb: str, serial: str, logcat_path: Path, screen_path: Path) -> None:
    _, logcat_out = adb_call(adb, serial, ["logcat", "-d", "-v", "threadtime"], 45)
    logcat_path.write_text(logcat_out)
    rc, out, timed_out = run_bounded([adb, "-s", serial, "exec-out", "screencap", "-p"], 20)
    if rc == 0 and not timed_out:
        # Binary output via text mode corrupts raw PNG bytes — capture via subprocess bytes directly:
        try:
            raw = subprocess.run([adb, "-s", serial, "exec-out", "screencap", "-p"], capture_output=True, timeout=20).stdout
            screen_path.write_bytes(raw)
        except Exception:
            pass


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--apk", default=str(ROOT / "app/build/outputs/apk/debug/app-debug.apk"))
    ap.add_argument("--test-apk", default=str(ROOT / "app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk"))
    ap.add_argument("--package", default="com.svaka.messenger.dev")
    ap.add_argument("--test-package", default="com.svaka.messenger.dev.test")
    ap.add_argument("--timeout", type=int, default=900)
    ap.add_argument("--keep-data", action="store_true")
    ap.add_argument("--artifacts", default=str(ROOT / "artifacts/instrumented"))
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return

    adb = find_adb()
    serials = connected_serials(adb)
    if not serials:
        print("NO DEVICE ATTACHED: 0 instrumented tests executed. Status = NOT RUN (exit 2, never counted as pass).")
        sys.exit(2)

    apk, test_apk = Path(args.apk), Path(args.test_apk)
    if not apk.is_file() or not test_apk.is_file():
        raise SystemExit(f"Missing APK(s): {apk.exists()} {test_apk.exists()} — build assembleDebug assembleDebugAndroidTest first")

    base_art = Path(args.artifacts)
    # Serial install & setup phase (never concurrent installs on one device).
    for s in serials:
        rc, out = adb_call(adb, s, ["wait-for-device"], 60)
        adb_call(adb, s, ["shell", "input", "keyevent", "82"])
        adb_call(adb, s, ["shell", "settings", "put", "global", "window_animation_scale", "0"])
        adb_call(adb, s, ["shell", "settings", "put", "global", "transition_animation_scale", "0"])
        adb_call(adb, s, ["shell", "settings", "put", "global", "animator_duration_scale", "0"])
        rc1, _ = adb_call(adb, s, ["install", "-r", "-t", str(apk)], 180)
        rc2, _ = adb_call(adb, s, ["install", "-r", "-t", str(test_apk)], 180)
        if rc1 != 0 or rc2 != 0:
            raise SystemExit(f"APK install failed on {s} (rc={rc1},{rc2})")

    try:
        # Parallelise only across distinct devices (one shard per device).
        with ThreadPoolExecutor(max_workers=len(serials)) as pool:
            futures = [
                pool.submit(run_suite_on_serial, adb, s, args.package, args.test_package, len(serials), i, args.timeout, base_art)
                for i, s in enumerate(serials)
            ]
            results = [f.result() for f in futures]
        failed_rc = next((r for r in results if r != 0), 0)
        sys.exit(failed_rc)
    finally:
        for s in serials:
            adb_call(adb, s, ["forward", "--remove-all"], 15)
            adb_call(adb, s, ["reverse", "--remove-all"], 15)
            if not args.keep_data:
                adb_call(adb, s, ["shell", "pm", "clear", args.package], 20)
                adb_call(adb, s, ["shell", "pm", "clear", args.test_package], 20)


if __name__ == "__main__":
    main()
