#!/usr/bin/env python3
"""Disposable-volume hard-kill recovery validation for `wipe free-space`.

This harness is intentionally destructive to free space on the selected volume.
Run it only against a freshly created disposable volume with synthetic data.
It refuses to run unless the volume label exactly matches --expected-label.
It does not create, attach, detach, or format the disposable volume itself.
"""

import argparse
import ctypes
import glob
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

CLI = pathlib.Path(__file__).resolve().parents[2] / "target" / "debug" / "wcleaner-cli.exe"


def volume_label(drive: str) -> str:
    root = drive.upper()[0] + ":\\\\"
    name_buffer = ctypes.create_unicode_buffer(261)
    fs_buffer = ctypes.create_unicode_buffer(261)
    serial = ctypes.c_ulong(0)
    max_component = ctypes.c_ulong(0)
    flags = ctypes.c_ulong(0)
    ok = ctypes.windll.kernel32.GetVolumeInformationW(
        ctypes.c_wchar_p(root),
        name_buffer,
        ctypes.sizeof(name_buffer),
        ctypes.byref(serial),
        ctypes.byref(max_component),
        ctypes.byref(flags),
        fs_buffer,
        ctypes.sizeof(fs_buffer),
    )
    if not ok:
        raise RuntimeError(f"GetVolumeInformationW failed for {root}")
    return name_buffer.value


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--drive", required=True, help="disposable drive root such as W:")
    parser.add_argument("--expected-label", required=True, help="exact disposable volume label")
    parser.add_argument(
        "--confirm-disposable-volume",
        action="store_true",
        help="required acknowledgement that the selected volume is disposable and synthetic",
    )
    args = parser.parse_args()

    drive = args.drive.upper()
    if len(drive) != 2 or not drive[0].isalpha() or drive[1] != ":":
        raise SystemExit("--drive must be a simple drive root such as W:")
    if drive == "C:":
        raise SystemExit("refusing the system volume")
    if not args.confirm_disposable_volume:
        raise SystemExit("pass --confirm-disposable-volume after verifying the target is disposable")
    label = volume_label(drive)
    if label != args.expected_label:
        raise SystemExit(
            f"volume label {label!r} does not match expected disposable label {args.expected_label!r}"
        )
    if not CLI.exists():
        raise SystemExit(f"CLI binary missing at {CLI}; run cargo build -p wcleaner-cli")

    work = pathlib.Path(tempfile.mkdtemp(prefix="wc65-hardkill-validation-"))
    report = {
        "platform": "Windows Server 2022 build 20348 x64 validation harness",
        "drive": drive,
        "volume_label": label,
        "validation_passed": False,
    }
    control = pathlib.Path(drive + "\\") / "wc65-hardkill-control.bin"
    try:
        control.write_bytes(os.urandom(4096))
        report["control_hash_before"] = sha256_file(control)

        db1 = str(work / "kill.db")
        out1 = work / "kill.stdout.txt"
        err1 = work / "kill.stderr.txt"
        with out1.open("wb") as stdout, err1.open("wb") as stderr:
            process = subprocess.Popen(
                [
                    str(CLI),
                    "wipe",
                    "free-space",
                    "--drive",
                    drive,
                    "--passes",
                    "3",
                    "--confirm-irreversible",
                    "--min-free-mb",
                    "4",
                    "--database",
                    db1,
                ],
                stdout=stdout,
                stderr=stderr,
            )
            deadline = time.time() + 30
            fill = None
            worker_pid = None
            while time.time() < deadline:
                fills = glob.glob(drive + "\\WCleanerWipeTemp\\WipeFill-*.tmp")
                if fills:
                    fill = max(
                        fills,
                        key=lambda path: os.path.getsize(path) if os.path.exists(path) else 0,
                    )
                    try:
                        worker_pid = int(os.path.basename(fill).split("-")[1])
                        break
                    except (IndexError, ValueError):
                        pass
                time.sleep(0.005)
            if not fill or not os.path.exists(fill):
                raise RuntimeError("no active fill file appeared before hard kill")
            if not worker_pid:
                raise RuntimeError("worker process id was not encoded in the fill filename")
            report["worker_pid"] = worker_pid
            report["fill_before_kill"] = fill
            report["fill_bytes_before_kill"] = os.path.getsize(fill)
            subprocess.run(
                ["taskkill", "/PID", str(worker_pid), "/F"],
                capture_output=True,
                timeout=5,
                check=False,
            )
            try:
                process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

        report["cli_exit_after_kill"] = process.returncode
        report["cli_stdout_after_kill"] = out1.read_text(errors="replace")
        report["cli_stderr_after_kill"] = err1.read_text(errors="replace")
        orphans = glob.glob(drive + "\\WCleanerWipeTemp\\WipeFill-*.tmp")
        if not orphans:
            raise RuntimeError("hard-killed worker did not leave an interrupted fill file")
        orphan = max(orphans, key=lambda path: os.path.getsize(path))
        report["orphan_fill_path"] = orphan
        report["orphan_fill_bytes"] = os.path.getsize(orphan)

        db2 = str(work / "recovery.db")
        out2 = work / "recovery.stdout.txt"
        err2 = work / "recovery.stderr.txt"
        with out2.open("wb") as stdout, err2.open("wb") as stderr:
            recovery = subprocess.run(
                [
                    str(CLI),
                    "wipe",
                    "free-space",
                    "--drive",
                    drive,
                    "--passes",
                    "1",
                    "--confirm-irreversible",
                    "--max-fill-mb",
                    "5",
                    "--min-free-mb",
                    "4",
                    "--database",
                    db2,
                ],
                stdout=stdout,
                stderr=stderr,
                timeout=60,
                check=False,
            )
        recovery_stdout = out2.read_text(errors="replace")
        report["recovery_exit"] = recovery.returncode
        report["recovery_stdout"] = recovery_stdout
        report["recovery_stderr"] = err2.read_text(errors="replace")
        data = json.loads(recovery_stdout)
        wipe = data.get("wipe") or {}
        report["recovered_stale_bytes"] = wipe.get("recovered_stale_bytes")
        report["recovery_cancelled"] = wipe.get("cancelled")
        report["recovery_journaled"] = data.get("journaled_worker_operation")
        report["recovery_physical_erasure_guaranteed"] = data.get(
            "physical_erasure_guaranteed"
        )
        report["fill_files_after_recovery"] = glob.glob(
            drive + "\\WCleanerWipeTemp\\WipeFill-*.tmp"
        )
        report["workspace_exists_after_recovery"] = os.path.exists(
            drive + "\\WCleanerWipeTemp"
        )
        report["control_hash_after"] = sha256_file(control)
        report["control_unchanged"] = (
            report["control_hash_after"] == report["control_hash_before"]
        )
        report["validation_passed"] = (
            report["cli_exit_after_kill"] not in (0, None)
            and report["orphan_fill_bytes"] > 0
            and report["recovery_exit"] == 0
            and report["recovered_stale_bytes"] == report["orphan_fill_bytes"]
            and not report["fill_files_after_recovery"]
            and report["control_unchanged"]
            and report["recovery_cancelled"] is False
        )
    except Exception as error:
        report["error"] = repr(error)

    report["work"] = str(work)
    report_path = work / "report.json"
    report_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0 if report.get("validation_passed") else 1


if __name__ == "__main__":
    sys.exit(main())
