#!/usr/bin/env python3
"""Disposable-volume acceptance harness for `wipe free-space` safeguards.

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
import platform
import shutil
import subprocess
import sys
import tempfile

CLI = pathlib.Path(__file__).resolve().parents[2] / "target" / "debug" / "wcleaner-cli.exe"
MIB = 1024 * 1024


def volume_label(drive: str) -> str:
    root = drive.upper()[0] + ":\\"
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


def run_cli(args, timeout=90):
    return subprocess.run(
        [str(CLI)] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def wipe_args(drive: str, database: pathlib.Path, allow_removable: bool) -> list[str]:
    args = [
        "wipe",
        "free-space",
        "--drive",
        drive,
        "--database",
        str(database),
        "--min-free-mb",
        "4",
    ]
    if allow_removable:
        args.append("--allow-removable")
    return args


def remove_junction(path: pathlib.Path) -> None:
    subprocess.run(
        ["cmd", "/c", "rd", str(path)],
        capture_output=True,
        timeout=10,
        check=False,
    )


def is_reparse_point(path: pathlib.Path) -> bool:
    attributes = ctypes.windll.kernel32.GetFileAttributesW(ctypes.c_wchar_p(str(path)))
    return attributes != 0xFFFFFFFF and bool(attributes & 0x400)


def remove_workspace_tree_or_link(path: pathlib.Path) -> None:
    if is_reparse_point(path):
        remove_junction(path)
        return
    if path.is_dir():
        shutil.rmtree(path)
    elif os.path.lexists(path):
        path.unlink()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--drive", required=True, help="disposable drive root such as W:")
    parser.add_argument("--expected-label", required=True, help="exact disposable volume label")
    parser.add_argument(
        "--allow-removable",
        action="store_true",
        help="pass the product's explicit removable-media opt-in through to the CLI",
    )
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

    root = pathlib.Path(drive + "\\")
    workspace = root / "WCleanerWipeTemp"
    foreign = root / "wc65-safety-foreign"
    control = root / "wc65-safety-control.bin"
    if os.path.lexists(workspace):
        raise SystemExit(f"refusing because wipe workspace already exists: {workspace}")
    if foreign.exists() or control.exists():
        raise SystemExit("refusing because harness fixture names already exist on the volume")

    work = pathlib.Path(tempfile.mkdtemp(prefix="wc65-safety-validation-"))
    report = {
        "platform": platform.platform(),
        "drive": drive,
        "volume_label": label,
        "validation_passed": False,
        "checks": {},
    }
    checks = report["checks"]

    try:
        control.write_bytes(os.urandom(4096))
        before_hash = sha256_file(control)
        report["control_hash_before"] = before_hash

        scan_db = work / "scan.db"
        scan_args = wipe_args(drive, scan_db, args.allow_removable) + [
            "--scan-only",
            "--passes",
            "2",
            "--max-fill-mb",
            "5",
        ]
        scan = run_cli(scan_args)
        report["scan"] = {
            "exit": scan.returncode,
            "stdout": scan.stdout,
            "stderr": scan.stderr,
        }
        scan_json = json.loads(scan.stdout) if scan.returncode == 0 else {}
        checks["scan_only_review"] = (
            scan.returncode == 0
            and scan_json.get("scan_only") is True
            and scan_json.get("mutation_enabled") is False
            and scan_json.get("physical_erasure_guaranteed") is False
            and scan_json.get("eligible") is True
            and not scan_db.exists()
        )

        unconfirmed_db = work / "unconfirmed.db"
        unconfirmed = run_cli(wipe_args(drive, unconfirmed_db, args.allow_removable))
        report["unconfirmed"] = {
            "exit": unconfirmed.returncode,
            "stdout": unconfirmed.stdout,
            "stderr": unconfirmed.stderr,
        }
        checks["missing_confirmation_exit_3"] = (
            unconfirmed.returncode == 3 and not unconfirmed_db.exists()
        )

        positive_db = work / "positive.db"
        positive_args = wipe_args(drive, positive_db, args.allow_removable) + [
            "--confirm-irreversible",
            "--passes",
            "2",
            "--max-fill-mb",
            "5",
        ]
        positive = run_cli(positive_args)
        report["positive"] = {
            "exit": positive.returncode,
            "stdout": positive.stdout,
            "stderr": positive.stderr,
        }
        positive_json = json.loads(positive.stdout) if positive.returncode == 0 else {}
        wipe = positive_json.get("wipe") or {}
        passes = wipe.get("passes") or []
        checks["capped_two_pass_positive"] = (
            positive.returncode == 0
            and positive_json.get("journaled_worker_operation") is True
            and positive_json.get("physical_erasure_guaranteed") is False
            and wipe.get("workspace_removed") is True
            and len(passes) == 2
            and all(
                item.get("written_bytes") == 5 * MIB
                and item.get("stop_reason") == "test-cap-reached"
                for item in passes
            )
        )
        checks["live_control_preserved"] = sha256_file(control) == before_hash
        checks["workspace_removed_after_success"] = not os.path.lexists(workspace)
        checks["no_fill_files_after_success"] = not glob.glob(
            str(workspace / "WipeFill-*.tmp")
        )

        workspace.mkdir()
        stale = workspace / "WipeFill-999999-1.tmp"
        stale_bytes = MIB
        stale.write_bytes(b"\0" * stale_bytes)
        ambiguous = workspace / "WipeFill-999999-4.tmp"
        ambiguous_text = b"ambiguous workspace entry must survive"
        ambiguous.write_bytes(ambiguous_text)
        noncanonical = workspace / "WipeFill-000123-1.tmp"
        noncanonical_text = b"non-canonical workspace entry must survive"
        noncanonical.write_bytes(noncanonical_text)
        recovery_db = work / "stale-recovery.db"
        recovery_args = wipe_args(drive, recovery_db, args.allow_removable) + [
            "--confirm-irreversible",
            "--passes",
            "1",
            "--max-fill-mb",
            "1",
        ]
        recovery = run_cli(recovery_args)
        report["stale_recovery"] = {
            "exit": recovery.returncode,
            "stdout": recovery.stdout,
            "stderr": recovery.stderr,
        }
        recovery_json = json.loads(recovery.stdout) if recovery.returncode == 0 else {}
        recovery_wipe = recovery_json.get("wipe") or {}
        checks["strict_stale_fill_recovered"] = (
            recovery.returncode == 0
            and recovery_wipe.get("recovered_stale_bytes") == stale_bytes
            and not stale.exists()
        )
        checks["ambiguous_workspace_entry_preserved"] = (
            recovery.returncode == 0
            and recovery_wipe.get("skipped_ambiguous_workspace_entries") == 2
            and recovery_wipe.get("workspace_removed") is False
            and bool(recovery_wipe.get("workspace_cleanup_error"))
            and ambiguous.read_bytes() == ambiguous_text
            and noncanonical.read_bytes() == noncanonical_text
        )

        if os.path.lexists(workspace):
            remove_workspace_tree_or_link(workspace)
        foreign.mkdir()
        canary = foreign / "WipeFill-12345-1.tmp"
        canary_text = b"redirected workspace canary must survive"
        canary.write_bytes(canary_text)
        junction = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(workspace), str(foreign)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        report["junction_creation"] = {
            "exit": junction.returncode,
            "stdout": junction.stdout,
            "stderr": junction.stderr,
        }
        if junction.returncode != 0:
            raise RuntimeError("could not create disposable junction fixture")
        redirected_db = work / "redirected.db"
        redirected_args = wipe_args(drive, redirected_db, args.allow_removable) + [
            "--confirm-irreversible",
            "--passes",
            "1",
            "--max-fill-mb",
            "1",
        ]
        redirected = run_cli(redirected_args)
        combined = redirected.stdout + redirected.stderr
        report["redirected_workspace"] = {
            "exit": redirected.returncode,
            "stdout": redirected.stdout,
            "stderr": redirected.stderr,
        }
        checks["redirected_workspace_refused"] = (
            redirected.returncode != 0
            and "reparse point" in combined
            and canary.read_bytes() == canary_text
            and foreign.exists()
        )

        remove_junction(workspace)
        checks["junction_cleanup_preserved_foreign_tree"] = (
            foreign.exists() and canary.read_bytes() == canary_text
        )
        report["control_hash_after"] = sha256_file(control)
        checks["control_hash_unchanged_at_end"] = report["control_hash_after"] == before_hash
        report["validation_passed"] = bool(checks) and all(checks.values())
    except Exception as error:
        report["error"] = repr(error)
    finally:
        try:
            if os.path.lexists(workspace):
                remove_workspace_tree_or_link(workspace)
        except Exception as error:
            report["workspace_cleanup_error"] = repr(error)
        try:
            if foreign.exists():
                shutil.rmtree(foreign)
        except Exception as error:
            report["foreign_cleanup_error"] = repr(error)
        try:
            if control.exists():
                control.unlink()
        except Exception as error:
            report["control_cleanup_error"] = repr(error)

    report["work"] = str(work)
    report_path = work / "report.json"
    report_path.write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 0 if report.get("validation_passed") else 1


if __name__ == "__main__":
    sys.exit(main())
