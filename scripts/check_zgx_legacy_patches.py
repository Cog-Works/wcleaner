#!/usr/bin/env python3
"""Validate the experimental zgx legacy-compatibility patch series.

The checker verifies that the ordered patch artifacts apply cleanly to the
exact pinned zgx checkout Cargo uses. It copies only files touched by the
patches into a temporary directory, so it is a fast applicability gate rather
than a compile or runtime validation.
"""

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

ZGX_PIN = "a8acdd717cf6ab8dbc9510875bda1fe337113c69"
PATCHES = [
    "docs/zgx-x86-window-long.patch",
    "docs/zgx-x86-d3d12-stream-alignment.patch",
    "docs/zgx-legacy-dpi-fallback.patch",
    "docs/zgx-legacy-dxgi-factory.patch",
    "docs/zgx-legacy-dcomp-factory.patch",
    "docs/zgx-legacy-pointer-fallback.patch",
    "docs/zgx-legacy-dxgi-interfaces.patch",
    "docs/zgx-legacy-dxgi-chain1-fallback.patch",
]


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    return 1


def safe_patch_path(path):
    if path == "/dev/null":
        return None
    if not path.startswith(("a/", "b/")):
        raise ValueError(f"unexpected patch path {path!r}")
    relative = path[2:]
    posix = PurePosixPath(relative)
    if posix.is_absolute() or any(part in ("", ".", "..") for part in posix.parts):
        raise ValueError(f"unsafe patch path {path!r}")
    return relative


def patched_files(patch_path):
    data = patch_path.read_bytes()
    if b"\r\n" in data or b"\r" in data:
        raise ValueError(f"{patch_path} must use LF line endings")
    files = set()
    for line in data.decode("utf-8").splitlines():
        if line.startswith("--- "):
            marker, path = line.split(" ", 1)
            relative = safe_patch_path(path)
            if relative is not None:
                files.add(relative)
    if not files:
        raise ValueError(f"{patch_path} does not name any files")
    return files


def git_output(args, cwd=None):
    result = subprocess.run(
        ["git", *args],
        cwd=cwd,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


def validate_checkout(path):
    checkout = Path(path)
    if not checkout.is_dir():
        raise ValueError(f"zgx checkout does not exist: {checkout}")
    if not (checkout / "Cargo.toml").is_file():
        raise ValueError(f"zgx checkout has no Cargo.toml: {checkout}")
    code, stdout, stderr = git_output(["-C", str(checkout), "rev-parse", "HEAD"])
    if code != 0:
        raise ValueError(f"cannot read zgx checkout revision: {stderr}")
    if stdout != ZGX_PIN:
        raise ValueError(f"zgx checkout is {stdout}, not pinned {ZGX_PIN}")
    return checkout


def find_checkout(explicit):
    if explicit:
        return validate_checkout(explicit)
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    checkouts = cargo_home / "git" / "checkouts"
    errors = []
    if checkouts.is_dir():
        for zgx_dir in sorted(checkouts.glob("zgx-*")):
            for candidate in sorted(path for path in zgx_dir.iterdir() if path.is_dir()):
                try:
                    return validate_checkout(candidate)
                except ValueError as error:
                    errors.append(str(error))
    detail = "; ".join(errors[-3:])
    raise ValueError(
        "pinned zgx checkout not found; run cargo fetch/check first or pass --zgx-checkout"
        + (f" ({detail})" if detail else "")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zgx-checkout", help="path to the pinned zgx checkout")
    args = parser.parse_args()

    root = Path(__file__).resolve().parents[1]
    patches = []
    files = set()
    try:
        for relative in PATCHES:
            patch = root / relative
            if not patch.is_file():
                raise ValueError(f"missing patch artifact: {relative}")
            files.update(patched_files(patch))
            patches.append(patch)
        checkout = find_checkout(args.zgx_checkout)
    except ValueError as error:
        return fail(str(error))

    with tempfile.TemporaryDirectory(prefix="wcleaner-zgx-patch-check-") as temp:
        temp_root = Path(temp)
        for relative in sorted(files):
            source = checkout / relative
            if not source.is_file():
                # Earlier patches in the ordered series may create this file;
                # if none does, git apply fails with the exact missing target.
                continue
            destination = temp_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
        for patch in patches:
            code, stdout, stderr = git_output(["apply", str(patch)], cwd=temp_root)
            if code != 0:
                return fail(f"git apply failed for {patch.relative_to(root)}: {stderr or stdout}")

    print(
        "zgx legacy patch series ok: "
        f"{len(patches)} patches apply to pinned {ZGX_PIN[:7]} "
        f"across {len(files)} files"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
