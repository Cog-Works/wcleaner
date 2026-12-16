#!/usr/bin/env python3
"""Validate the experimental zgx legacy-compatibility patch series.

The checker verifies that the ordered patch artifacts apply cleanly to the
exact pinned zgx revision Cargo uses and that the patched file contents match
a committed hash manifest. It reads pristine files from git objects rather
than the mutable checkout, copies only files touched by the patches into a
temporary directory, and is a fast reproducibility gate rather than a compile
or runtime validation.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath

PATCHES = [
    "docs/zgx-upstream-x86-text-compact.patch",
    "docs/zgx-x86-window-long.patch",
    "docs/zgx-x86-d3d12-stream-alignment.patch",
    "docs/zgx-legacy-dpi-fallback.patch",
    "docs/zgx-legacy-dxgi-factory.patch",
    "docs/zgx-legacy-dcomp-factory.patch",
    "docs/zgx-legacy-pointer-fallback.patch",
    "docs/zgx-legacy-dxgi-interfaces.patch",
    "docs/zgx-legacy-dxgi-chain1-fallback.patch",
    "docs/zgx-legacy-winrt-notify-gate.patch",
    "docs/zgx-legacy-dcomp-dynamic.patch",
    "docs/zgx-auto-raster-fallback.patch",
    "docs/zgx-legacy-window-surface.patch",
    "docs/zgx-legacy-bitblt-hwnd.patch",
]
MANIFEST = "docs/zgx-legacy-patch-hashes.json"
SCHEMA = 1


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
        if line.startswith("--- ") or line.startswith("+++ "):
            marker, path = line.split(" ", 1)
            relative = safe_patch_path(path)
            if relative is not None:
                files.add(relative)
    if not files:
        raise ValueError(f"{patch_path} does not name any files")
    return files


def cargo_zgx_pin(root):
    text = (root / "Cargo.toml").read_text(encoding="utf-8")
    pins = set()
    for line in text.splitlines():
        if "github.com/zeronsh/zgx" not in line:
            continue
        match = re.search(r'rev\s*=\s*"([0-9a-f]{40})"', line)
        if match:
            pins.add(match.group(1))
    if len(pins) != 1:
        raise ValueError(f"Cargo.toml must name exactly one zgx revision, found {len(pins)}")
    return next(iter(pins))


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




def git_file_bytes(checkout, relative):
    result = subprocess.run(
        ["git", "-C", str(checkout), "show", f"HEAD:{relative}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        return None
    return result.stdout


def validate_patch_attributes(root):
    for patch in PATCHES:
        code, stdout, stderr = git_output(["check-attr", "text", "eol", "whitespace", "--", patch], cwd=root)
        if code != 0:
            raise ValueError(f"cannot read git attributes for {patch}: {stderr or stdout}")
        attrs = {}
        for line in stdout.splitlines():
            _, key, value = line.rsplit(": ", 2)
            attrs[key] = value
        if attrs.get("text") != "set" or attrs.get("eol") != "lf" or attrs.get("whitespace") != "unset":
            raise ValueError(f"{patch} must have git attributes: text eol=lf -whitespace")


def validate_checkout(path, pin):
    checkout = Path(path)
    if not checkout.is_dir():
        raise ValueError(f"zgx checkout does not exist: {checkout}")
    if not (checkout / "Cargo.toml").is_file():
        raise ValueError(f"zgx checkout has no Cargo.toml: {checkout}")
    code, stdout, stderr = git_output(["-C", str(checkout), "rev-parse", "HEAD"])
    if code != 0:
        raise ValueError(f"cannot read zgx checkout revision: {stderr}")
    if stdout != pin:
        raise ValueError(f"zgx checkout is {stdout}, not Cargo-pinned {pin}")
    return checkout


def find_checkout(explicit, pin):
    if explicit:
        return validate_checkout(explicit, pin)
    cargo_home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    checkouts = cargo_home / "git" / "checkouts"
    errors = []
    if checkouts.is_dir():
        for zgx_dir in sorted(checkouts.glob("zgx-*")):
            for candidate in sorted(path for path in zgx_dir.iterdir() if path.is_dir()):
                try:
                    return validate_checkout(candidate, pin)
                except ValueError as error:
                    errors.append(str(error))
    detail = "; ".join(errors[-3:])
    raise ValueError(
        "pinned zgx checkout not found; run cargo fetch/check first or pass --zgx-checkout"
        + (f" ({detail})" if detail else "")
    )


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_manifest(root, pin):
    path = root / MANIFEST
    if not path.is_file():
        raise ValueError(f"missing patch hash manifest: {MANIFEST}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValueError(f"invalid patch hash manifest JSON: {error}") from error
    if data.get("schema") != SCHEMA:
        raise ValueError("patch hash manifest has an unsupported schema")
    if data.get("zgx_revision") != pin:
        raise ValueError("patch hash manifest names the wrong zgx revision")
    if data.get("patches") != PATCHES:
        raise ValueError("patch hash manifest does not match the ordered patch list")
    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("patch hash manifest has no file map")
    for relative, digest in files.items():
        posix = PurePosixPath(relative)
        if posix.is_absolute() or any(part in ("", ".", "..") for part in posix.parts):
            raise ValueError(f"patch hash manifest has unsafe path {relative!r}")
        if digest is not None and not (
            isinstance(digest, str) and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
        ):
            raise ValueError(f"patch hash manifest has invalid digest for {relative}")
    return data


def write_manifest(root, files, pin):
    data = {
        "schema": SCHEMA,
        "zgx_revision": pin,
        "patches": PATCHES,
        "files": {relative: files[relative] for relative in sorted(files)},
    }
    path = root / MANIFEST
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8", newline="\n")


def compare_manifest(expected, actual):
    problems = []
    for relative in sorted(set(expected["files"]) | set(actual)):
        before = expected["files"].get(relative, "<missing from manifest>")
        after = actual.get(relative, "<missing from patched output>")
        if before != after:
            problems.append(f"{relative}: manifest={before} actual={after}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zgx-checkout", help="path to the pinned zgx checkout")
    parser.add_argument(
        "--write-manifest",
        action="store_true",
        help="replace the committed hash manifest with the current patched output",
    )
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
        validate_patch_attributes(root)
        pin = cargo_zgx_pin(root)
        checkout = find_checkout(args.zgx_checkout, pin)
        manifest = None if args.write_manifest else load_manifest(root, pin)
    except ValueError as error:
        return fail(str(error))

    with tempfile.TemporaryDirectory(prefix="wcleaner-zgx-patch-check-") as temp:
        temp_root = Path(temp)
        for relative in sorted(files):
            content = git_file_bytes(checkout, relative)
            if content is None:
                # Earlier patches in the ordered series may create this file;
                # if none does, git apply fails with the exact missing target.
                continue
            destination = temp_root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
        for patch in patches:
            code, stdout, stderr = git_output(["-c", "core.autocrlf=false", "apply", str(patch)], cwd=temp_root)
            if code != 0:
                return fail(f"git apply failed for {patch.relative_to(root)}: {stderr or stdout}")
        actual = {}
        for relative in sorted(files):
            path = temp_root / relative
            actual[relative] = sha256(path) if path.is_file() else None

    if args.write_manifest:
        write_manifest(root, actual, pin)
        print(f"wrote {MANIFEST} for {len(actual)} patched paths")
        return 0

    problems = compare_manifest(manifest, actual)
    if problems:
        detail = "\n".join(problems[:8])
        return fail(f"patched zgx output differs from {MANIFEST}:\n{detail}")

    print(
        "zgx legacy patch series ok: "
        f"{len(patches)} patches apply to Cargo-pinned {pin[:7]} "
        f"and reproduce {len(actual)} hashed paths"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
