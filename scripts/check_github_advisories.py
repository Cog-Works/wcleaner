#!/usr/bin/env python3
"""Cross-check locked crates.io packages against GitHub's reviewed Rust advisories.

Cargo.lock is the dependency source of truth. This complements RustSec/cargo-deny
with a second feed so advisories published earlier to GitHub are still visible.
Network or API failures are reported as incomplete coverage and fail closed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request


API = "https://api.github.com/advisories"
BATCH_SIZE = 50


def registry_packages(lock_path: str) -> list[tuple[str, str]]:
    with open(lock_path, "rb") as handle:
        lock = tomllib.load(handle)
    packages = []
    for package in lock.get("package", []):
        source = package.get("source", "")
        if source.startswith("registry+"):
            packages.append((package["name"], package["version"]))
    return sorted(set(packages))


def query_batch(batch: list[tuple[str, str]], token: str | None) -> list[dict]:
    query = urllib.parse.urlencode(
        {
            "ecosystem": "rust",
            "affects": ",".join(f"{name}@{version}" for name, version in batch),
            "per_page": 100,
        }
    )
    request = urllib.request.Request(
        f"{API}?{query}",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "wcleaner-advisory-check",
            **({"Authorization": f"Bearer {token}"} if token else {}),
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        payload = json.load(response)
    if not isinstance(payload, list):
        raise RuntimeError("GitHub advisory API returned a non-list response")
    if len(payload) >= 100:
        raise RuntimeError("GitHub advisory API page limit reached; narrow the batch")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lockfile", default="Cargo.lock")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    packages = registry_packages(args.lockfile)
    if not packages:
        print("No registry packages found in lockfile; coverage is incomplete", file=sys.stderr)
        return 2
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    findings: dict[str, dict] = {}
    try:
        for start in range(0, len(packages), BATCH_SIZE):
            for advisory in query_batch(packages[start : start + BATCH_SIZE], token):
                findings[advisory["ghsa_id"]] = advisory
    except (urllib.error.URLError, TimeoutError, RuntimeError, json.JSONDecodeError) as error:
        print(f"GitHub advisory coverage incomplete: {error}", file=sys.stderr)
        return 2

    if args.verbose:
        print(f"Checked {len(packages)} registry package/version pairs.")
    if not findings:
        print(f"No matching GitHub Rust advisories for {len(packages)} locked registry packages.")
        return 0

    for ghsa_id in sorted(findings):
        advisory = findings[ghsa_id]
        print(
            f"{ghsa_id} {advisory.get('cve_id') or ''} {advisory.get('summary', '')}".strip(),
            file=sys.stderr,
        )
        for vulnerability in advisory.get("vulnerabilities", []):
            print(
                f"  {vulnerability.get('package', {}).get('name', '')}: "
                f"{vulnerability.get('vulnerable_version_range', '')}",
                file=sys.stderr,
            )
    return 1


if __name__ == "__main__":
    sys.exit(main())
