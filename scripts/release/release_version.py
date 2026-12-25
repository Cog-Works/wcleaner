"""Allocate one Windows release version per protected-main commit; stamp only Git's known inputs."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

REPO = "Cog-Works/wcleaner"
SHA = re.compile(r"[0-9a-f]{40}")
TAG = re.compile(r"v([1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,4})")
FILES = ("Cargo.toml", "Cargo.lock")


def run(*argv):
    return subprocess.check_output(argv, encoding="utf-8").strip()


def parse(tag):
    match = TAG.fullmatch(tag)
    if not match:
        raise ValueError("Expected a canonical vMAJOR.MINOR.PATCH tag")
    version = tuple(map(int, match.groups()))
    if any(v > n for v, n in zip(version, (255, 255, 65535))):
        raise ValueError("Release exceeds Windows Installer limits")
    return version


def baseline(raw):
    return parse("v" + tomllib.loads(raw)["workspace"]["package"]["version"])


def refs():
    return dict(reversed(line.split("\t")) for line in run(
        "git", "ls-remote", "https://github.com/" + REPO + ".git",
        "refs/heads/main", "refs/tags/v*").splitlines())


def next_tag(base, sha, remote):
    # Only canonical versions in this source release lane can drive patch allocation.
    versions = []
    newest_lane = base[:2]
    same_sha = []
    for ref, oid in remote.items():
        if not ref.startswith("refs/tags/") or ref.endswith("^{}"):
            continue
        name = ref.removeprefix("refs/tags/")
        if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", name):
            continue
        version = parse(name)
        newest_lane = max(newest_lane, version[:2])
        if remote.get(ref + "^{}", oid) == sha:
            same_sha.append((name, ref, version))
        if version[:2] == base[:2]:
            versions.append(version[2])
    if same_sha:
        if len(same_sha) != 1:
            raise ValueError("More than one version tag already names this source")
        name, ref, version = same_sha[0]
        if ref + "^{}" in remote or version[:2] != base[:2] or version < base:
            raise ValueError("Existing release tag for source conflicts with the canonical lightweight lane")
        return name, False
    if newest_lane != base[:2]:
        raise ValueError("Refusing to create an upgrade from an older version lane")
    chosen = "v%d.%d.%d" % (*base[:2], max(base[2] - 1, *versions) + 1) if versions else "v%d.%d.%d" % base
    parse(chosen)
    return chosen, True


def original(path, source=None):
    return subprocess.check_output(["git", "show", "HEAD:" + path], cwd=source).decode("utf-8")


def view(tag, source=None):
    base_manifest, base_lock = (original(path, source) for path in FILES)
    base = baseline(base_manifest)
    selected = parse(tag)
    if selected[:2] != base[:2] or selected < base:
        raise ValueError("Tag is outside the source version lane")
    old, new = ".".join(map(str, base)), tag[1:]
    manifest, n = re.subn(r'(?m)^(\[workspace\.package\]\r?\n(?:[^\[\r\n][^\r\n]*\r?\n)*?version = ")'
                          + re.escape(old) + r'(")', lambda m: m[1] + new + m[2], base_manifest)
    lock, k = re.subn(r'(?m)^(name = "wcleaner-[a-z0-9-]+"\r?\nversion = ")'
                      + re.escape(old) + r'(")', lambda m: m[1] + new + m[2], base_lock)
    before, after = [tomllib.loads(v)["package"] for v in (base_lock, lock)]
    workspace = [p for p in before if p["name"].startswith("wcleaner-") and "source" not in p]
    if (n != 1 or not workspace or k != len(workspace)
            or any(p["version"] != new for p in after if p["name"].startswith("wcleaner-") and "source" not in p)):
        raise ValueError("Workspace version sources are inconsistent")
    return {FILES[0]: manifest.encode(), FILES[1]: lock.encode()}


def branch_is_current(sha):
    data = json.loads(run("gh", "api", f"repos/{REPO}/branches/main"))
    if data.get("name") != "main" or data.get("protected") is not True:
        raise ValueError("Main branch isn't protected")
    return data.get("commit", {}).get("sha") == sha


def ci_passed(sha):
    runs = json.loads(run("gh", "api", f"repos/{REPO}/actions/workflows/ci.yml/runs"
                          f"?branch=main&event=push&head_sha={sha}&per_page=100"))["workflow_runs"]
    # The newest run decides, so an older success can't hide a later failure.
    newest = max((r for r in runs if r["head_sha"] == sha and r["head_branch"] == "main"
                  and r["event"] == "push"), key=lambda r: r["id"], default={})
    return newest.get("status") == "completed" and newest.get("conclusion") == "success"


def allocate():
    sha = os.environ["GITHUB_SHA"]
    if (os.environ.get("GITHUB_REPOSITORY") != REPO or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/main" or os.environ.get("GITHUB_REF_PROTECTED") != "true"
            or not SHA.fullmatch(sha) or run("git", "rev-parse", "HEAD") != sha):
        raise ValueError("Allocation is only available to a release started on protected main")
    if not branch_is_current(sha):
        print("Allocation skipped: a newer main commit superseded this release.")
        return
    if not ci_passed(sha):
        raise ValueError("The ci workflow has not passed for this main commit. Wait for it, then start the release again.")
    remote = refs()
    if remote.get("refs/heads/main") != sha:
        print("Allocation skipped: main advanced during tag discovery.")
        return
    tag, create = next_tag(baseline(original("Cargo.toml")), sha, remote)
    if not branch_is_current(sha):
        print("Allocation skipped: main advanced before tag creation.")
        return
    if create:
        run("gh", "api", "-X", "POST", f"repos/{REPO}/git/refs",
            "-f", "ref=refs/tags/" + tag, "-f", "sha=" + sha)
    actual = refs()
    if (actual.get("refs/tags/" + tag) != sha or "refs/tags/" + tag + "^{}" in actual):
        raise ValueError("Created or reused tag does not match the approved commit")
    if not create:
        print(f"{tag} already exists; rerun only missing package workflows manually.")
        return
    if actual.get("refs/heads/main") != sha:
        print("Tag retained but no build dispatched: main advanced during allocation.")
        return
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        print(f"tag={tag}", file=out)
    print(f"{tag} {'created' if create else 'reused'} for {sha}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["allocate"])
    parser.parse_args()
    allocate()
