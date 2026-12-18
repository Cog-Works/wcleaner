"""Validate the exact same-run preview archive before passing fixed assets to GitHub Releases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
from zipfile import ZipFile

from release_version import REPO, SHA, parse

COMPILER_SHA = "9c73c3bae7ed48d44112a0f48e66742c00090bdb5bef71d9d3c056c66e97b732"
EXPECTED_PAYLOAD = {"wcleaner-desktop.exe", "wcleaner-cli.exe", "wcleaner-elevated-worker.exe"}
MAX_ZIP = 256 * 1024 * 1024
MAX_MANIFEST = 8 * 1024
HEX = re.compile(r"[0-9a-f]{64}")


def reject_unless(condition, message):
    if not condition:
        raise ValueError(message)


def validate_artifact(metadata, env):
    tag, sha = env["RELEASE_TAG"], env["APPROVED_SHA"]
    attempt, run_id, repo_id = (env[key] for key in ("GITHUB_RUN_ATTEMPT", "GITHUB_RUN_ID", "GITHUB_REPOSITORY_ID"))
    digest = env["ARTIFACT_DIGEST"].removeprefix("sha256:")
    reject_unless(parse(tag) > (1, 2, 5) and SHA.fullmatch(sha) and HEX.fullmatch(digest),
                  "Expected a future canonical preview version, commit and Actions artifact digest")
    run = metadata.get("workflow_run", {})
    reject_unless(
        metadata.get("id") == int(env["ARTIFACT_ID"])
        and metadata.get("name") == f"WCleaner-Inno-Dark-{tag}-Setup-x64-UNSIGNED-publish-{attempt}"
        and metadata.get("expired") is False and metadata.get("digest") == f"sha256:{digest}"
        and type(metadata.get("size_in_bytes")) is int and 0 < metadata["size_in_bytes"] <= MAX_ZIP
        and all(run.get(key) == expected for key, expected in {
            "id": int(run_id), "repository_id": int(repo_id), "head_repository_id": int(repo_id),
            "head_branch": "main", "head_sha": sha,
        }.items()),
        "Actions artifact identity, producer, SHA or digest did not match",
    )
    return digest


def unpack_verified(metadata, archive, destination, env):
    digest = validate_artifact(metadata, env)
    reject_unless(0 < archive.stat().st_size <= MAX_ZIP, "Preview archive exceeded its byte limit")
    with archive.open("rb") as payload:
        reject_unless(hashlib.file_digest(payload, "sha256").hexdigest() == digest,
                      "Downloaded Actions archive did not match its authenticated SHA-256")
    tag = env["RELEASE_TAG"]
    version = tag[1:]
    setup = f"WCleaner-{version}-Setup-x64-UNSIGNED.exe"
    expected = {setup: MAX_ZIP, "SHA256SUMS.txt": 256, "BUILD.json": MAX_MANIFEST}
    with ZipFile(archive) as bundle:
        files = bundle.infolist()
        reject_unless(len(files) == len(expected) and {item.filename for item in files} == expected.keys(),
                      "Setup archive contained a missing, duplicate or unexpected file")
        reject_unless(all(0 < item.file_size <= expected[item.filename] and
                          not stat.S_ISLNK(item.external_attr >> 16) and not item.is_dir()
                          for item in files), "Setup archive contained an invalid file")
        build = json.loads(bundle.read("BUILD.json").decode("utf-8-sig"))
        staged = build.get("staged_payload_sha256", {})
        fields = {
            "repository": REPO, "source_sha": env["APPROVED_SHA"], "application_version": version,
            "setup_file_version": version + ".0", "release_tag": tag, "authenticode": "NotSigned",
            "status": "unsigned pre-release; standalone testing only", "publication": "github-prerelease-only",
            "run_id": env["GITHUB_RUN_ID"], "run_attempt": env["GITHUB_RUN_ATTEMPT"],
            "installer": "Inno Setup 6.7.3 / Modern Dark", "compiler_installer_sha256": COMPILER_SHA,
        }
        reject_unless(all(build.get(name) == value for name, value in fields.items())
                      and staged.keys() == EXPECTED_PAYLOAD and all(HEX.fullmatch(value) for value in staged.values()),
                      "Setup manifest was not a verified unsigned preview for this version, commit and run")
        with bundle.open(setup) as payload:
            setup_hash = hashlib.file_digest(payload, "sha256").hexdigest()
        reject_unless(build.get("sha256") == setup_hash and
                      bundle.read("SHA256SUMS.txt") == f"{setup_hash}  {setup}\n".encode("ascii"),
                      "Setup checksum did not match the manifest and checksum sidecar")
        # No extractall or executable evaluation. Only write the three already verified files.
        destination.mkdir()
        for name in sorted(expected):
            with bundle.open(name) as src, (destination / name).open("xb") as dst:
                shutil.copyfileobj(src, dst)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("destination", nargs="?", type=Path)
    args = parser.parse_args()
    metadata = json.loads(args.metadata.read_text(encoding="utf-8"))
    if args.archive and args.destination:
        unpack_verified(metadata, args.archive, args.destination, os.environ)
    elif args.archive is None and args.destination is None:
        validate_artifact(metadata, os.environ)
    else:
        parser.error("archive and destination must be supplied together")


if __name__ == "__main__":
    main()
