"""Stage and verify WCleaner lab or Store-draft MSIX packages; never install them."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tomllib
import xml.etree.ElementTree as ET
import zipfile
import zlib
from release_version import view

PUBLISHER = "CN=BC988B44-BA0F-4E76-A8FE-9A1D2531F890"
EXES = ("wcleaner-desktop.exe", "wcleaner-cli.exe", "wcleaner-elevated-worker.exe")
LOGOS = {"StoreLogo.png": 50, "Square150x150Logo.png": 150, "Square44x44Logo.png": 44}
ROOT = Path(__file__).resolve().parents[2]
LAB_MANIFEST = Path("installer/store/AppxManifest.xml")
STORE = Path("installer/store/release")


def need(condition, error):
    if not condition:
        raise ValueError(error)


def info(source, channel="lab"):
    need(channel in ("lab", "store"), "Unknown package channel")
    sha = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    expected = os.environ.get("PRODUCT_SOURCE_SHA", "")
    lane = os.environ.get("PRODUCT_SOURCE_LANE", "")
    need(re.fullmatch(r"[0-9a-f]{40}", expected) and sha == expected,
         "Checkout does not match the requested immutable CI revision")
    need(lane in ("pr-head", "protected-main"), "Unknown source lane")
    version = tomllib.loads((source / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if channel == "store":
        need(source.resolve() == ROOT, "The checkout must contain the running packaging code")
        tag = os.environ.get("RELEASE_TAG", "")
        event, ref = os.environ.get("GITHUB_EVENT_NAME"), os.environ.get("GITHUB_REF")
        valid_source = ((event == "workflow_dispatch" and ref == "refs/heads/main"
                         and os.environ.get("GITHUB_REF_PROTECTED") == "true")
                        or (event == "push" and ref == f"refs/tags/{tag}"))
        need(lane == "protected-main" and valid_source
             and os.environ.get("GITHUB_REPOSITORY") == "suryavamsi6/wcleaner",
             "Store package requires reviewed protected-main release provenance")
        need(sha == os.environ.get("GITHUB_SHA") == os.environ.get("PRODUCT_REQUESTED_SHA"),
             "Store request, CI event, and checkout do not name the same source")
        clean = subprocess.check_output(
            ["git", "-C", str(source), "status", "--porcelain", "--untracked-files=no"], text=True,
        )
        need(all(line[3:] in ("Cargo.toml", "Cargo.lock") and line[:3] == " M "
                 for line in clean.splitlines()), "Unexpected Store source modifications")
        need(all((source / path).read_bytes() == expected for path, expected in view(tag, source).items()),
             "Store release version/authored Cargo inputs are inconsistent")
    raw = (ROOT / (STORE / "AppxManifest.xml" if channel == "store" else LAB_MANIFEST)).read_bytes()
    if channel == "store":
        template = ET.fromstring(raw)
        base_msix = template.find("{*}Identity").attrib["Version"]
        base_app = template.find(".//{*}VisualElements").attrib["Description"]
        expected = f'WCleaner {base_msix.removesuffix(".0")} (MSIX {base_msix})'
        need(base_app == expected, "Store template description and identity disagree")
        raw = raw.replace(f'Version="{base_msix}"'.encode(), f'Version="{version}.0"'.encode(), 1)
        raw = raw.replace(base_app.encode(), f'WCleaner {version} (MSIX {version}.0)'.encode(), 1)
    doc = ET.fromstring(raw)
    ident = doc.find("{*}Identity").attrib
    parts = re.fullmatch(r"([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0", ident["Version"])
    need(parts and all(int(i) <= 65535 for i in parts.groups()), "MSIX version violates Store format")
    need(ident["Name"] == "CogWorks.WCleaner" and ident["Publisher"] == PUBLISHER
         and ident["ProcessorArchitecture"] == "x64"
         and doc.findtext(".//{*}PublisherDisplayName") == "Cog Works", "Identity/architecture changed")
    visual = doc.find(".//{*}VisualElements")
    need(visual.attrib["Description"] == f"WCleaner {version} (MSIX {ident['Version']})",
         "Displayed application and package versions are inconsistent")
    metadata = {"source_sha": sha, "source_lane": lane, "store_channel": True,
                "application_version": version, "package_version": ident["Version"],
                "status": "unsigned lab candidate; no runtime or certification assurance"}
    if channel == "store":
        need(ident["Version"] == version + ".0", "Store and standalone versions must agree")
        lab_version = ET.parse(ROOT / LAB_MANIFEST).getroot().find("{*}Identity").attrib["Version"]
        need(tuple(map(int, ident["Version"].split("."))) > tuple(map(int, lab_version.split("."))),
             "Store draft package version must be newer than the lab candidate")
        metadata.update(
            package_kind="store-draft",
            package_identity=ident["Name"],
            publisher=ident["Publisher"],
            architecture=ident["ProcessorArchitecture"],
            source_ref="refs/heads/main",
            release_tag=tag,
            source_tree=subprocess.check_output(
                ["git", "-C", str(source), "rev-parse", "HEAD^{tree}"], text=True,
            ).strip(),
            workflow_run_id=os.environ.get("GITHUB_RUN_ID"),
            workflow_run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT"),
            status="unsigned for Store draft; not uploaded, signed, submitted, or certified",
        )
    return raw, metadata


def logo(side):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    def pixel(x, y):
        x, y = x * 100 // side, y * 100 // side
        color = (224, 237, 253) if (18 <= x < 37 or 45 <= x < 63) and (25 <= y < 45 or 55 <= y < 74) else (21, 34, 56)
        return bytes(color)
    pixels = b"".join(b"\0" + b"".join(pixel(x, y) for x in range(side)) for y in range(side))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", side, side, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(pixels)) + chunk(b"IEND", b""))


def store_logo(name, side):
    content = (ROOT / STORE / "Assets" / name).read_bytes()
    need(content[:16] == b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR"
         and len(content) >= 33
         and struct.unpack(">II", content[16:24]) == (side, side)
         and content[24:26] == b"\x08\x06", f"Wrong Store logo format or size: {name}")
    return content


def payload(source, channel="lab"):
    manifest, metadata = info(source, channel)
    files = {"AppxManifest.xml": manifest}
    files.update({f"Assets/{path}": store_logo(path, size) if channel == "store" else logo(size)
                  for path, size in LOGOS.items()})
    for name in EXES:
        data = (source / "target/x86_64-pc-windows-msvc/release" / name).read_bytes()
        need(len(data) > 512 and data[:2] == b"MZ", f"Bad executable {name}")
        off = int.from_bytes(data[60:64], "little")
        need(64 <= off <= len(data) - 26 and data[off:off + 6] == bytes.fromhex("504500006486")
             and data[off + 24:off + 26] == bytes.fromhex("0b02"), f"Not x64 PE {name}")
        files[name] = data
    return files, metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["stage", "verify", "version"])
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path, nargs="?")
    parser.add_argument("--channel", choices=["lab", "store"], default="lab")
    args = parser.parse_args()
    if args.action == "version":
        need(args.target is None, "version does not accept a target")
        print(info(args.source, args.channel)[1]["package_version"])
        return
    need(args.target is not None, "stage and verify require a target")
    files, metadata = payload(args.source, args.channel)
    if args.channel == "store" and args.action == "verify":
        name = f"WCleaner-{metadata['package_version']}-x64.msix"
        need(args.target.name == name, f"Store package must be named {name}")
    if args.action == "stage":
        args.target.mkdir(parents=True, exist_ok=False)
        for name, content in files.items():
            path = args.target / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        return
    with zipfile.ZipFile(args.target) as archive:
        expected = set(files) | {"AppxBlockMap.xml", "[Content_Types].xml"}
        names = archive.namelist()
        need(len(names) == len(expected) and set(names) == expected, "Unexpected/duplicate files or signature")
        for name, content in files.items():
            need(archive.read(name) == content, f"Packaged bytes differ for {name}")
        if args.channel == "store":
            blocks = ET.fromstring(archive.read("AppxBlockMap.xml"))
            types = ET.fromstring(archive.read("[Content_Types].xml"))
            need(blocks.tag == "{http://schemas.microsoft.com/appx/2010/blockmap}BlockMap"
                 and types.tag == "{http://schemas.openxmlformats.org/package/2006/content-types}Types",
                 "Invalid MSIX package metadata")
            indexed = {item.attrib["Name"].replace("\\", "/"): int(item.attrib["Size"])
                       for item in blocks.findall("{*}File")}
            need(all(indexed.get(name) == len(content) for name, content in files.items()
                     if name != "AppxManifest.xml"), "MSIX block map does not describe the package payload")
            metadata["payload_sha256"] = {
                name: hashlib.sha256(content).hexdigest() for name, content in files.items()
            }
            metadata["package_file"] = args.target.name
            metadata["package_bytes"] = args.target.stat().st_size
    with args.target.open("rb") as stream:
        metadata["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    (args.target.parent / "BUILD.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metadata))


if __name__ == "__main__":
    main()
