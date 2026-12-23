import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", "target", ".devin-files"}
# installer/bin holds build-output executables copied by installer/build.ps1;
# like target/, it is generated binary content, not source.
SKIP_PATHS = {Path("installer") / "bin"}
SKIP_SUFFIXES = {".wixpdb", ".msi", ".wixlib"}
ALLOWED = {9, 10, 13}
failures = []
# Only the embedded fonts, Windows icon and its three Store logo renditions
# are binary source assets. Pin contents, not file extensions.
FONTS = ROOT / "apps" / "desktop" / "src" / "precision" / "fonts"
STORE_LOGOS = ROOT / "installer" / "store" / "release" / "Assets"
BINARY_ASSETS = {
    ROOT / "installer" / "WCleaner.ico": "6be4c790f7249e4215f7dd98caf1b01fc81e1b99b28d793ddf02664bcad99879",
    FONTS / "Geist.ttf": "ac48de7ef1faa0a8dc131ac40077267c8ff1d23b18bc8aba0271136ca7578bae",
    FONTS / "GeistMono.ttf": "003373de8dfc4f967b6e1321cdcd738c4b559a8cebaa87248fc98f7880481109",
    FONTS / "Inter.ttf": "7fb57c83195f6c0de253b29b4b9bcc34f9d7642489effdda037bfa1a177695e4",
    STORE_LOGOS / "Square150x150Logo.png": "c31c6a23861ca45fe2623a52a23fcb3f17f19b907f3e013bbea5ee170fa82424",
    STORE_LOGOS / "Square44x44Logo.png": "568c5b5f4a3a53114df9ef43da9b2ff56ea1dfdbf67ae542be287ac1ace9cae9",
    STORE_LOGOS / "StoreLogo.png": "6df547ec1e0aa7815874eb4de7c4789670512078d741b2ea52179e13d05810da",
    ROOT / "design" / "assets" / "junk-files.png": "f7f7bad4d662a8eea90117ce9c66d01cdef2799c749bfffa4b8f544bbff0e069",
    ROOT / "website" / "assets" / "wcleaner-launch.mp4": "c42e0009b62e13b56f20e0b815f63bbc0a7652abb572cf5d4a6c6d0e59c99edf",
}
for path, digest in BINARY_ASSETS.items():
    if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
        failures.append(f"{path.relative_to(ROOT)}: missing or changed embedded asset")

for path in ROOT.rglob("*"):
    if not path.is_file() or SKIP_PARTS.intersection(path.parts):
        continue
    if any(path.relative_to(ROOT).is_relative_to(skip) for skip in SKIP_PATHS):
        continue
    if path in BINARY_ASSETS or path.suffix.lower() in SKIP_SUFFIXES:
        continue
    try:
        data = path.read_bytes()
    except OSError:
        continue
    bad = [(offset, byte) for offset, byte in enumerate(data) if byte < 32 and byte not in ALLOWED]
    if bad:
        line = data[: bad[0][0]].count(b"\n") + 1
        failures.append(f"{path.relative_to(ROOT)}:{line}: control byte 0x{bad[0][1]:02x}")
if failures:
    print("unexpected control bytes in source files:")
    print("\n".join(failures))
    sys.exit(1)
print("source control bytes ok")
