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
# Only the embedded fonts, Windows icon, its three Store logo renditions and
# the website media are binary source assets. Pin contents, not file extensions.
FONTS = ROOT / "apps" / "desktop" / "src" / "precision" / "fonts"
STORE_LOGOS = ROOT / "installer" / "store" / "release" / "Assets"
WEBSITE = ROOT / "website" / "assets"
BINARY_ASSETS = {
    ROOT / "installer" / "WCleaner.ico": "6be4c790f7249e4215f7dd98caf1b01fc81e1b99b28d793ddf02664bcad99879",
    FONTS / "Geist.ttf": "ac48de7ef1faa0a8dc131ac40077267c8ff1d23b18bc8aba0271136ca7578bae",
    FONTS / "GeistMono.ttf": "003373de8dfc4f967b6e1321cdcd738c4b559a8cebaa87248fc98f7880481109",
    FONTS / "Inter.ttf": "7fb57c83195f6c0de253b29b4b9bcc34f9d7642489effdda037bfa1a177695e4",
    STORE_LOGOS / "Square150x150Logo.png": "c31c6a23861ca45fe2623a52a23fcb3f17f19b907f3e013bbea5ee170fa82424",
    STORE_LOGOS / "Square44x44Logo.png": "568c5b5f4a3a53114df9ef43da9b2ff56ea1dfdbf67ae542be287ac1ace9cae9",
    STORE_LOGOS / "StoreLogo.png": "6df547ec1e0aa7815874eb4de7c4789670512078d741b2ea52179e13d05810da",
    WEBSITE / "cog-works-dark.webp": "cf087861ccb0dfa0d6dbe7c7ce06806e044f10cab38d48727d36438223cb1a6d",
    WEBSITE / "cog-works-light.webp": "83914e2cae3603d736d2e7dc20b8fb9a8a493911a8586b05b4771544a6145bb6",
    WEBSITE / "junk-files-dark.webp": "19e11cc34ab3c65a1b2b1d3923811e51a56eba624448e6c40d09bbbad91fbc1c",
    WEBSITE / "junk-files-light.webp": "d1ccff60845dd150ff19942fc5755cdf6fe4f6c7194f0310d173ced4c792da8a",
    WEBSITE / "social.jpg": "6099ffc65136f7de43be62b7e52274dc1f5c0e6acb1006ee0163d64c289acac1",
    WEBSITE / "sunrise-end-dark.avif": "ae28578e627bdb05a1e75a7d4eabb0e64e9831cb685e485f53c7aa9bb353dc19",
    WEBSITE / "sunrise-end-light.avif": "072d88310589e273c6dfcd60a9e878c3dedb6ac1a13b77a20a586762f7119208",
    WEBSITE / "sunrise-end-phone-dark.avif": "8c40692da673dc71093d0bb4d9df2bbb145d8457e9eaef65cadb36bd1d15c07f",
    WEBSITE / "sunrise-end-phone-light.avif": "0652afbb6cf97f1cbecb7183c496078f35df7917fab56c31a7b35afeb2f405f3",
    WEBSITE / "sunrise-hero-dark.avif": "087e798ea213d0e5d22b0c754490c82710271d142f43025c2fd93172c5933bf4",
    WEBSITE / "sunrise-hero-light.avif": "8cb1ff8aa3d002ec4fc89d5d1ce71c8ba68d60f3f9f1dfe83edbff6ccd88dd99",
    WEBSITE / "sunrise-hero-phone-dark.avif": "dd32bd9c3cd164939da52e9e32b4501fef51063f0e541c3b6bf30389ba024355",
    WEBSITE / "sunrise-hero-phone-light.avif": "0ac443c82a2e7358ea42868cca7890f460ca197c40c1dfc0f35988e38584d5bd",
    WEBSITE / "sunrise-hero-wide-dark.avif": "e6bd190deb23c6d27488b63114865254272a980d08b6e05bf1fdb46bae6a34db",
    WEBSITE / "sunrise-hero-wide-light.avif": "599f850f1e913a061f549172fe896e90c87efa844290d8113567d5e3f323eacc",
    WEBSITE / "wcleaner-launch.mp4": "c42e0009b62e13b56f20e0b815f63bbc0a7652abb572cf5d4a6c6d0e59c99edf",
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
