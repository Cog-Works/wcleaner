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
    WEBSITE / "junk-files-dark-2x.webp": "404ddd94e3aa9c271deeac55abd760d84fe7eb51e78fb5a8b389343440fe495e",
    WEBSITE / "junk-files-dark.webp": "e4b0c7f67aa8591a78843572d2675c4020a20b68d98dcbda0284530754580a3e",
    WEBSITE / "junk-files-light-2x.webp": "fcbf887e8ed74e7709215b5f39dfa4a8a21188dc6608063ededd599cbd4dd7bc",
    WEBSITE / "junk-files-light.webp": "7e70ad65f4864721182aea103937c7d4e0a5bc23c6b2b566e6df3f05ba78acfa",
    WEBSITE / "social.jpg": "e13aa803195a366c856ce61c5beef2a7cffb99b4e20daeb5e55946b2694e26b8",
    WEBSITE / "sunrise-end-dark.avif": "ae28578e627bdb05a1e75a7d4eabb0e64e9831cb685e485f53c7aa9bb353dc19",
    WEBSITE / "sunrise-end-light.avif": "66ccc20f866b25b7a5ba5ef9d6f35c8ee161a70d163bf7915ca33fa6ae2c576e",
    WEBSITE / "sunrise-end-phone-dark.avif": "8c40692da673dc71093d0bb4d9df2bbb145d8457e9eaef65cadb36bd1d15c07f",
    WEBSITE / "sunrise-end-phone-light.avif": "04840a027eaed7b3706397ce68730a73e2fb3767c5e84cb6837ca6bacf3bb815",
    WEBSITE / "sunrise-hero-dark.avif": "087e798ea213d0e5d22b0c754490c82710271d142f43025c2fd93172c5933bf4",
    WEBSITE / "sunrise-hero-light.avif": "216cfcfac66756c4a07d04975393607546943edc03e847b0759c8a5189b61beb",
    WEBSITE / "sunrise-hero-phone-dark.avif": "dd32bd9c3cd164939da52e9e32b4501fef51063f0e541c3b6bf30389ba024355",
    WEBSITE / "sunrise-hero-phone-light.avif": "608e783df69ff741f61be95cf77981c70ee289d517581ed9f03ed70e3b0e5eb0",
    WEBSITE / "sunrise-hero-wide-dark.avif": "e6bd190deb23c6d27488b63114865254272a980d08b6e05bf1fdb46bae6a34db",
    WEBSITE / "sunrise-hero-wide-light.avif": "d1791c72c0117a232974148e7e05878cdbc006029c26e710296fd6b69b405307",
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
