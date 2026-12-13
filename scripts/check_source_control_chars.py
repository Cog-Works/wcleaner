from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SKIP_PARTS = {".git", "target", ".devin-files"}
ALLOWED = {9, 10, 13}
failures = []
for path in ROOT.rglob("*"):
    if not path.is_file() or SKIP_PARTS.intersection(path.parts):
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
