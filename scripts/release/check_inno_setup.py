"""Audit the exact staged x64 Inno preview payload without installing the output."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_setup_payload import PAYLOADS, WINDOWS_GUI, PEFile, verify_binary, verify_brand_icon


def audit(payload):
    expected = {name: subsystem for name, subsystem in PAYLOADS.values()}
    if {file.name for file in payload.iterdir() if file.is_file()} != set(expected):
        raise ValueError("Unexpected or missing standalone Setup input")
    for name, subsystem in expected.items():
        item = payload / name
        if item.is_symlink():
            raise ValueError("Setup input must not be a symbolic link")
        pe = PEFile(item)
        verify_binary(pe, subsystem)
        print(f"{name}: verified Sweep icon sizes {verify_brand_icon(pe)}")


def audit_window(window, inner):
    pe = PEFile(window)
    verify_binary(pe, WINDOWS_GUI)
    installer = inner.read_bytes()
    if not installer.startswith(b"MZ") or installer not in window.read_bytes():
        raise ValueError("The setup window does not embed exactly this installer")
    print(f"{window.name}: verified embedded installer and Sweep icon sizes {verify_brand_icon(pe)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path, nargs="?")
    parser.add_argument("--window", type=Path, nargs=2, metavar=("SETUP", "INSTALLER"))
    args = parser.parse_args()
    if (args.payload is None) == (args.window is None):
        parser.error("name either the payload folder or the setup window and its installer")
    if args.window:
        audit_window(*args.window)
    else:
        audit(args.payload)
