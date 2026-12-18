"""Audit the exact staged x64 Inno preview payload without installing the output."""
import argparse
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_setup_payload import PAYLOADS, PEFile, verify_binary, verify_brand_icon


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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path)
    audit(parser.parse_args().payload)
