#!/usr/bin/env python3
"""Conservative Windows 7 loader-import qualification for PE binaries.

The checker is intentionally small and dependency-free. It validates ordinary
startup imports; delay-load imports are reported separately because they do not
block process startup but still require runtime feature gating on legacy OS
images. This is a loader-evidence gate, not proof that the application works on
Windows 7.
"""

import argparse
import json
import struct
import sys
from pathlib import Path

PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B
DELAY_IMPORT_ATTRIBUTES_RVA = 1

STARTUP_BLOCKED_DLLS = {
    "combase.dll",
    "ucrtbase.dll",
}
STARTUP_BLOCKED_DLL_PREFIXES = (
    "api-ms-win-core-winrt",
    "api-ms-win-crt-",
    "msvcp",
    "vcruntime",
)
STARTUP_BLOCKED_FUNCTIONS = {
    "CreateDXGIFactory2",
    "CoIncrementMTAUsage",
    "DCompositionCreateDevice",
    "GetDpiForWindow",
    "GetPointerType",
    "GetSystemMetricsForDpi",
    "GetSystemTimePreciseAsFileTime",
    "RoGetActivationFactory",
    "RoInitialize",
    "RoOriginateErrorW",
}


class PEFormatError(ValueError):
    pass


class PEFile:
    def __init__(self, path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        self._parse_headers()

    def _parse_headers(self):
        data = self.data
        if len(data) < 0x40:
            raise PEFormatError("file is too small to be a PE binary")
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset:pe_offset + 4] != b"PE\0\0":
            raise PEFormatError("missing PE signature")
        section_count = struct.unpack_from("<H", data, pe_offset + 6)[0]
        optional_size = struct.unpack_from("<H", data, pe_offset + 20)[0]
        optional_offset = pe_offset + 24
        magic = struct.unpack_from("<H", data, optional_offset)[0]
        if magic == PE32_PLUS_MAGIC:
            data_directory_offset = optional_offset + 112
            self.thunk_size = 8
            self.ordinal_flag = 1 << 63
            self.image_base = struct.unpack_from("<Q", data, optional_offset + 24)[0]
        elif magic == PE32_MAGIC:
            data_directory_offset = optional_offset + 96
            self.thunk_size = 4
            self.ordinal_flag = 1 << 31
            self.image_base = struct.unpack_from("<I", data, optional_offset + 28)[0]
        else:
            raise PEFormatError(f"unknown PE optional-header magic 0x{magic:x}")
        self.data_directory_offset = data_directory_offset
        self.sections = []
        section_offset = optional_offset + optional_size
        for index in range(section_count):
            offset = section_offset + index * 40
            name = data[offset:offset + 8].split(b"\0")[0].decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from(
                "<IIII", data, offset + 8
            )
            self.sections.append((name, virtual_address, virtual_size, raw_offset, raw_size))

    def data_directory(self, index):
        return struct.unpack_from("<II", self.data, self.data_directory_offset + index * 8)

    def rva_to_offset(self, rva):
        for _name, virtual_address, virtual_size, raw_offset, raw_size in self.sections:
            if virtual_address <= rva < virtual_address + max(virtual_size, raw_size):
                return raw_offset + (rva - virtual_address)
        raise PEFormatError(f"RVA 0x{rva:x} is not mapped by any section")

    def read_c_string(self, offset):
        end = self.data.index(b"\0", offset)
        return self.data[offset:end].decode("ascii", "replace")

    def read_thunks(self, thunk_rva):
        offset = self.rva_to_offset(thunk_rva)
        names = []
        while True:
            if self.thunk_size == 8:
                value = struct.unpack_from("<Q", self.data, offset)[0]
            else:
                value = struct.unpack_from("<I", self.data, offset)[0]
            if value == 0:
                return names
            if value & self.ordinal_flag:
                names.append("#" + str(value & 0xFFFF))
            else:
                names.append(self.read_c_string(self.rva_to_offset(value) + 2))
            offset += self.thunk_size

    def ordinary_imports(self):
        import_rva, _size = self.data_directory(1)
        if not import_rva:
            return []
        result = []
        offset = self.rva_to_offset(import_rva)
        while True:
            original, _timestamp, _forwarder, name_rva, first = struct.unpack_from(
                "<IIIII", self.data, offset
            )
            if not any((original, name_rva, first)):
                return result
            dll = self.read_c_string(self.rva_to_offset(name_rva))
            result.append((dll, sorted(self.read_thunks(original or first))))
            offset += 20

    def delay_imports(self):
        delay_rva, _size = self.data_directory(13)
        if not delay_rva:
            return []
        result = []
        offset = self.rva_to_offset(delay_rva)
        while True:
            attributes, name_rva, _hmod, _iat, import_names, _bound, _unload, _timestamp = (
                struct.unpack_from("<IIIIIIII", self.data, offset)
            )
            if not any((attributes, name_rva, _iat, import_names)):
                return result
            if not attributes & DELAY_IMPORT_ATTRIBUTES_RVA:
                raise PEFormatError("legacy non-RVA delay-import descriptors are unsupported")
            dll = self.read_c_string(self.rva_to_offset(name_rva))
            result.append((dll, sorted(self.read_thunks(import_names or _iat))))
            offset += 32


def import_report(path):
    pe = PEFile(path)
    ordinary = pe.ordinary_imports()
    delayed = pe.delay_imports()
    findings = []
    for dll, names in ordinary:
        lowered = dll.lower()
        if lowered in STARTUP_BLOCKED_DLLS or lowered.startswith(STARTUP_BLOCKED_DLL_PREFIXES):
            findings.append({
                "kind": "startup-blocked-dll",
                "dll": dll,
                "detail": "ordinary import can prevent process startup on a Windows 7 image",
            })
        for function in sorted(set(names).intersection(STARTUP_BLOCKED_FUNCTIONS)):
            findings.append({
                "kind": "startup-blocked-function",
                "dll": dll,
                "function": function,
                "detail": "ordinary import is newer than Windows 7 or has unverified legacy availability",
            })
    return {
        "path": str(path),
        "ordinary_imports": {dll: names for dll, names in ordinary},
        "delay_imports": {dll: names for dll, names in delayed},
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument(
        "--require-delayed",
        action="append",
        default=[],
        metavar="DLL",
        help="require a delay-load import for DLL in every binary",
    )
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args()

    reports = []
    failures = []
    for binary in args.binaries:
        try:
            report = import_report(binary)
        except (OSError, PEFormatError, struct.error, ValueError) as error:
            failures.append(f"{binary}: import parse failed: {error}")
            continue
        reports.append(report)
        for finding in report["findings"]:
            location = finding["dll"]
            if "function" in finding:
                location += "!" + finding["function"]
            failures.append(f"{binary}: {finding['kind']}: {location}")
        delayed = {dll.lower() for dll in report["delay_imports"]}
        for required in args.require_delayed:
            if required.lower() not in delayed:
                failures.append(f"{binary}: required delay-load import missing: {required}")

    if args.json:
        print(json.dumps({"binaries": reports, "failures": failures}, indent=2))
    else:
        for report in reports:
            ordinary_count = sum(len(names) for names in report["ordinary_imports"].values())
            delayed_count = sum(len(names) for names in report["delay_imports"].values())
            print(
                f"{report['path']}: ordinary dlls={len(report['ordinary_imports'])} "
                f"imports={ordinary_count}; delay dlls={len(report['delay_imports'])} "
                f"imports={delayed_count}"
            )
        for failure in failures:
            print(failure, file=sys.stderr)
    if failures:
        return 1
    if not args.json:
        print("win7 startup-import qualification passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
