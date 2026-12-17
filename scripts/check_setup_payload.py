"""Audit the actual embedded CAB. Never install the MSI or invoke its actions."""

import hashlib
import struct
from pathlib import Path
import subprocess
import tempfile

from check_win7_imports import PEFile

INSTALLER = Path(__file__).resolve().parents[1] / "installer"
WINDOWS_GUI = 2
WINDOWS_CUI = 3
# WiX exports compressed files by their MSI File IDs, not the long filenames.
PAYLOADS = {
    "DesktopFile": ("wcleaner-desktop.exe", WINDOWS_GUI),
    "CliFile": ("wcleaner-cli.exe", WINDOWS_CUI),
    "WorkerFile": ("wcleaner-elevated-worker.exe", WINDOWS_GUI),
}

# Only inbox Windows libraries and OS API-set contracts. Looking up a DLL on
# the build runner would accidentally bless its VC++ redistributable, SDK,
# SQLite or other third-party dependencies that aren't on a clean PC.
WINDOWS_DLLS = set("""
    advapi32 bcrypt bcryptprimitives cabinet cfgmgr32 comctl32 comdlg32
    combase crypt32 cryptbase cryptui d2d1 d3d11 d3d12 d3dcompiler_47 dbghelp
    dcomp dnsapi dwmapi dwrite dxgi dxguid gdi32 hid imm32 iphlpapi kernel32
    kernelbase ktmw32 mpr msi msvcrt ncrypt netapi32 normaliz ntdll ole32
    oleacc oleaut32 powrprof propsys psapi rpcrt4 secur32 setupapi shell32
    shcore shlwapi user32 userenv uxtheme version wevtapi windowscodecs
    winhttp wininet winmm winspool wintrust ws2_32 wtsapi32 uiautomationcore
""".split())


def verify_binary(pe, subsystem):
    if pe.machine != 0x8664 or pe.thunk_size != 8 or pe.subsystem != subsystem:
        raise ValueError(f"{pe.path}: unexpected PE architecture or subsystem")
    imports = {name.lower() for name, _ in pe.ordinary_imports() + pe.delay_imports()}
    for name in sorted(imports):
        inbox = name.endswith(".dll") and name[:-4] in WINDOWS_DLLS
        api_set = name.startswith(("api-ms-win-", "ext-ms-win-")) and not name.startswith("api-ms-win-crt-")
        if not (inbox or api_set):
            raise ValueError(f"{pe.path}: unbundled or unreviewed runtime import: {name}")
    return sorted(imports)


def verify_brand_icon(pe):
    """Follow the real PE resource tree; a loose .ico is not sufficient."""
    resource_rva, _ = pe.data_directory(2)
    if not resource_rva:
        raise ValueError(f"{pe.path}: missing Windows resources")
    root = pe.rva_to_offset(resource_rva)

    def lookup(table, wanted=None):
        named, numbered = struct.unpack_from("<HH", pe.data, table + 12)
        for index in range(named + numbered):
            key, offset = struct.unpack_from("<II", pe.data, table + 16 + 8 * index)
            if wanted is None or key == wanted:
                return root + (offset & 0x7fffffff)
        raise ValueError(f"{pe.path}: missing icon resource {wanted}")

    def resource(kind, identifier):
        leaf = lookup(lookup(lookup(root, kind), identifier))
        rva, size = struct.unpack_from("<II", pe.data, leaf)
        start = pe.rva_to_offset(rva)
        return pe.data[start:start + size]

    group = resource(14, 101)  # RT_GROUP_ICON, WCleaner Sweep
    reserved, kind, count = struct.unpack_from("<HHH", group)
    if reserved or kind != 1 or len(group) != 6 + 14 * count:
        raise ValueError(f"{pe.path}: invalid icon group")
    sizes = set()
    for index in range(count):
        pos = 6 + 14 * index
        width, height = group[pos:pos + 2]
        size, identifier = struct.unpack_from("<IH", group, pos + 8)
        if width != height or not size or len(resource(3, identifier)) != size:  # RT_ICON
            raise ValueError(f"{pe.path}: invalid icon image")
        sizes.add(width or 256)
    if not {16, 20, 24, 32, 40, 48, 64, 128, 256}.issubset(sizes):
        raise ValueError(f"{pe.path}: incomplete icon sizes: {sorted(sizes)}")
    return sorted(sizes)


def verify_files(extracted, staged):
    if {f.name for f in extracted.iterdir()} != set(PAYLOADS):
        raise ValueError("unexpected or missing embedded installer payload")
    for file_id, (name, subsystem) in PAYLOADS.items():
        pe = PEFile(extracted / file_id)
        digest = hashlib.sha256(pe.data).hexdigest()
        if digest != hashlib.sha256((staged / name).read_bytes()).hexdigest():
            raise ValueError(f"{name}: embedded bytes differ from the staged executable")
        imports = verify_binary(pe, subsystem)
        print(f"{name}: verified Windows icon sizes {verify_brand_icon(pe)}")
        print(f"{name}: SHA256={digest}, subsystem={subsystem}, DLLs={', '.join(imports)}")


def main():
    with tempfile.TemporaryDirectory(prefix="wcleaner-setup-") as tmp:
        work = Path(tmp)
        subprocess.run([
            "wix", "msi", "decompile", str(INSTALLER / "wcleaner.msi"),
            "-x", str(work / "extracted"), "-o", str(work / "layout.wxs"),
        ], check=True)
        verify_files(work / "extracted" / "File", INSTALLER / "bin")


if __name__ == "__main__":
    main()
