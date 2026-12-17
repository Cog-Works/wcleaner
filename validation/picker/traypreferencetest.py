r"""Floating picker validation: the tray-return icon follows the settings file.

Each leg runs with an isolated LOCALAPPDATA tree containing only a synthetic
validated settings document. The disabled leg must log tray_return_disabled;
the enabled leg must log tray_return_ready with owner/icon metadata. The
harness closes real picker windows through WM_CLOSE where possible so the
enabled icon is removed by the ordinary lifecycle.
"""
import subprocess, ctypes, time, os, json

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
LOG = r'C:\WC20Lab\pickerlog-traypreference.jsonl'
SETTINGS_ROOT = r'C:\WC20Lab\picker-settings-traypreference'

u = ctypes.windll.user32


def write_preference(enabled):
    os.makedirs(os.path.join(SETTINGS_ROOT, 'WCleaner'), exist_ok=True)
    path = os.path.join(SETTINGS_ROOT, 'WCleaner', 'settings.json')
    with open(path, 'w', encoding='utf-8') as settings:
        json.dump({'schema_version': 1, 'minimize_to_tray': enabled}, settings)


def entries():
    if not os.path.exists(LOG):
        return []
    return [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]


def wait_for_action(action, timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for entry in entries():
            if entry.get('action') == action:
                return entry
        time.sleep(0.25)
    return None


def picker_window():
    buf = ctypes.create_unicode_buffer(256)
    hits = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(hwnd, lp):
        if u.IsWindowVisible(hwnd):
            u.GetWindowTextW(hwnd, buf, 256)
            if buf.value == 'WCleaner Picker':
                hits.append(hwnd)
        return True

    u.EnumWindows(cb, None)
    return hits[0] if hits else None


def close_picker(process):
    hwnd = picker_window()
    if hwnd:
        u.PostMessageW(hwnd, 0x0010, 0, 0)  # WM_CLOSE
    try:
        process.wait(timeout=4)
    except Exception:
        try:
            process.terminate()
            process.wait(timeout=4)
        except Exception:
            try:
                process.kill()
            except Exception:
                pass


def launch(enabled):
    write_preference(enabled)
    if os.path.exists(LOG):
        os.remove(LOG)
    env = dict(os.environ)
    env['WCPICKER_LOG'] = LOG
    env['LOCALAPPDATA'] = SETTINGS_ROOT
    process = subprocess.Popen([EXE, '--picker'], env=env)
    try:
        expected = 'tray_return_ready' if enabled else 'tray_return_disabled'
        entry = wait_for_action(expected)
        return entry, entries()
    finally:
        close_picker(process)


os.makedirs(r'C:\WC20Lab', exist_ok=True)
failures = []

disabled_entry, disabled_entries = launch(False)
print('disabled preference action:', disabled_entry and disabled_entry.get('action'))
if disabled_entry is None:
    failures.append('disabled picker did not log tray_return_disabled')
if any(entry.get('action') == 'tray_return_ready' for entry in disabled_entries):
    failures.append('disabled picker still created tray-return metadata')

enabled_entry, _ = launch(True)
print('enabled preference action:', enabled_entry and enabled_entry.get('action'))
if enabled_entry is None:
    failures.append('enabled picker did not log tray_return_ready')
elif not enabled_entry.get('owner_hwnd') or enabled_entry.get('icon_id') is None:
    failures.append('enabled picker tray metadata lacked owner hwnd or icon id')

for failure in failures:
    print('FAILURE:', failure)
if failures:
    raise SystemExit(1)
print('PASS: picker tray-return icon follows the isolated minimize_to_tray preference')
