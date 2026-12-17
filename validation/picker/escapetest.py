r"""Floating picker validation: real Escape input closes through the window lifecycle.

The picker is launched with its validation log enabled, focused with a real
mouse click, and sent a real Escape key press/release. Passing requires the
process to exit and the picker-owned notification-area icon to disappear. The
second leg proves Escape did not bypass `on_closed` cleanup: tray-return
ownership is removed instead of leaving a phantom shell icon.
"""
import subprocess, ctypes, time, os, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
SETTINGS_ROOT = r'C:\WC20Lab\picker-settings-escape'
LOG = r'C:\WC20Lab\pickerlog-escape.jsonl'

u = ctypes.windll.user32
shell = ctypes.windll.shell32


class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]


class NOTIFYICONIDENTIFIER(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('hWnd', ctypes.c_void_p),
                ('uID', ctypes.c_uint), ('guidItem', ctypes.c_byte * 16)]


def entries():
    if not os.path.exists(LOG):
        return []
    return [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]


def wait_tray_metadata(timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for entry in entries():
            if entry.get('action') == 'tray_return_ready':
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


def tray_icon_query(owner_hwnd, icon_id):
    ident = NOTIFYICONIDENTIFIER()
    ident.cbSize = ctypes.sizeof(NOTIFYICONIDENTIFIER)
    ident.hWnd = int(owner_hwnd) & 0xFFFFFFFFFFFFFFFF
    ident.uID = int(icon_id)
    rect = RECT()
    return shell.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect))


os.makedirs(r'C:\WC20Lab', exist_ok=True)
os.makedirs(os.path.join(SETTINGS_ROOT, 'WCleaner'), exist_ok=True)
with open(os.path.join(SETTINGS_ROOT, 'WCleaner', 'settings.json'), 'w', encoding='utf-8') as settings:
    json.dump({'schema_version': 1, 'minimize_to_tray': True}, settings)
if os.path.exists(LOG):
    os.remove(LOG)

picker = None
picker_hwnd = None
failures = []
try:
    env = dict(os.environ)
    env['WCPICKER_LOG'] = LOG
    env['LOCALAPPDATA'] = SETTINGS_ROOT
    picker = subprocess.Popen([EXE, '--picker'], env=env)
    metadata = wait_tray_metadata()
    if metadata is None:
        failures.append('picker did not report tray_return_ready')
    deadline = time.time() + 8
    while time.time() < deadline and picker_hwnd is None:
        picker_hwnd = picker_window()
        time.sleep(0.25)
    if picker_hwnd is None:
        failures.append('picker window not found')
    elif metadata is not None:
        hr_before = tray_icon_query(metadata['owner_hwnd'], metadata['icon_id'])
        print('tray icon present before Escape:', hr_before == 0)
        if hr_before != 0:
            failures.append('picker tray icon was not queryable before Escape')

        rect = RECT()
        u.GetWindowRect(picker_hwnd, ctypes.byref(rect))
        # Focus through real input on the native title bar, then inject the
        # real Escape press/release. No direct close message is used for the
        # evidence leg.
        u.SetCursorPos((rect.left + rect.right) // 2, rect.top + 12)
        time.sleep(0.1)
        u.mouse_event(0x0002, 0, 0, 0, 0)
        time.sleep(0.06)
        u.mouse_event(0x0004, 0, 0, 0, 0)
        time.sleep(0.5)
        u.keybd_event(0x1B, 0, 0, 0)  # VK_ESCAPE down
        time.sleep(0.08)
        u.keybd_event(0x1B, 0, 2, 0)  # key up

        deadline = time.time() + 7
        while time.time() < deadline and picker.poll() is None:
            time.sleep(0.25)
        print('picker exited after Escape:', picker.poll() is not None)
        if picker.poll() is None:
            failures.append('real Escape input did not close the picker')
        else:
            deadline = time.time() + 5
            hr_after = 0
            while time.time() < deadline:
                hr_after = tray_icon_query(metadata['owner_hwnd'], metadata['icon_id'])
                if hr_after != 0:
                    break
                time.sleep(0.25)
            print('tray icon removed after Escape close:', hr_after != 0)
            if hr_after == 0:
                failures.append('picker tray icon remained queryable after Escape close')
finally:
    if picker is not None and picker.poll() is None:
        if picker_hwnd:
            u.PostMessageW(picker_hwnd, 0x0010, 0, 0)  # WM_CLOSE cleanup fallback
        try:
            picker.wait(timeout=4)
        except Exception:
            try:
                picker.terminate()
                picker.wait(timeout=4)
            except Exception:
                try:
                    picker.kill()
                except Exception:
                    pass

print('cleanup done')
for failure in failures:
    print('FAILURE:', failure)
if failures:
    raise SystemExit(1)
print('PASS: Escape closes the picker and tray-return cleanup runs')
