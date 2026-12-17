r"""Floating picker validation: the picker's own tray icon returns to the picker.

The picker under test creates its tray-return icon itself. This harness reads
the validation-only owner hwnd/id from the picker JSONL log, asks the shell for
the actual notification-area rectangle through the documented
Shell_NotifyIconGetRect API, minimizes the picker window, and performs a real
mouse click on the tray icon. The pass condition is the real picker window
being restored (no longer iconic). If Windows puts the icon in a collapsed
overflow slot, the harness is inconclusive rather than falsely claiming either
success or failure.
"""
import subprocess, ctypes, time, os, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
SETTINGS_ROOT = r'C:\WC20Lab\picker-settings-trayreturn'
LOG = r'C:\WC20Lab\pickerlog-trayreturn.jsonl'

u = ctypes.windll.user32
shell = ctypes.windll.shell32

# The picker is per-monitor-aware-v2 and resolves physical virtual-screen
# coordinates. The harness must click in the same coordinate space when a
# scaled/multi-monitor machine is used.
try:
    u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass


class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]


class NOTIFYICONIDENTIFIER(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('hWnd', ctypes.c_void_p),
                ('uID', ctypes.c_uint), ('guidItem', ctypes.c_byte * 16)]


def log_entries():
    if not os.path.exists(LOG):
        return []
    return [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]


def wait_for_tray_metadata(timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        for entry in log_entries():
            if entry.get('action') == 'tray_return_ready':
                return entry
            if entry.get('action') == 'tray_return_unavailable':
                raise RuntimeError('picker reported tray_return_unavailable: ' + str(entry.get('detail')))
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


def click(x, y):
    u.SetCursorPos(x, y)
    time.sleep(0.1)
    u.mouse_event(0x0002, 0, 0, 0, 0)  # left down
    time.sleep(0.08)
    u.mouse_event(0x0004, 0, 0, 0, 0)  # left up


os.makedirs(r'C:\WC20Lab', exist_ok=True)
os.makedirs(os.path.join(SETTINGS_ROOT, 'WCleaner'), exist_ok=True)
with open(os.path.join(SETTINGS_ROOT, 'WCleaner', 'settings.json'), 'w', encoding='utf-8') as settings:
    json.dump({'schema_version': 1, 'minimize_to_tray': True}, settings)
if os.path.exists(LOG):
    os.remove(LOG)

picker = None
failures = []
inconclusive = []
picker_hwnd = None
try:
    env = dict(os.environ)
    env['WCPICKER_LOG'] = LOG
    env['LOCALAPPDATA'] = SETTINGS_ROOT
    picker = subprocess.Popen([EXE, '--picker'], env=env)

    metadata = wait_for_tray_metadata()
    if metadata is None:
        failures.append('picker did not report tray_return_ready')
    else:
        deadline = time.time() + 8
        while picker_hwnd is None and time.time() < deadline:
            picker_hwnd = picker_window()
            time.sleep(0.25)
        if picker_hwnd is None:
            failures.append('picker window not found')
        else:
            owner_hwnd = int(metadata['owner_hwnd']) & 0xFFFFFFFFFFFFFFFF
            ident = NOTIFYICONIDENTIFIER()
            ident.cbSize = ctypes.sizeof(NOTIFYICONIDENTIFIER)
            ident.hWnd = owner_hwnd
            ident.uID = int(metadata['icon_id'])
            rect = RECT()
            hr = shell.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect))
            print('tray rect query hr:', hex(hr & 0xFFFFFFFF),
                  'rect:', rect.left, rect.top, rect.right, rect.bottom)
            width = rect.right - rect.left
            height = rect.bottom - rect.top
            if hr != 0:
                failures.append('shell could not locate the picker tray icon rectangle')
            elif width < 8 or height < 8:
                inconclusive.append(
                    'picker tray icon is collapsed in overflow; promote it or enable '
                    '"always show all icons" and rerun')
            else:
                SW_MINIMIZE = 6
                u.ShowWindow(picker_hwnd, SW_MINIMIZE)
                time.sleep(0.8)
                print('picker iconic before tray click:', bool(u.IsIconic(picker_hwnd)))
                click((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
                restored = False
                deadline = time.time() + 6
                while time.time() < deadline:
                    if not u.IsIconic(picker_hwnd) and u.IsWindowVisible(picker_hwnd):
                        restored = True
                        break
                    time.sleep(0.25)
                print('picker restored after tray click:', restored)
                if not restored:
                    failures.append('clicking the picker tray icon did not restore the picker window')
finally:
    if picker is not None and picker.poll() is None:
        # Close through the real window lifecycle so the tray owner is removed
        # by the same cleanup path users exercise. Terminate only as a final
        # harness fallback.
        if picker_hwnd:
            u.PostMessageW(picker_hwnd, 0x0010, 0, 0)  # WM_CLOSE
        try:
            picker.wait(timeout=5)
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
for note in inconclusive:
    print('INCONCLUSIVE:', note)
for failure in failures:
    print('FAILURE:', failure)
if failures:
    raise SystemExit(1)
if inconclusive:
    raise SystemExit(2)
print('PASS: picker tray icon restores the picker window')
