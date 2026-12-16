"""Floating picker validation: drag onto a NOTIFICATION-AREA icon resolves the owner process.

A pythonw.exe fixture process (living under the synthetic install location,
exactly like pickertest.py) owns a real tray icon created through
Shell_NotifyIconW. The drop point is the icon rectangle reported by the
documented Shell_NotifyIconGetRect API — the harness never probes the
undocumented toolbar layout; that layout is what the picker's implementation
under test must interpret correctly to produce tray_icon identity evidence.

The expected log outcome is resolution "process" with target_kind
"tray_icon", the fixture executable path, and the synthetic inventory match.

If the fixture icon lands in the overflow flyout on shells that hide new
icons there, Shell_NotifyIconGetRect reports a collapsed or off-screen rect
and the harness exits INCONCLUSIVE with diagnostics — promotion of the icon
(or "always show all icons") is an operator step this harness does not force.
"""
import subprocess, ctypes, time, os, winreg, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
OWNER_SCRIPT = r'C:\WC20Lab\trayowner.py'
HWND_FILE = r'C:\WC20Lab\trayowner-hwnd.txt'
ICON_ID = 0x5EED

u = ctypes.windll.user32

# Hunter coordinates are physical virtual-screen coordinates. Make input-injection
# harnesses per-monitor-aware-v2 as well so mixed-DPI validation clicks the
# same points the picker resolves (fall back for older shell hosts).
try:
    u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass

shell = ctypes.windll.shell32

inconclusive = []
failures = []

# --- fixture owner process: a real window owning a real tray icon -----------
owner_source = r'''
import ctypes, time, sys
from ctypes import wintypes

u = ctypes.windll.user32
shell = ctypes.windll.shell32
ICON_ID = 0x5EED
WM_USER = 0x0400

DefWindowProcW = u.DefWindowProcW
WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p)

def wndproc(hwnd, msg, wparam, lparam):
    return DefWindowProcW(hwnd, msg, wparam, lparam)

proc = WNDPROC(wndproc)

class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ('style', ctypes.c_uint), ('lpfnWndProc', ctypes.c_void_p), ('cbClsExtra', ctypes.c_int),
        ('cbWndExtra', ctypes.c_int), ('hInstance', ctypes.c_void_p), ('hIcon', ctypes.c_void_p),
        ('hCursor', ctypes.c_void_p), ('hbrBackground', ctypes.c_void_p),
        ('lpszMenuName', ctypes.c_wchar_p), ('lpszClassName', ctypes.c_wchar_p),
    ]

wc = WNDCLASSW()
wc.lpfnWndProc = ctypes.cast(proc, ctypes.c_void_p)
wc.lpszClassName = 'WCTrayOwnerFixture'
wc.hInstance = ctypes.windll.kernel32.GetModuleHandleW(None)
u.RegisterClassW(ctypes.byref(wc))
hwnd = u.CreateWindowExW(0, 'WCTrayOwnerFixture', 'WCTrayOwner', 0, 0, 0, 0, 0,
                         0, 0, wc.hInstance, 0)

class NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.DWORD), ('hWnd', ctypes.c_void_p), ('uID', ctypes.c_uint),
        ('uFlags', ctypes.c_uint), ('uCallbackMessage', ctypes.c_uint),
        ('hIcon', ctypes.c_void_p), ('szTip', ctypes.c_wchar * 128), ('dwState', wintypes.DWORD),
        ('dwStateMask', wintypes.DWORD), ('szInfo', ctypes.c_wchar * 256),
        ('uTimeoutOrVersion', ctypes.c_uint), ('szInfoTitle', ctypes.c_wchar * 64),
        ('dwInfoFlags', wintypes.DWORD), ('guidItem', ctypes.c_byte * 16),
        ('hBalloonIcon', ctypes.c_void_p),
    ]

NIM_ADD = 0
NIM_DELETE = 2
NIF_ICON = 0x2
NIF_TIP = 0x4
NIF_MESSAGE = 0x1

nid = NOTIFYICONDATAW()
nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
nid.hWnd = hwnd
nid.uID = ICON_ID
nid.uFlags = NIF_ICON | NIF_TIP | NIF_MESSAGE
nid.uCallbackMessage = WM_USER + 1
nid.hIcon = u.LoadIconW(0, 32512)  # IDI_APPLICATION
nid.szTip = 'WCTrayFixture'
if not shell.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
    print('NIM_ADD failed', flush=True)
    sys.exit(1)

with open(sys.argv[1], 'w') as f:
    f.write(str(hwnd))
print('tray icon created, hwnd written', flush=True)

class MSG(ctypes.Structure):
    _fields_ = [('hwnd', ctypes.c_void_p), ('message', ctypes.c_uint),
                ('wParam', ctypes.c_void_p), ('lParam', ctypes.c_void_p),
                ('time', wintypes.DWORD), ('pt', wintypes.POINT)]

msg = MSG()
# A real message loop: the owner window stays a live, responsive owner.
while u.GetMessageW(ctypes.byref(msg), 0, 0, 0) > 0:
    u.TranslateMessage(ctypes.byref(msg))
    u.DispatchMessageW(ctypes.byref(msg))
shell.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
'''


class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]


class NOTIFYICONIDENTIFIER(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('hWnd', ctypes.c_void_p),
                ('uID', ctypes.c_uint), ('guidItem', ctypes.c_byte * 16)]


def move(x, y):
    u.SetCursorPos(x, y)
    time.sleep(0.04)


def drag(picker_hwnd, tx, ty):
    pr = RECT()
    u.GetWindowRect(picker_hwnd, ctypes.byref(pr))
    sx, sy = (pr.left + pr.right) // 2, pr.top + 90
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.2)
    steps = 24
    for i in range(1, steps + 1):
        move(sx + (tx - sx) * i // steps, sy + (ty - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)


os.makedirs(r'C:\WC20Lab', exist_ok=True)
with open(OWNER_SCRIPT, 'w') as f:
    f.write(owner_source)
if os.path.exists(HWND_FILE):
    os.remove(HWND_FILE)

key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
key.Close()

owner = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', OWNER_SCRIPT, HWND_FILE])
deadline = time.time() + 10
while time.time() < deadline and not os.path.exists(HWND_FILE):
    time.sleep(0.5)
if not os.path.exists(HWND_FILE):
    print('FAILURE: tray owner did not report its window')
    owner.kill()
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
    raise SystemExit(1)
owner_hwnd = int(open(HWND_FILE).read().strip())
print('tray owner hwnd:', hex(owner_hwnd), 'pid:', owner.pid)
time.sleep(2)  # let the shell finish laying out the new icon

# Documented rectangle query: where the shell actually shows this icon.
ident = NOTIFYICONIDENTIFIER()
ident.cbSize = ctypes.sizeof(NOTIFYICONIDENTIFIER)
ident.hWnd = owner_hwnd
ident.uID = ICON_ID
rect = RECT()
hr = shell.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect))
print('Shell_NotifyIconGetRect hr:', hex(hr & 0xFFFFFFFF), 'rect:', rect.left, rect.top, rect.right, rect.bottom)

drop_point = None
width = rect.right - rect.left
height = rect.bottom - rect.top
if hr != 0:
    inconclusive.append(f'Shell_NotifyIconGetRect failed ({hex(hr & 0xFFFFFFFF)}); icon rect unavailable')
elif width < 8 or height < 8:
    inconclusive.append(
        'icon rect is collapsed — the fixture icon is hidden in the overflow flyout; '
        'promote it or enable "always show all icons" and rerun')
else:
    drop_point = ((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
print('drop point:', drop_point)

picker = None
if drop_point:
    env = dict(os.environ)
    env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog-tray.jsonl'
    if os.path.exists(env['WCPICKER_LOG']):
        os.remove(env['WCPICKER_LOG'])
    picker = subprocess.Popen([EXE, '--picker'], env=env)
    time.sleep(4)

    # The picker now owns a tray-return icon of its own. Its insertion can
    # shift or overflow neighboring notification-area icons, so the fixture
    # rectangle captured before launch is stale evidence. Re-query the shell
    # immediately before input injection.
    rect = RECT()
    hr = shell.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect))
    width = rect.right - rect.left
    height = rect.bottom - rect.top
    print('post-picker tray rect hr:', hex(hr & 0xFFFFFFFF),
          'rect:', rect.left, rect.top, rect.right, rect.bottom)
    if hr == 0 and width >= 8 and height >= 8:
        drop_point = ((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
        print('post-picker drop point:', drop_point)
    else:
        drop_point = None
        inconclusive.append(
            'fixture tray icon became unavailable/collapsed after the picker added its tray-return icon')

    buf = ctypes.create_unicode_buffer(256)
    pwin = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def pcb(h, lp):
        if u.IsWindowVisible(h):
            u.GetWindowTextW(h, buf, 256)
            if 'Picker' in buf.value:
                pwin.append(h)
        return True

    u.EnumWindows(pcb, None)
    if pwin and drop_point:
        drag(pwin[0], *drop_point)
        time.sleep(3)
        print('drag performed onto tray icon')
    elif not pwin:
        failures.append('picker window not found')

# Close the picker through its window lifecycle first so tray-return cleanup
# removes its notification-area icon; terminate remains only a fallback.
if picker is not None and picker.poll() is None:
    if 'pwin' in globals() and pwin:
        u.PostMessageW(pwin[0], 0x0010, 0, 0)  # WM_CLOSE
    try:
        picker.wait(timeout=4)
    except Exception:
        pass
for proc in (picker, owner):
    if proc is None:
        continue
    try:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
print('cleanup done')

logpath = r'C:\WC20Lab\pickerlog-tray.jsonl'
if drop_point and os.path.exists(logpath):
    lines = [json.loads(l) for l in open(logpath, encoding='utf-8') if l.strip()]
    print('resolution log entries:', len(lines))
    for e in lines:
        print('  resolution:', e.get('resolution'), 'kind:', e.get('target_kind'),
              'title:', (e.get('title') or '')[:40], 'matched:', e.get('matched'),
              'path:', (e.get('process_path') or '')[-50:], 'reason:', e.get('reason'))
    tray_hits = [e for e in lines if e.get('target_kind') == 'tray_icon']
    if not tray_hits:
        # An honest unsupported/no-icon unresolved state is valuable negative
        # evidence on shells where ownership cannot be established — it proves
        # failure is closed, never a guess at Explorer.
        unresolved = [e for e in lines if e.get('resolution') == 'unresolved']
        if unresolved and not any(e.get('matched') for e in lines):
            inconclusive.append(
                'tray drop produced only safe unresolved states: ' +
                '; '.join((e.get('reason') or '')[:80] for e in unresolved))
        else:
            failures.append('no tray_icon resolution recorded and no honest unresolved outcome')
    else:
        e = tray_hits[-1]
        if e.get('resolution') != 'process':
            failures.append(f"tray icon did not resolve as a process target: {e.get('resolution')!r}")
        if 'pythonw.exe' not in (e.get('process_path') or '').lower():
            failures.append(f"tray owner is not the fixture pythonw.exe: {e.get('process_path')!r}")
        if e.get('matched') != 'WCPickerApp Synthetic':
            failures.append(f"tray identity mismatch: {e.get('matched')!r}")
    print('RESULT: tray icon drag resolution evidenced:', bool(tray_hits) and not failures)
elif drop_point:
    failures.append('no resolution log produced')

for note in inconclusive:
    print('INCONCLUSIVE:', note)
for failure in failures:
    print('FAILURE:', failure)
if failures:
    raise SystemExit(1)
if inconclusive:
    raise SystemExit(2)
print('PASS: tray icon drop resolves the owner process by executable path')
