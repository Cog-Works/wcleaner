"""Floating picker validation: drag onto a DESKTOP SHORTCUT resolves the shortcut target.

Creates a synthetic .lnk on the user desktop whose file name matches a
decoy inventory display name, while pointing at the Python313 pythonw.exe
covered by the real synthetic install entry — exactly like pickertest.py. The
drop must resolve through the resolved TARGET PATH only (target_kind
"desktop_shortcut", resolution "path"), never the shortcut label.

Desktop icon positions are probed through the documented cross-process
listview message contract (LVM_GETITEMCOUNT/LVM_GETITEMPOSITION with a small
VirtualAllocEx output buffer in Explorer), before and after the shortcut
appears; the single new position is the drop point. If the probe cannot
attribute exactly one new icon (auto-arrange reshuffle, shell lag), the
harness exits INCONCLUSIVE with diagnostics rather than claiming evidence.
"""
import subprocess, ctypes, time, os, winreg, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
LINK_PATH = os.path.join(os.path.expandvars(r'%USERPROFILE%\Desktop'), 'WCHunterLinkFixture.lnk')
TARGET_EXE = r'C:\Program Files\Python313\pythonw.exe'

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

k = ctypes.windll.kernel32

LVM_FIRST = 0x1000
LVM_GETITEMCOUNT = LVM_FIRST + 4
LVM_GETITEMPOSITION = LVM_FIRST + 16
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_READWRITE = 0x04

inconclusive = []


def desktop_listviews():
    """Every SysListView32 hosting desktop items: Progman first, then WorkerW."""
    shellview = u.FindWindowExW(0, 0, 'SHELLDLL_DefView', 0)
    result = []
    defview = u.FindWindowExW(u.FindWindowW('Progman', None), 0, 'SHELLDLL_DefView', 0)
    if defview:
        lv = u.FindWindowExW(defview, 0, 'SysListView32', 0)
        if lv:
            result.append(lv)
    # Icons may live under a WorkerW instead of Progman (multi-monitor/undock).
    hits = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(h, lp):
        buf = ctypes.create_unicode_buffer(64)
        u.GetClassNameW(h, buf, 64)
        if buf.value == 'WorkerW':
            dv = u.FindWindowExW(h, 0, 'SHELLDLL_DefView', 0)
            if dv:
                lv = u.FindWindowExW(dv, 0, 'SysListView32', 0)
                if lv:
                    hits.append(lv)
        return True

    u.EnumWindows(cb, None)
    for lv in hits:
        if lv not in result:
            result.append(lv)
    return result


def probe_positions():
    """Sorted icon positions (screen coords) across every desktop listview.

    Uses one small remote buffer in Explorer per documented cross-process
    listview message contract; reads nothing beyond the requested POINT.
    """
    positions = []
    for lv in desktop_listviews():
        pid = ctypes.c_ulong(0)
        u.GetWindowThreadProcessId(lv, ctypes.byref(pid))
        if not pid.value:
            continue
        process = k.OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION,
                                False, pid.value)
        if not process:
            continue
        try:
            remote = k.VirtualAllocEx(process, 0, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE)
            if not remote:
                continue
            try:
                count = u.SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0)
                if count < 0 or count > 1024:
                    continue
                for index in range(count):
                    got = u.SendMessageW(lv, LVM_GETITEMPOSITION, index, remote)
                    if not got:
                        continue
                    raw = ctypes.create_string_buffer(8)
                    read = ctypes.c_size_t(0)
                    if not k.ReadProcessMemory(process, remote, raw, 8, ctypes.byref(read)) or read.value != 8:
                        continue
                    x, y = ctypes.cast(raw, ctypes.POINTER(ctypes.c_long * 2)).contents
                    point = wintypes.POINT(x, y)
                    # ClientToScreen is pure window geometry; valid cross-process.
                    u.ClientToScreen(lv, ctypes.byref(point))
                    positions.append((point.x, point.y))
            finally:
                k.VirtualFreeEx(process, remote, 0, MEM_RELEASE)
        finally:
            k.CloseHandle(process)
    return sorted(positions)


class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]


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


failures = []
created_link = os.path.exists(LINK_PATH)
if created_link:
    print('pre-existing fixture link present — removing before probe')
    os.remove(LINK_PATH)

key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
key.Close()

# A second inventory entry intentionally carries the exact visible shortcut
# stem as its display name. Its install location does not contain pythonw, so
# any label/name-based resolution would select the decoy while correct
# target-path resolution must still select WCPickerApp Synthetic.
decoy = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerShortcutDecoy')
winreg.SetValueEx(decoy, 'DisplayName', 0, winreg.REG_SZ, 'WCHunterLinkFixture')
winreg.SetValueEx(decoy, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\decoy-uninstall.exe')
winreg.SetValueEx(decoy, 'InstallLocation', 0, winreg.REG_SZ, r'C:\WC20Lab\DecoyInstall')
winreg.SetValueEx(decoy, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic Decoy')
decoy.Close()

before = probe_positions()
print('desktop positions before:', len(before))

# Create the .lnk through the shell's own writer (WScript.Shell), the same
# format the resolution side parses.
ps = (
    "$ws = New-Object -ComObject WScript.Shell; "
    f"$s = $ws.CreateShortcut('{LINK_PATH}'); "
    f"$s.TargetPath = '{TARGET_EXE}'; "
    "$s.Arguments = ''; "
    "$s.Save()"
)
subprocess.run(['powershell', '-NoProfile', '-Command', ps], check=True, capture_output=True)
# The shell needs a beat to lay out the new icon.
after = before
deadline = time.time() + 12
while time.time() < deadline:
    time.sleep(1)
    after = probe_positions()
    if len(after) == len(before) + 1:
        break

drop_point = None
if len(after) != len(before) + 1:
    inconclusive.append(
        f'icon count delta is {len(after) - len(before)}, expected exactly 1 '
        '(auto-arrange reshuffle or shell lag — cannot attribute the new icon)')
else:
    before_set = set(before)
    delta = [p for p in after if p not in before_set]
    if len(delta) == 1:
        # LVM_GETITEMPOSITION is the icon upper-left; aim at the icon center.
        drop_point = (delta[0][0] + 16, delta[0][1] + 16)
    else:
        inconclusive.append(
            f'{len(delta)} positions moved/new — auto-arrange reshuffled the desktop; '
            'rerun with a stable desktop layout')

print('drop point:', drop_point)

picker = None
if drop_point:
    env = dict(os.environ)
    env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog-shortcut.jsonl'
    os.makedirs(r'C:\WC20Lab', exist_ok=True)
    if os.path.exists(env['WCPICKER_LOG']):
        os.remove(env['WCPICKER_LOG'])
    picker = subprocess.Popen([EXE, '--picker'], env=env)
    time.sleep(4)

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
    if pwin:
        drag(pwin[0], *drop_point)
        time.sleep(3)
        print('drag performed onto desktop shortcut')
    else:
        failures.append('picker window not found')

try:
    if picker and picker.poll() is None:
        # Close through the window lifecycle first so the picker's tray-return
        # icon is removed; terminate is only the harness fallback.
        if 'pwin' in globals() and pwin:
            u.PostMessageW(pwin[0], 0x0010, 0, 0)  # WM_CLOSE
        try:
            picker.wait(timeout=4)
        except Exception:
            picker.terminate()
            picker.wait(timeout=4)
except Exception:
    try:
        picker.kill()
    except Exception:
        pass
try:
    if os.path.exists(LINK_PATH):
        os.remove(LINK_PATH)
except OSError:
    pass
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
try:
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerShortcutDecoy')
except OSError:
    pass
print('cleanup done')

logpath = r'C:\WC20Lab\pickerlog-shortcut.jsonl'
if drop_point and os.path.exists(logpath):
    lines = [json.loads(l) for l in open(logpath, encoding='utf-8') if l.strip()]
    print('resolution log entries:', len(lines))
    for e in lines:
        print('  resolution:', e.get('resolution'), 'kind:', e.get('target_kind'),
              'title:', (e.get('title') or '')[:40], 'matched:', e.get('matched'),
              'target:', (e.get('target_path') or '')[-50:])
    path_hits = [e for e in lines if e.get('resolution') == 'path' and e.get('target_kind') == 'desktop_shortcut']
    if not path_hits:
        failures.append('no desktop_shortcut path resolution recorded')
    else:
        e = path_hits[-1]
        if e.get('matched') != 'WCPickerApp Synthetic':
            failures.append(f"shortcut identity mismatch: {e.get('matched')!r}")
        if 'pythonw.exe' not in (e.get('target_path') or '').lower():
            failures.append(f"shortcut target did not resolve to pythonw.exe: {e.get('target_path')!r}")
    print('RESULT: desktop shortcut drag resolution evidenced:', not failures)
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
print('PASS: shortcut drop resolves through the target path, never the label')
