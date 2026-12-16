r"""Floating picker validation: a real shell file drop resolves the dropped file.

Creates a synthetic .lnk on the user desktop pointing at pythonw.exe inside
the synthetic install location. The harness then performs a real shell
drag-and-drop: press on the actual desktop icon, drag into the picker window,
and release. This is intentionally not a mouse-only crosshair drag — passing
evidence requires zgx/Windows to deliver the native FilesDrop event and the
picker to log target_kind "dropped_file". The .lnk source must resolve through
its target path, never through the shortcut label.

As in shortcuttest.py, desktop icon attribution uses before/after listview
positions. Auto-arrange reshuffles or shell lag make the run inconclusive
rather than false evidence.
"""
import subprocess, ctypes, time, os, winreg, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
LINK_PATH = os.path.join(os.path.expandvars(r'%USERPROFILE%\Desktop'), 'WCHunterDropFixture.lnk')
TARGET_EXE = r'C:\Program Files\Python313\pythonw.exe'
LOG = r'C:\WC20Lab\pickerlog-filedrop.jsonl'

u = ctypes.windll.user32
k = ctypes.windll.kernel32

try:
    u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass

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


def desktop_listviews():
    result = []
    defview = u.FindWindowExW(u.FindWindowW('Progman', None), 0, 'SHELLDLL_DefView', 0)
    if defview:
        lv = u.FindWindowExW(defview, 0, 'SysListView32', 0)
        if lv:
            result.append(lv)
    hits = []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(hwnd, lp):
        buf = ctypes.create_unicode_buffer(64)
        u.GetClassNameW(hwnd, buf, 64)
        if buf.value == 'WorkerW':
            dv = u.FindWindowExW(hwnd, 0, 'SHELLDLL_DefView', 0)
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
    time.sleep(0.035)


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


def shell_drag_to_picker(source_point, picker_hwnd):
    rect = RECT()
    u.GetWindowRect(picker_hwnd, ctypes.byref(rect))
    target = ((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)
    sx, sy = source_point
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)  # left down on the desktop icon
    time.sleep(0.25)
    # Move beyond the shell drag threshold before crossing to the picker;
    # this is what turns the press into a real OLE drag-and-drop operation.
    steps = 32
    for i in range(1, steps + 1):
        move(sx + (target[0] - sx) * i // steps, sy + (target[1] - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)  # drop
    return target


failures = []
inconclusive = []
picker = None
picker_hwnd = None
drop_attempted = False
key_created = False
os.makedirs(r'C:\WC20Lab', exist_ok=True)
if os.path.exists(LOG):
    os.remove(LOG)
try:
    if os.path.exists(LINK_PATH):
        os.remove(LINK_PATH)

    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
    key_created = True
    winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
    winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
    winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
    winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
    key.Close()

    before = probe_positions()
    ps = (
        "$ws = New-Object -ComObject WScript.Shell; "
        f"$s = $ws.CreateShortcut('{LINK_PATH}'); "
        f"$s.TargetPath = '{TARGET_EXE}'; "
        "$s.Arguments = ''; "
        "$s.Save()"
    )
    subprocess.run(['powershell', '-NoProfile', '-Command', ps], check=True, capture_output=True)
    after = before
    deadline = time.time() + 12
    while time.time() < deadline:
        time.sleep(1)
        after = probe_positions()
        if len(after) == len(before) + 1:
            break

    source_point = None
    if len(after) != len(before) + 1:
        inconclusive.append(
            f'icon count delta is {len(after) - len(before)}, expected exactly 1; cannot attribute the fixture icon')
    else:
        delta = [point for point in after if point not in set(before)]
        if len(delta) == 1:
            source_point = (delta[0][0] + 16, delta[0][1] + 16)
        else:
            inconclusive.append(
                f'{len(delta)} positions moved/new — auto-arrange reshuffled the desktop; rerun with stable layout')
    print('drop source point:', source_point)

    if source_point:
        env = dict(os.environ)
        env['WCPICKER_LOG'] = LOG
        picker = subprocess.Popen([EXE, '--picker'], env=env)
        deadline = time.time() + 8
        while time.time() < deadline and picker_hwnd is None:
            time.sleep(0.25)
            picker_hwnd = picker_window()
        if picker_hwnd is None:
            failures.append('picker window not found')
        else:
            drop_center = shell_drag_to_picker(source_point, picker_hwnd)
            drop_attempted = True
            print('shell drag released at picker center:', drop_center)
            deadline = time.time() + 8
            while time.time() < deadline:
                if os.path.exists(LOG):
                    entries = [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]
                    outcomes = [e for e in entries if e.get('resolution') in ('process', 'path', 'unresolved')]
                    if outcomes:
                        break
                time.sleep(0.25)
finally:
    if picker is not None and picker.poll() is None:
        if picker_hwnd:
            u.PostMessageW(picker_hwnd, 0x0010, 0, 0)  # WM_CLOSE; removes the tray-return icon too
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
    try:
        if os.path.exists(LINK_PATH):
            os.remove(LINK_PATH)
    except OSError:
        pass
    if key_created:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
        except OSError:
            pass
print('cleanup done')

if drop_attempted and os.path.exists(LOG):
    lines = [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]
    outcomes = [e for e in lines if e.get('resolution') in ('process', 'path', 'unresolved')]
    print('hunter outcomes:', len(outcomes))
    for e in outcomes:
        print('  resolution:', e.get('resolution'), 'kind:', e.get('target_kind'),
              'source:', (e.get('source_path') or '')[-55:], 'target:', (e.get('target_path') or '')[-55:],
              'matched:', e.get('matched'), 'reason:', e.get('reason'))
    hits = [e for e in outcomes
            if e.get('resolution') == 'path'
            and e.get('target_kind') == 'dropped_file'
            and e.get('matched') == 'WCPickerApp Synthetic'
            and 'pythonw.exe' in (e.get('target_path') or '').lower()]
    if not hits:
        failures.append('no dropped_file path resolution for pythonw.exe was recorded')
    elif not (hits[-1].get('source_path') or '').lower().endswith('wchunterdropfixture.lnk'):
        failures.append('the dropped source evidence is not the synthetic .lnk')
elif drop_attempted:
    failures.append('no picker resolution log was produced')

for note in inconclusive:
    print('INCONCLUSIVE:', note)
for failure in failures:
    print('FAILURE:', failure)
if failures:
    raise SystemExit(1)
if inconclusive:
    raise SystemExit(2)
print('PASS: native shell file drop resolves the .lnk through its target path')
