r"""Multi-monitor/DPI picker validation harness.

This script is for a Windows machine with at least two monitors configured at
different effective DPI scales. It creates two real pythonw/tkinter windows,
places one on each of two physical monitors, performs real crosshair drags
onto both, and requires both drops to resolve by the same executable-path
identity. It exits INCONCLUSIVE (2) when the machine has fewer than two
monitors or the selected monitors do not exercise different DPI scales.

Coordinates are physical virtual-screen coordinates: the harness first makes
itself per-monitor-aware-v2 so SetCursorPos/GetWindowRect evidence matches the
picker's coordinate space. Negative monitor origins are valid and reported,
never normalized away.
"""
import subprocess, ctypes, time, os, winreg, json
from ctypes import wintypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
TARGET_SCRIPT = r'C:\WC20Lab\targetwin_multi.py'
LOG = r'C:\WC20Lab\pickerlog-multimon.jsonl'

u = ctypes.windll.user32
shell = ctypes.windll.shell32
shcore = getattr(ctypes.windll, 'shcore', None)

try:
    u.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
    u.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
except Exception:
    try:
        shcore.SetProcessDpiAwareness(2)
    except Exception:
        pass


class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]


class MONITORINFOEXW(ctypes.Structure):
    _fields_ = [('cbSize', wintypes.DWORD), ('rcMonitor', RECT), ('rcWork', RECT),
                ('dwFlags', wintypes.DWORD), ('szDevice', ctypes.c_wchar * 32)]


MONITORENUMPROC = ctypes.WINFUNCTYPE(
    ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(RECT), ctypes.c_void_p)
u.EnumDisplayMonitors.argtypes = [ctypes.c_void_p, ctypes.c_void_p, MONITORENUMPROC, ctypes.c_void_p]
u.EnumDisplayMonitors.restype = ctypes.c_bool
if shcore:
    shcore.GetDpiForMonitor.argtypes = [
        ctypes.c_void_p, ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint)]
    shcore.GetDpiForMonitor.restype = ctypes.c_long


def monitors():
    hits = []

    def callback(monitor, hdc, rect, data):
        info = MONITORINFOEXW()
        info.cbSize = ctypes.sizeof(MONITORINFOEXW)
        if not u.GetMonitorInfoW(monitor, ctypes.byref(info)):
            return True
        dpi_x = ctypes.c_uint(96)
        dpi_y = ctypes.c_uint(96)
        dpi_hr = None
        if shcore:
            dpi_hr = shcore.GetDpiForMonitor(monitor, 0, ctypes.byref(dpi_x), ctypes.byref(dpi_y))
        hits.append({
            'handle': int(monitor or 0),
            'device': info.szDevice,
            'monitor': (info.rcMonitor.left, info.rcMonitor.top, info.rcMonitor.right, info.rcMonitor.bottom),
            'work': (info.rcWork.left, info.rcWork.top, info.rcWork.right, info.rcWork.bottom),
            'dpi': (dpi_x.value, dpi_y.value),
            'dpi_hr': dpi_hr,
        })
        return True

    cb = MONITORENUMPROC(callback)
    if not u.EnumDisplayMonitors(None, None, cb, None):
        return []
    return hits


def write_target_script():
    os.makedirs(r'C:\WC20Lab', exist_ok=True)
    with open(TARGET_SCRIPT, 'w') as f:
        f.write(
            'import tkinter\n'
            'root = tkinter.Tk()\n'
            'root.title("WCMultiTargetOne")\n'
            'root.geometry("320x220+100+100")\n'
            'second = tkinter.Toplevel(root)\n'
            'second.title("WCMultiTargetTwo")\n'
            'second.geometry("320x220+500+100")\n'
            'root.mainloop()\n')


def target_windows(pid):
    result = {}
    buf = ctypes.create_unicode_buffer(256)

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(hwnd, lp):
        process_id = ctypes.c_ulong(0)
        u.GetWindowThreadProcessId(hwnd, ctypes.byref(process_id))
        if process_id.value == pid and u.IsWindowVisible(hwnd):
            u.GetWindowTextW(hwnd, buf, 256)
            if buf.value in ('WCMultiTargetOne', 'WCMultiTargetTwo'):
                result[buf.value] = hwnd
        return True

    u.EnumWindows(cb, None)
    return result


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


def move(x, y):
    u.SetCursorPos(x, y)
    time.sleep(0.04)


def drag(picker_hwnd, tx, ty):
    rect = RECT()
    u.GetWindowRect(picker_hwnd, ctypes.byref(rect))
    sx, sy = (rect.left + rect.right) // 2, rect.top + 90
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.2)
    steps = 24
    for i in range(1, steps + 1):
        move(sx + (tx - sx) * i // steps, sy + (ty - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)


def rect_center(rect):
    return ((rect.left + rect.right) // 2, (rect.top + rect.bottom) // 2)


def monitor_index_at(monitors_, point):
    x, y = point
    for index, monitor in enumerate(monitors_):
        left, top, right, bottom = monitor['monitor']
        if left <= x < right and top <= y < bottom:
            return index
    return None


def log_outcomes():
    if not os.path.exists(LOG):
        return []
    entries = [json.loads(line) for line in open(LOG, encoding='utf-8') if line.strip()]
    return [e for e in entries if e.get('resolution') in ('process', 'path', 'unresolved')]


monitors_ = monitors()
print('monitors:')
for index, monitor in enumerate(monitors_):
    print(' ', index, monitor['device'], 'monitor=', monitor['monitor'],
          'work=', monitor['work'], 'dpi=', monitor['dpi'], 'dpi_hr=', monitor['dpi_hr'])

inconclusive = []
failures = []
selected_monitors = monitors_[:2]
if len(monitors_) >= 2:
    # Prefer any pair whose effective DPI differs; monitor enumeration order
    # is shell-dependent and need not put a mixed-scale pair first.
    for left_index, left in enumerate(monitors_):
        pair = next((right for right in monitors_[left_index + 1:] if right['dpi'] != left['dpi']), None)
        if pair is not None:
            selected_monitors = [left, pair]
            break
if len(monitors_) < 2:
    inconclusive.append('fewer than two monitors are present; multi-monitor evidence cannot be produced')
elif len({m['dpi'] for m in selected_monitors}) < 2:
    inconclusive.append(
        'no pair of monitors reports different effective DPI; configure different scaling and rerun '
        'for DPI-scaling evidence')
else:
    print('selected monitors:', selected_monitors[0]['device'], selected_monitors[1]['device'])

picker = None
target = None
picker_hwnd = None
key_created = False
try:
    if len(monitors_) >= 2:
        key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
        key_created = True
        winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
        winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
        winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
        winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
        key.Close()

        write_target_script()
        target = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', TARGET_SCRIPT])
        deadline = time.time() + 10
        windows = {}
        while time.time() < deadline and len(windows) < 2:
            time.sleep(0.5)
            windows = target_windows(target.pid)
        if len(windows) < 2:
            failures.append('target process did not create both monitor fixture windows')
        else:
            # Place one window inside the work area of each of the first two
            # physical monitors. These are virtual-screen coordinates and may
            # legitimately be negative on left/up-arranged monitors.
            ordered = [windows['WCMultiTargetOne'], windows['WCMultiTargetTwo']]
            placements = []
            for hwnd, monitor in zip(ordered, selected_monitors):
                left, top, right, bottom = monitor['work']
                width, height = 320, 220
                x = left + max(0, (right - left - width) // 2)
                y = top + max(0, (bottom - top - height) // 2)
                u.SetWindowPos(hwnd, -1, x, y, width, height, 0)  # HWND_TOPMOST
                placements.append((hwnd, monitor))
            time.sleep(1)

            env = dict(os.environ)
            env['WCPICKER_LOG'] = LOG
            if os.path.exists(LOG):
                os.remove(LOG)
            picker = subprocess.Popen([EXE, '--picker'], env=env)
            deadline = time.time() + 8
            picker_hwnd = None
            while time.time() < deadline and picker_hwnd is None:
                time.sleep(0.25)
                picker_hwnd = picker_window()
            if picker_hwnd is None:
                failures.append('picker window not found')
            else:
                drop_points = []
                for hwnd, monitor in placements:
                    # Refresh geometry immediately before input injection and
                    # keep the target above overlapping shell/picker surfaces.
                    u.SetWindowPos(hwnd, -1, 0, 0, 0, 0, 0x0002 | 0x0001)
                    time.sleep(0.3)
                    rect = RECT()
                    u.GetWindowRect(hwnd, ctypes.byref(rect))
                    point = rect_center(rect)
                    drop_points.append(point)
                    print('drag target point:', point, 'on monitor', monitor['device'], monitor['monitor'])
                    before = len(log_outcomes())
                    drag(picker_hwnd, *point)
                    # Resolution is asynchronous by design (shell/COM and
                    # cross-process queries run off the UI thread). Wait for
                    # this drop's outcome before the next press; otherwise the
                    # next drag generation intentionally discards the prior
                    # stale outcome.
                    deadline = time.time() + 8
                    while time.time() < deadline and len(log_outcomes()) == before:
                        time.sleep(0.25)
                    if len(log_outcomes()) == before:
                        failures.append('a monitor drag produced no asynchronous hunter outcome')
                        break

                outcomes = log_outcomes()
                print('hunter outcomes:', len(outcomes))
                for e in outcomes:
                    print('  resolution:', e.get('resolution'), 'kind:', e.get('target_kind'),
                          'matched:', e.get('matched'), 'ambiguous:', e.get('ambiguous'),
                          'drop:', e.get('drop'), 'path:', (e.get('process_path') or '')[-50:],
                          'reason:', e.get('reason'))
                hits = [e for e in outcomes
                        if e.get('resolution') == 'process'
                        and e.get('target_kind') == 'window'
                        and e.get('matched') == 'WCPickerApp Synthetic'
                        and 'pythonw.exe' in (e.get('process_path') or '').lower()]
                hit_monitors = set()
                for e in hits:
                    drop = e.get('drop')
                    if isinstance(drop, list) and len(drop) == 2:
                        hit_monitors.add(monitor_index_at(monitors_, (drop[0], drop[1])))
                hit_monitors.discard(None)
                print('matched monitor indexes:', sorted(hit_monitors))
                if len(hits) < 2:
                    failures.append('fewer than two per-monitor target windows resolved by executable path')
                if len(hit_monitors) < 2:
                    failures.append('matched drops did not span two distinct physical monitors')
finally:
    # Close the picker through its window lifecycle first so the tray-return
    # icon is removed by the production cleanup path rather than left as a
    # phantom shell icon after process termination.
    if picker is not None and picker.poll() is None:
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
    if target is not None:
        try:
            target.terminate()
            target.wait(timeout=4)
        except Exception:
            try:
                target.kill()
            except Exception:
                pass
    if key_created:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
        except OSError:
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
print('PASS: picker resolution spans two physical monitors at different DPI scales')
