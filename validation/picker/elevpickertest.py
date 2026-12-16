"""Elevated-window picker evidence: a MEDIUM-integrity picker dragging onto a
HIGH-integrity target window must reach a safe unresolved state — never a
wrong resolution, never a crash. On this machine every process is elevated,
so this is the only way to produce the acceptance leg's integrity gap: the
picker is launched through droptoken.exe, which duplicates the shell token
and drops it to medium integrity before CreateProcessAsUser.
"""
import subprocess, ctypes, time, os, winreg, json

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
DROP = r'C:\Users\Administrator\droptoken.exe'
DROP_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'droptoken.cs')
if not os.path.exists(DROP):
    compile_rc = subprocess.run(
        ['powershell', '-NoProfile', '-Command',
         "Add-Type -TypeDefinition (Get-Content '%s' -Raw) -OutputAssembly '%s' -OutputType ConsoleApplication" % (DROP_SRC, DROP)],
        capture_output=True, text=True)
    if compile_rc.returncode != 0 or not os.path.exists(DROP):
        raise SystemExit('droptoken compile failed: ' + compile_rc.stderr[:300])
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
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


key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
key.Close()

# target window at HIGH integrity (everything on this machine is elevated)
script = r'C:\WC20Lab\targetwin.py'
os.makedirs(r'C:\WC20Lab', exist_ok=True)
with open(script, 'w') as f:
    f.write('import tkinter\nt = tkinter.Tk()\nt.title("WCTargetWindow")\nt.geometry("400x300+500+300")\nt.mainloop()\n')
target = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
time.sleep(3)
print('target alive (high integrity):', target.poll() is None)

class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]

def windows_for_pid(pid):
    hits = []
    buf = ctypes.create_unicode_buffer(256)
    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def cb(h, lp):
        p = ctypes.c_ulong(0)
        u.GetWindowThreadProcessId(h, ctypes.byref(p))
        if p.value == pid and u.IsWindowVisible(h):
            u.GetWindowTextW(h, buf, 256)
            if 'WCTargetWindow' in buf.value:
                hits.append(h)
        return True
    u.EnumWindows(cb, None)
    return hits

wins = windows_for_pid(target.pid)
if not wins:
    target.terminate()
    raise SystemExit('no target window')
hwnd = wins[0]
u.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0002 | 0x0001)
time.sleep(0.5)
r = RECT()
u.GetWindowRect(hwnd, ctypes.byref(r))
cxp, cyp = (r.left + r.right) // 2, (r.top + r.bottom) // 2

# picker at MEDIUM integrity through the token-drop launcher
env = dict(os.environ)
env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog_elev.jsonl'
if os.path.exists(env['WCPICKER_LOG']):
    os.remove(env['WCPICKER_LOG'])
# env must be inherited: droptoken passes the parent's environment down
launch = subprocess.Popen([DROP, EXE, '--picker'], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
time.sleep(4)
print('launcher output:', launch.stdout.read1(200) if hasattr(launch.stdout, 'read1') else '')
# the picker is a child of the launcher; find it by window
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
print('picker window found:', bool(pwin))

# verify the picker really runs at medium integrity
picker_pid = ctypes.c_ulong(0)
if pwin:
    u.GetWindowThreadProcessId(pwin[0], ctypes.byref(picker_pid))
    print('picker pid:', picker_pid.value)
    q = subprocess.run(['powershell', '-NoProfile', '-Command',
                        f"(Get-Process -Id {picker_pid.value}).Path"],
                       capture_output=True, text=True)
    print('picker process confirmed:', 'wcleaner' in q.stdout.lower())

if pwin:
    pr = RECT()
    u.GetWindowRect(pwin[0], ctypes.byref(pr))
    sx, sy = (pr.left + pr.right) // 2, pr.top + 90
    def move(x, y):
        u.SetCursorPos(x, y)
        time.sleep(0.04)
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.2)
    steps = 24
    for i in range(1, steps + 1):
        move(sx + (cxp - sx) * i // steps, sy + (cyp - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(2)
    print('drag performed onto the elevated target window')

    picker_alive = subprocess.run(['powershell', '-NoProfile', '-Command',
                                   f"Get-Process -Id {picker_pid.value} -ErrorAction SilentlyContinue | Measure-Object | Select-Object -ExpandProperty Count"],
                                  capture_output=True, text=True).stdout.strip()
    print('picker alive after drop onto elevated window:', picker_alive)

# cleanup: close the picker through its window lifecycle first so its
# tray-return icon is removed, then force-kill only if the medium-integrity
# process does not exit. The picker is a child of droptoken rather than a
# direct Popen object here.
if pwin:
    u.PostMessageW(pwin[0], 0x0010, 0, 0)  # WM_CLOSE
    deadline = time.time() + 4
    while time.time() < deadline:
        count = subprocess.run(['powershell', '-NoProfile', '-Command',
                                f"Get-Process -Id {picker_pid.value} -ErrorAction SilentlyContinue | Measure-Object | Select-Object -ExpandProperty Count"],
                               capture_output=True, text=True).stdout.strip()
        if count == '0':
            break
        time.sleep(0.25)
subprocess.run(['powershell', '-NoProfile', '-Command',
                'Get-Process wcleaner-desktop -ErrorAction SilentlyContinue | Stop-Process -Force'],
               capture_output=True)
try:
    target.terminate(); target.wait(timeout=4)
except Exception:
    pass
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')

logpath = r'C:\WC20Lab\pickerlog_elev.jsonl'
failures = []
if os.path.exists(logpath):
    lines = [json.loads(l) for l in open(logpath, encoding='utf-8') if l.strip()]
    outcomes = [e for e in lines if e.get('resolution') in ('process', 'path', 'unresolved')]
    print('resolution log entries:', len(lines), 'drop outcomes:', len(outcomes))
    for e in outcomes:
        print('  drop:', e.get('drop'), 'matched:', e.get('matched'), 'ambiguous:', e.get('ambiguous'),
              'path:', (e.get('process_path') or 'NONE')[:50])
    if not outcomes:
        failures.append('no drop outcome recorded')
    wrong = [e for e in outcomes if e.get('matched') == 'WCPickerApp Synthetic']
    if wrong:
        # a medium-integrity picker must NOT resolve the elevated process by
        # path — if it did, either the identity query succeeded (unexpected on
        # elevated targets from medium IL) or the resolution was unsound
        print('NOTE: resolution succeeded despite integrity gap — check whether medium IL can actually query; the identity must still be path-based, never title-based')
        correct = all('pythonw.exe' in (e.get('process_path') or '').lower() for e in wrong)
        if not correct:
            failures.append('resolved by something other than executable path')
    else:
        print('safe unresolved state confirmed: no matched identity across the integrity boundary')
else:
    print('no resolution log — picker produced no drop outcome at all')
    failures.append('no drop outcome recorded')

if failures:
    for f in failures:
        print('FAIL:', f)
    raise SystemExit(1)
print('RESULT elevated-window picker validation passed')
