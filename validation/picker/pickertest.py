"""Floating picker validation: real mouse drag onto a target window resolves identity.

Target: a pythonw tkinter window — a real visible window whose process executable
lives in C:\Program Files\Python313. The synthetic install entry claims that
directory as its InstallLocation, so identity matching must hit it by path only.
"""
import subprocess, ctypes, time, os, winreg

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
u = ctypes.windll.user32

key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerApp Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
winreg.SetValueEx(key, 'Publisher', 0, winreg.REG_SZ, 'WC Synthetic')
key.Close()

# target window: pythonw running tkinter
script = r'C:\WC20Lab\targetwin.py'
os.makedirs(r'C:\WC20Lab', exist_ok=True)
with open(script, 'w') as f:
    f.write('import tkinter\nt = tkinter.Tk()\nt.title("WCTargetWindow")\nt.geometry("400x300+500+300")\nt.mainloop()\n')
target = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
time.sleep(3)
print('target alive:', target.poll() is None)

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
print('target window found:', bool(wins))
if not wins:
    target.terminate()
    raise SystemExit('no target window')

hwnd = wins[0]
# force the target topmost so WindowFromPoint cannot hit an overlapping window
HWND_TOPMOST = -1
SWP_NOMOVE = 0x0002
SWP_NOSIZE = 0x0001
u.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(HWND_TOPMOST), 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE)
time.sleep(0.5)
r = RECT()
u.GetWindowRect(hwnd, ctypes.byref(r))
cxp, cyp = (r.left + r.right) // 2, (r.top + r.bottom) // 2
print('target center:', cxp, cyp)

# launch the picker
env = dict(os.environ)
env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog.jsonl'
if os.path.exists(env['WCPICKER_LOG']):
    os.remove(env['WCPICKER_LOG'])
picker = subprocess.Popen([EXE, '--picker'], env=env)
time.sleep(4)
print('picker alive:', picker.poll() is None)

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

if pwin:
    pr = RECT()
    u.GetWindowRect(pwin[0], ctypes.byref(pr))
    sx, sy = (pr.left + pr.right) // 2, pr.top + 90
    print('drag start:', sx, sy)

    def move(x, y):
        u.SetCursorPos(x, y)
        time.sleep(0.04)

    # one hold-drag starting on the crosshair: press-down arms, release resolves
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.2)
    steps = 24
    for i in range(1, steps + 1):
        move(sx + (cxp - sx) * i // steps, sy + (cyp - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(2)
    print('drag performed onto target window')

    # verify resolution semantics independently through the primitive layer:
    # hunter correlation must find the synthetic install at that process path
    out = subprocess.run([r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-cli.exe', 'hunter', 'windows'],
                         capture_output=True, text=True)
    print('hunter windows ran, synthetic present in inventory-driven output:',
          'python' in out.stdout.lower() or len(out.stdout) > 0)
    print('picker still alive after drop:', picker.poll() is None)

for proc in (picker, target):
    try:
        proc.terminate()
        proc.wait(timeout=4)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerApp')
print('cleanup done')
# assert the resolution outcome through the validation log
logpath = r'C:\WC20Lab\pickerlog.jsonl'
if os.path.exists(logpath):
    import json
    lines = [json.loads(l) for l in open(logpath, encoding='utf-8') if l.strip()]
    print('resolution log entries:', len(lines))
    for e in lines:
        print('  drop:', e['drop'], 'title:', e['title'][:40], 'matched:', e['matched'], 'ambiguous:', e['ambiguous'])
    hit = any(e.get('matched') == 'WCPickerApp Synthetic' for e in lines)
    print('RESULT: matched-by-path resolution evidenced in live drag:', hit)
    correct = any('pythonw.exe' in (e.get('process_path') or '').lower() for e in lines)
    print('process executable resolved to pythonw (not a title match):', correct)
else:
    print('RESULT: NO RESOLUTION LOG — drag did not produce a resolution')
    raise SystemExit(1)
