import subprocess, ctypes, time, os, winreg, json
u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'

for suffix, name, loc in [
    ('WCAmb1', 'WCAmbiguous One', r'C:\Program Files\Python313'),
    ('WCAmb2', 'WCAmbiguous Two', r'C:\Program Files'),
]:
    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + '\\' + suffix)
    winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, name)
    winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
    winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, loc)
    key.Close()

script = r'C:\WC20Lab\targetwin.py'
os.makedirs(r'C:\WC20Lab', exist_ok=True)
open(script, 'w').write('import tkinter\nt = tkinter.Tk()\nt.title("WCTargetWindow")\nt.geometry("400x300+500+300")\nt.mainloop()\n')
target = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
time.sleep(3)

class RECT(ctypes.Structure):
    _fields_ = [('left', ctypes.c_long), ('top', ctypes.c_long), ('right', ctypes.c_long), ('bottom', ctypes.c_long)]

buf = ctypes.create_unicode_buffer(256)
wins = []
@ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
def cb(h, lp):
    p_ = ctypes.c_ulong(0)
    u.GetWindowThreadProcessId(h, ctypes.byref(p_))
    if p_.value == target.pid and u.IsWindowVisible(h):
        u.GetWindowTextW(h, buf, 256)
        if 'WCTargetWindow' in buf.value:
            wins.append(h)
    return True
u.EnumWindows(cb, None)
if not wins:
    print('no target — abort')
    target.terminate()
    raise SystemExit(1)
hwnd = wins[0]
u.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0002 | 0x0001)
time.sleep(0.5)
r = RECT()
u.GetWindowRect(hwnd, ctypes.byref(r))
cxp, cyp = (r.left + r.right) // 2, (r.top + r.bottom) // 2

env = dict(os.environ)
env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog-amb.jsonl'
if os.path.exists(env['WCPICKER_LOG']):
    os.remove(env['WCPICKER_LOG'])
picker = subprocess.Popen([EXE, '--picker'], env=env)
time.sleep(4)

pwin = []
@ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
def pcb(h, lp):
    if u.IsWindowVisible(h):
        u.GetWindowTextW(h, buf, 256)
        if 'Picker' in buf.value:
            pwin.append(h)
    return True
u.EnumWindows(pcb, None)
pr = RECT()
u.GetWindowRect(pwin[0], ctypes.byref(pr))
sx, sy = (pr.left + pr.right) // 2, (pr.top + pr.bottom) // 2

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

ok = False
amb = False
if os.path.exists(env['WCPICKER_LOG']):
    lines = [json.loads(l) for l in open(env['WCPICKER_LOG'], encoding='utf-8') if l.strip()]
    print('entries:', len(lines))
    for e in lines:
        print(' matched:', e['matched'], 'ambiguous:', e['ambiguous'], 'path:', (e.get('process_path') or '')[-40:])
    amb = any(e.get('ambiguous') for e in lines)
    ok = bool(lines)
for proc in (picker, target):
    try:
        proc.terminate(); proc.wait(timeout=4)
    except Exception:
        try: proc.kill()
        except Exception: pass
for suffix in ('WCAmb1', 'WCAmb2'):
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + '\\' + suffix)
print('AMBIGUOUS validation: resolution produced:', ok, '| ambiguous flag set:', amb)
