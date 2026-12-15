"""WC-34 keyboard-action validation: resolve target, then drive confirmed close
and stale rejection with real keystrokes (L/C/U accelerators)."""
import subprocess, ctypes, time, os, winreg, json

u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'

key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerKey')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerKey Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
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
env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog-key.jsonl'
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
    time.sleep(0.03)

def press_key(vk):
    u.keybd_event(vk, 0, 0, 0)
    time.sleep(0.08)
    u.keybd_event(vk, 0, 2, 0)
    time.sleep(0.3)

def focus_picker():
    move((pr.left + pr.right) // 2, pr.top + 12)  # title bar area — click for focus without content actions
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.05)
    u.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(0.5)

# drag onto target
move(sx, sy)
u.mouse_event(0x0002, 0, 0, 0, 0)
time.sleep(0.2)
steps = 20
for i in range(1, steps + 1):
    move(sx + (cxp - sx) * i // steps, sy + (cyp - sy) * i // steps)
u.mouse_event(0x0004, 0, 0, 0, 0)
time.sleep(2)

def log_entries():
    if not os.path.exists(env['WCPICKER_LOG']):
        return []
    return [json.loads(l) for l in open(env['WCPICKER_LOG'], encoding='utf-8') if l.strip()]

resolved = any(e.get('matched') == 'WCPickerKey Synthetic' for e in log_entries())
print('resolved synthetic:', resolved)

focus_picker()
press_key(0x43)  # C — arm
time.sleep(0.6)
armed = any(e.get('action') == 'close_armed' for e in log_entries())
alive_after_arm = target.poll() is None
print('armed logged:', armed, '| target alive after arm (must be True):', alive_after_arm)
press_key(0x43)  # C — confirm
time.sleep(1.5)
entries = log_entries()
confirmed = any(e.get('action') == 'close_confirm' and 'terminated' in e.get('detail', '') for e in entries)
alive_after_confirm = target.poll() is None
print('confirm logged ok:', confirmed, '| target alive after confirm (must be False):', alive_after_confirm)

# stale leg: fresh target, resolve, kill externally, then C+C must refuse
target2 = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
time.sleep(2.5)
wins2 = []
@ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
def cb2(h, lp):
    p_ = ctypes.c_ulong(0)
    u.GetWindowThreadProcessId(h, ctypes.byref(p_))
    if p_.value == target2.pid and u.IsWindowVisible(h):
        u.GetWindowTextW(h, buf, 256)
        if 'WCTargetWindow' in buf.value:
            wins2.append(h)
    return True
u.EnumWindows(cb2, None)
if wins2:
    u.SetWindowPos(ctypes.c_void_p(wins2[0]), ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0002 | 0x0001)
    time.sleep(0.5)
    r2 = RECT()
    u.GetWindowRect(wins2[0], ctypes.byref(r2))
    cx2, cy2 = (r2.left + r2.right) // 2, (r2.top + r2.bottom) // 2
    move(sx, sy)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.2)
    for i in range(1, steps + 1):
        move(sx + (cx2 - sx) * i // steps, sy + (cy2 - sy) * i // steps)
    u.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(2)
    target2.terminate()
    try:
        target2.wait(timeout=4)
    except Exception:
        target2.kill()
    time.sleep(1)
    focus_picker()
    press_key(0x43)
    time.sleep(0.5)
    press_key(0x43)
    time.sleep(1)

entries = log_entries()
stale_refused = any(e.get('action') == 'close_stale_refused' for e in entries)
print('stale refusal logged (must be True):', stale_refused)

ok_picker = picker.poll() is None
if ok_picker:
    picker.terminate()
    try:
        picker.wait(timeout=4)
    except Exception:
        picker.kill()
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerKey')
print('RESULT confirmed close kills:', not alive_after_confirm and confirmed)
print('RESULT stale refused:', stale_refused)
print('RESULT arm alone does not kill:', alive_after_arm)
