"""WC-34 details validation: resolve target then press D for process details."""
import subprocess, ctypes, time, os, winreg, json

u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
LOG = r'C:\WC20Lab\pickerlog.jsonl'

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
    print('no target — abort'); target.terminate(); raise SystemExit(1)
hwnd = wins[0]
u.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0002 | 0x0001)

if os.path.exists(LOG):
    os.remove(LOG)
env = dict(os.environ)
env['WCPICKER_LOG'] = LOG
picker = subprocess.Popen([EXE, '--picker'], env=env)
time.sleep(4)

def press_key(vk):
    u.keybd_event(vk, 0, 0, 0)
    time.sleep(0.05)
    u.keybd_event(vk, 0, 2, 0)

pwins = []
@ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
def pcb(h, lp):
    p_ = ctypes.c_ulong(0)
    u.GetWindowThreadProcessId(h, ctypes.byref(p_))
    if p_.value == picker.pid and u.IsWindowVisible(h):
        pwins.append(h)
    return True
u.EnumWindows(pcb, None)
if not pwins:
    print('no picker window — abort'); picker.terminate(); target.terminate(); raise SystemExit(1)
phwnd = pwins[0]

def focus_picker():
    u.SetForegroundWindow(ctypes.c_void_p(phwnd))
    time.sleep(0.3)

r = RECT()
u.GetWindowRect(ctypes.c_void_p(phwnd), ctypes.byref(r))
sx, sy = (r.left + r.right) // 2, r.top + 60

rt = RECT()
u.GetWindowRect(ctypes.c_void_p(hwnd), ctypes.byref(rt))
cx, cy = (rt.left + rt.right) // 2, (rt.top + rt.bottom) // 2

def move(x, y):
    u.SetCursorPos(x, y)
    time.sleep(0.05)

move(sx, sy)
u.mouse_event(0x0002, 0, 0, 0, 0)
time.sleep(0.3)
steps = 20
for i in range(1, steps + 1):
    move(sx + (cx - sx) * i // steps, sy + (cy - sy) * i // steps)
u.mouse_event(0x0004, 0, 0, 0, 0)
time.sleep(2)

focus_picker()
press_key(0x44)
time.sleep(2.5)

entries = []
if os.path.exists(LOG):
    for line in open(LOG, encoding='utf-8'):
        try:
            entries.append(json.loads(line))
        except Exception:
            pass

resolved = any(e.get('matched') for e in entries)
details = [e for e in entries if e.get('action') == 'process_details']
print('resolved (must be True):', resolved)
print('details logged (must be nonempty):', len(details))
if details:
    d = details[0]['detail']
    print('detail sample:', d[:140])
    print('detail carries pid/user:', 'pid ' in d, 'user' in d)

picker.terminate()
target.terminate()
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerKey')
ok = resolved and details and 'pid ' in details[0]['detail']
print('RESULT details action validated:', ok)
