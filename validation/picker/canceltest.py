"""WC-34 scan-cancellation validation: F starts background scan, second F mid-scan cancels without mutation."""
import subprocess, ctypes, time, os, winreg, json, shutil

u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
LOG = r'C:\WC20Lab\pickerlog.jsonl'
FIX = r'C:\WC20Lab\SacrificialApp'
PYW = FIX + r'\python\pythonw.exe'

shutil.copytree(r'C:\Program Files\Python313', FIX + r'\python', dirs_exist_ok=True)
key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCSacrificial')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCSacrificial Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, FIX)
key.Close()

script = FIX + r'\targetwin.py'
open(script, 'w').write('import tkinter\nt = tkinter.Tk()\nt.title("WCTargetWindow")\nt.geometry("400x300+500+300")\nt.mainloop()\n')
target = subprocess.Popen([PYW, script])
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
    print('no picker — abort'); picker.terminate(); target.terminate(); raise SystemExit(1)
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
for i in range(1, 21):
    move(sx + (cx - sx) * i // 20, sy + (cy - sy) * i // 20)
u.mouse_event(0x0004, 0, 0, 0, 0)
time.sleep(2)

files_before = sum(len(files) for _, _, files in os.walk(FIX))

# first F: start scan, then cancel quickly while still scanning
focus_picker()
press_key(0x46)
time.sleep(0.4)
focus_picker()
press_key(0x46)
time.sleep(6)

entries = []
if os.path.exists(LOG):
    for line in open(LOG, encoding='utf-8'):
        try:
            entries.append(json.loads(line))
        except Exception:
            pass

started = [e for e in entries if e.get('action') == 'forced_scan_started']
cancelled = [e for e in entries if e.get('action') == 'forced_scan_cancelled']
armed = [e for e in entries if e.get('action') == 'forced_targets']
fixture_files = sum(len(files) for _, _, files in os.walk(FIX))
print('scan started:', bool(started))
print('scan cancelled evidence:', bool(cancelled))
print('armed despite cancel (must be False):', bool(armed))
print('fixture files before:', files_before, 'after:', fixture_files, '(must be equal)')
picker.terminate()
target.terminate()
try:
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCSacrificial')
except Exception:
    pass
ok = started and cancelled and not armed and fixture_files == files_before
print('RESULT scan cancellation validated:', bool(ok))
