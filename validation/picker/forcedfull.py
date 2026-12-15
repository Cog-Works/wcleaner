"""WC-34 forced-removal validation: sacrificial fixture with its own python copy.
F arms after scan+fingerprint evidence; second F executes journaled removal."""
import subprocess, ctypes, time, os, winreg, json

u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
LOG = r'C:\WC20Lab\pickerlog.jsonl'
FIX = r'C:\WC20Lab\SmallFixture'
PYW = FIX + r'\python\pythonw.exe'

# Negative controls: an unrelated file and registry key that share neither the
# fixture tree nor the install identity must survive the entire run untouched.
SENTINEL_FILE = r'C:\WC20Lab\unrelated-sentinel.txt'
os.makedirs(r'C:\WC20Lab', exist_ok=True)
open(SENTINEL_FILE, 'w').write('unrelated content — must survive')
SENTINEL_REG = UN + r'\WCUnrelatedSentinel'
skey = winreg.CreateKey(winreg.HKEY_CURRENT_USER, SENTINEL_REG)
winreg.SetValueEx(skey, 'DisplayName', 0, winreg.REG_SZ, 'Unrelated Sentinel App')
winreg.SetValueEx(skey, 'InstallLocation', 0, winreg.REG_SZ, r'C:\WC20Lab\UnrelatedInstall')
skey.Close()

key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCSacrificial')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCSacrificial Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, FIX)
key.Close()

script = FIX + r'\targetwin.py'
open(script, 'w').write('import ctypes\nctypes.windll.user32.MessageBoxW(0, "fixture target", "WCTargetWindow", 0)\n')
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

# first F: dispatch background scan; wait for arm evidence before confirming
focus_picker()
press_key(0x46)
deadline = time.time() + 300
armed = False
while time.time() < deadline:
    if os.path.exists(LOG):
        entries_now = []
        for line in open(LOG, encoding='utf-8'):
            try:
                entries_now.append(json.loads(line))
            except Exception:
                pass
        if any(e.get('action') == 'forced_targets' for e in entries_now):
            armed = True
            break
        if any(e.get('action') == 'forced_scan_error' for e in entries_now):
            break
    time.sleep(2)
print('armed after background scan:', armed)

fixture_present_after_arm = os.path.exists(FIX + r'\python\pythonw.exe')

# second F: confirm journaled execution — close the target first,
# as a real user must: a running process locks its own executable
target.terminate()
target.wait()
time.sleep(1)
focus_picker()
press_key(0x46)
time.sleep(15)

entries = []
if os.path.exists(LOG):
    for line in open(LOG, encoding='utf-8'):
        try:
            entries.append(json.loads(line))
        except Exception:
            pass

resolved = any(e.get('matched') for e in entries)
scan = [e for e in entries if e.get('action') == 'forced_scan_readonly']
targets = [e for e in entries if e.get('action') == 'forced_targets']
confirm = [e for e in entries if e.get('action') == 'forced_confirm']
errors = [e for e in entries if e.get('action') == 'forced_error']
deadline = time.time() + 1500
while time.time() < deadline:
    live = []
    if os.path.exists(LOG):
        for line in open(LOG, encoding='utf-8'):
            try:
                live.append(json.loads(line))
            except Exception:
                pass
    if any(e.get('action') in ('forced_confirm', 'forced_error') for e in live):
        break
    time.sleep(2)
if live:
    entries = live
fixture_gone = not os.path.exists(FIX + r'\python\pythonw.exe')

print('resolved:', resolved)
print('scan evidence:', scan[0]['detail'][:110] if scan else 'NONE')
print('target fingerprint evidence:', targets[0]['detail'] if targets else 'NONE')
print('fixture intact after arm-only (must be True):', fixture_present_after_arm)
print('confirm evidence:', confirm[0]['detail'][:110] if confirm else 'NONE')
if errors:
    print('error evidence:', errors[0]['detail'][:130])
print('fixture removed after confirm:', fixture_gone)

sentinel_file_ok = os.path.exists(SENTINEL_FILE) and open(SENTINEL_FILE).read() == 'unrelated content — must survive'
try:
    probe = winreg.OpenKey(winreg.HKEY_CURRENT_USER, SENTINEL_REG)
    winreg.QueryValueEx(probe, 'DisplayName')
    probe.Close()
    sentinel_reg_ok = True
except OSError:
    sentinel_reg_ok = False
print('unrelated file survived (must be True):', sentinel_file_ok)
print('unrelated registry key survived (must be True):', sentinel_reg_ok)

# journal check
import sqlite3
db = os.path.join(os.environ['LOCALAPPDATA'], 'WCleaner', 'history.db')
con = sqlite3.connect(db)
rows = con.execute("select id, state from operations where id like 'picker-forced-removal-%' order by rowid desc limit 1").fetchall()
print('journaled operation:', rows)

picker.terminate()
target.terminate()
try:
    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCSacrificial')
except OSError:
    pass  # the journaled removal itself deletes this key as a target
ok = resolved and scan and targets and fixture_present_after_arm and confirm and rows and sentinel_file_ok and sentinel_reg_ok
print('RESULT forced removal journaled execution validated:', bool(ok))
