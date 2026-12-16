"""WC-34 picker actions validation: resolve a target, then exercise close-app
confirmed kill and stale-identity rejection through real positional clicks."""
import subprocess, ctypes, time, os, winreg, json, atexit

u = ctypes.windll.user32
UN = r'Software\Microsoft\Windows\CurrentVersion\Uninstall'
EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'

created_processes = []


def cleanup_processes():
    for process in created_processes:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=2)
            except Exception:
                process.kill()


def cleanup_fixture_key():
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerAct')
    except FileNotFoundError:
        pass


key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerAct')
winreg.SetValueEx(key, 'DisplayName', 0, winreg.REG_SZ, 'WCPickerAct Synthetic')
winreg.SetValueEx(key, 'UninstallString', 0, winreg.REG_SZ, r'C:\WC20Lab\exit0.exe')
winreg.SetValueEx(key, 'InstallLocation', 0, winreg.REG_SZ, r'C:\Program Files\Python313')
key.Close()
atexit.register(cleanup_fixture_key)
atexit.register(cleanup_processes)

script = r'C:\WC20Lab\targetwin.py'
os.makedirs(r'C:\WC20Lab', exist_ok=True)
open(script, 'w').write('import tkinter\nt = tkinter.Tk()\nt.title("WCTargetWindow")\nt.geometry("400x300+500+300")\nt.mainloop()\n')
target = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
created_processes.append(target)
time.sleep(3)
print('target alive:', target.poll() is None)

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
    print('no target window — abort')
    target.terminate()
    raise SystemExit(1)
hwnd = wins[0]
u.SetWindowPos(ctypes.c_void_p(hwnd), ctypes.c_void_p(-1), 0, 0, 0, 0, 0x0002 | 0x0001)
time.sleep(0.5)
r = RECT()
u.GetWindowRect(hwnd, ctypes.byref(r))
cxp, cyp = (r.left + r.right) // 2, (r.top + r.bottom) // 2

env = dict(os.environ)
env['WCPICKER_LOG'] = r'C:\WC20Lab\pickerlog-act.jsonl'
if os.path.exists(env['WCPICKER_LOG']):
    os.remove(env['WCPICKER_LOG'])
picker = subprocess.Popen([EXE, '--picker'], env=env)
created_processes.append(picker)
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

def click(x, y):
    move(x, y)
    u.mouse_event(0x0002, 0, 0, 0, 0)
    time.sleep(0.06)
    u.mouse_event(0x0004, 0, 0, 0, 0)
    time.sleep(0.4)


def action_log_entries():
    if not os.path.exists(env['WCPICKER_LOG']):
        return []
    return [json.loads(l) for l in open(env['WCPICKER_LOG'], encoding='utf-8') if l.strip()]


def action_count(name):
    return sum(1 for e in action_log_entries() if e.get('action') == name)


def wait_for_action(name, minimum_count, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        count = action_count(name)
        if count >= minimum_count:
            return count
        time.sleep(0.25)
    return action_count(name)


def wait_process_exit(process, timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            return True
        time.sleep(0.1)
    return process.poll() is not None

# drag onto target
move(sx, sy)
u.mouse_event(0x0002, 0, 0, 0, 0)
time.sleep(0.2)
steps = 20
for i in range(1, steps + 1):
    move(sx + (cxp - sx) * i // steps, sy + (cyp - sy) * i // steps)
u.mouse_event(0x0004, 0, 0, 0, 0)
time.sleep(2)

resolved = False
if os.path.exists(env['WCPICKER_LOG']):
    lines = [json.loads(l) for l in open(env['WCPICKER_LOG'], encoding='utf-8') if l.strip()]
    resolved = any(e.get('matched') == 'WCPickerAct Synthetic' for e in lines)
print('resolution matched synthetic install:', resolved)

# click "close app" twice: first arms, second confirms.
# action row is at the bottom of the 300x260 window; buttons spread horizontally.
# layout: padding 14, three buttons ~ each a third of the row width.
bx_open = pr.left + 14 + 40
bx_close = pr.left + 14 + 110
bx_uninstall = pr.left + 14 + 200
by = pr.bottom - 40

print('clicking close-app arm at', bx_close, by)
initial_close_confirm_count = action_count('close_confirm')
click(bx_close, by)
time.sleep(0.6)
print('target alive after ARM click (must be True — no unconfirmed kill):', target.poll() is None)
click(bx_close, by)
confirmed_close_count = wait_for_action('close_confirm', initial_close_confirm_count + 1)
alive_after_confirm = not wait_process_exit(target)
print('target alive after CONFIRM click (must be False):', alive_after_confirm)
print('journaled close confirmation observed:', confirmed_close_count > initial_close_confirm_count)

# stale-identity leg: resolve again against a fresh target, kill it externally,
# then click close twice — the second click must refuse (stale), never error-kill.
target2 = subprocess.Popen([r'C:\Program Files\Python313\pythonw.exe', script])
created_processes.append(target2)
time.sleep(2.5)
wins2 = []
u.EnumWindows(cb, None)  # refresh not needed; find new pid window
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
    # kill externally, then exercise the close action — must refuse as stale
    target2.terminate()
    try:
        target2.wait(timeout=4)
    except Exception:
        target2.kill()
    time.sleep(1)
    stale_confirm_baseline = action_count('close_confirm')
    stale_refusal_baseline = action_count('close_stale_refused')
    click(bx_close, by)
    time.sleep(0.5)
    click(bx_close, by)
    stale_refusal_count = wait_for_action('close_stale_refused', stale_refusal_baseline + 1)
    stale_refused = stale_refusal_count > stale_refusal_baseline
    stale_details = [
        e.get('detail', '')
        for e in action_log_entries()
        if e.get('action') == 'close_stale_refused'
    ][stale_refusal_baseline:]
    stale_detail_proves_identity = any(
        'already exited' in detail or 'stale process identity' in detail or 'identity changed' in detail
        for detail in stale_details
    )
    stale_false_success = action_count('close_confirm') > stale_confirm_baseline
    print('stale refusal detail proves process-identity rejection:', stale_detail_proves_identity)
    print('stale close refused without false success:', stale_refused and stale_detail_proves_identity and not stale_false_success)
    print('stale-close leg exercised (picker must remain alive):', picker.poll() is None)
else:
    stale_refused = False
    stale_detail_proves_identity = False
    stale_false_success = True
    print('stale-close fixture window was not found; stale leg inconclusive')

ok_picker = picker.poll() is None
if ok_picker:
    picker.terminate()
    try:
        picker.wait(timeout=4)
    except Exception:
        picker.kill()
winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UN + r'\WCPickerAct')
close_confirmed = confirmed_close_count > initial_close_confirm_count
print('RESULT confirmed-close kills target:', not alive_after_confirm)
print('RESULT confirmed close was journaled:', close_confirmed)
print('RESULT stale close refused without false success:', stale_refused and stale_detail_proves_identity and not stale_false_success)
print('RESULT picker survived action exercise:', ok_picker)
if os.path.exists(env['WCPICKER_LOG']):
    print('--- action log ---')
    for line in open(env['WCPICKER_LOG'], encoding='utf-8'):
        print(' ', line.strip()[:150])
success = (
    not alive_after_confirm
    and close_confirmed
    and stale_refused
    and stale_detail_proves_identity
    and not stale_false_success
    and ok_picker
)
raise SystemExit(0 if success else 1)
