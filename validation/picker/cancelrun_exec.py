"""Press F on the running picker to cancel execution mid-flight; verify honest partial journal."""
import ctypes, time, os, json

u = ctypes.windll.user32
LOG = r'C:\WC20Lab\pickerlog.jsonl'

pwins = []
@ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
def pcb(h, lp):
    if u.IsWindowVisible(h):
        buf = ctypes.create_unicode_buffer(256)
        u.GetWindowTextW(h, buf, 256)
        if 'WCleaner' in buf.value or 'Picker' in buf.value:
            pwins.append((h, buf.value))
    return True
u.EnumWindows(pcb, None)
if not pwins:
    print('no picker window found'); raise SystemExit(1)
print('picker windows:', pwins)
phwnd = pwins[0][0]
u.SetForegroundWindow(ctypes.c_void_p(phwnd))
time.sleep(0.5)

def press_key(vk):
    u.keybd_event(vk, 0, 0, 0)
    time.sleep(0.05)
    u.keybd_event(vk, 0, 2, 0)

press_key(0x46)  # F — cancel execution
time.sleep(20)

entries = []
if os.path.exists(LOG):
    for line in open(LOG, encoding='utf-8'):
        try:
            entries.append(json.loads(line))
        except Exception:
            pass
cancel_req = [e for e in entries if e.get('action') == 'forced_execution_cancel_requested']
cancelled_outcome = [e for e in entries if e.get('action') == 'forced_error' and 'cancelled' in str(e.get('detail', ''))]
print('cancel requested:', bool(cancel_req))
print('cancelled outcome evidence:', cancelled_outcome[-1]['detail'][:130] if cancelled_outcome else 'NONE')

import sqlite3
db = os.path.join(os.environ['LOCALAPPDATA'], 'WCleaner', 'history.db')
con = sqlite3.connect(db)
rows = con.execute("select id, state from operations where id like 'picker-forced-removal-%' order by rowid desc limit 1").fetchall()
print('operation:', rows)
if rows:
    opid = rows[0][0]
    states = con.execute("select state, count(*) from operation_items where operation_id=? group by state", (opid,)).fetchall()
    print('item states:', states)
