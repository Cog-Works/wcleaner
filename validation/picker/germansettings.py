"""WC-72 German rendering validation for the new batch: settings module theme names in German."""
import subprocess, os, time, ctypes

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'
# write German settings
import json
base = os.environ['LOCALAPPDATA']
settings_path = os.path.join(base, 'WCleaner', 'settings.json')
os.makedirs(os.path.dirname(settings_path), exist_ok=True)
# preserve existing keys
existing = {}
if os.path.exists(settings_path):
    try:
        existing = json.load(open(settings_path, encoding='utf-8'))
    except Exception:
        pass
existing['language'] = 'de'
json.dump(existing, open(settings_path, 'w', encoding='utf-8'))

env = dict(os.environ)
env['WCDESKTOP_START_MODULE'] = 'settings'
env['WCDESKTOP_DUMP_TREE'] = '1'
proc = subprocess.Popen([EXE, '--smoke'], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    out, _ = proc.communicate(timeout=60)
except subprocess.TimeoutExpired:
    proc.kill()
    out, _ = proc.communicate()
lines = [l for l in out.splitlines() if 'tree_labels' in l or 'SMOKE' in l]
for l in lines[-4:]:
    print(l[:220])
german = [w for w in ['Hell', 'Dunkel', 'Hoher Kontrast', 'ausgeblendet', 'Wiederherstellen'] if any(w in l for l in lines)]
english_leak = [w for w in ['"Light"', 'High contrast', '(hidden)'] if any(w in l for l in lines)]
print('german evidence present:', german)
print('english leaks:', english_leak)
# restore english
existing['language'] = 'en'
json.dump(existing, open(settings_path, 'w', encoding='utf-8'))
