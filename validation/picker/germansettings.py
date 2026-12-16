"""WC-72 German rendering validation for the settings module.

Runs one smoke session with an isolated temporary LOCALAPPDATA tree. The
settings document is synthetic, and the harness never reads or writes the
operator's real settings.
"""
import subprocess, os, json, tempfile, shutil

EXE = r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-desktop.exe'

isolated = tempfile.mkdtemp(prefix='wcleaner-german-settings-')
try:
    settings_dir = os.path.join(isolated, 'WCleaner')
    os.makedirs(settings_dir, exist_ok=True)
    settings = {
        'schema_version': 1,
        'theme': 'light',
        'font_scale': 1.0,
        'language': 'de',
        'start_module': 'programs',
        'picker_compact': False,
        'minimize_to_tray': False,
        'update_checks_enabled': False,
        'update_manifest_url': '',
        'update_signer_thumbprint': '',
        'update_verifying_key': '',
        'update_key_id': '',
        'hidden_modules': [],
    }
    with open(os.path.join(settings_dir, 'settings.json'), 'w', encoding='utf-8') as target:
        json.dump(settings, target)

    env = dict(os.environ)
    env['LOCALAPPDATA'] = isolated
    env['WCDESKTOP_START_MODULE'] = 'settings'
    env['WCDESKTOP_DUMP_TREE'] = '1'
    proc = subprocess.Popen(
        [EXE, '--smoke-test'],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        out, _ = proc.communicate(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    lines = [line for line in out.splitlines() if 'tree_labels' in line or 'SMOKE' in line]
    for line in lines[-4:]:
        print(line[:220])
    german = [w for w in ['Hell', 'Dunkel', 'Hoher Kontrast', 'ausgeblendet', 'Wiederherstellen'] if any(w in line for line in lines)]
    english_leak = [w for w in ['"Light"', 'High contrast', '(hidden)'] if any(w in line for line in lines)]
    print('german evidence present:', german)
    print('english leaks:', english_leak)
    print('smoke exit code:', proc.returncode)
    if proc.returncode != 0 or not german or english_leak:
        raise SystemExit(1)
finally:
    shutil.rmtree(isolated, ignore_errors=True)
