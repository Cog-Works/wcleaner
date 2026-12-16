"""WC-34 Explorer-integration validation: real CLI registration/removal must
preserve synthetic foreign shell handlers exactly.

Run only on a resettable Windows validation machine. The test writes real
per-user Explorer verbs because that is the integration under test, but every
key it creates is synthetic, uniquely named, and removed in cleanup. It also
plants foreign nested data inside one WCleaner verb after registration:
unregistration must refuse rather than recursively delete that foreign data.
"""

import json
import os
import shutil
import subprocess
import sys
import time
import winreg

CLI = os.environ.get(
    'WCLEANER_CLI',
    r'C:\Users\Administrator\repos\wcleaner\target\debug\wcleaner-cli.exe',
)
FIXTURE_ROOT = r'C:\WC20Lab\ShellIntegrationFixture'
CLASSES = ('*', 'Directory', 'exefile')
FORCED_VERB = 'WCleaner.ForcedScan'
MONITOR_VERB = 'WCleaner.MonitorInstaller'
ACCESS = winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY


def rel(path):
    prefix = 'HKCU\\'
    if not path.startswith(prefix):
        raise ValueError('test key must stay under HKCU: ' + path)
    return path[len(prefix):]


def class_shell_key(target_class, verb):
    return 'HKCU\\Software\\Classes\\{}\\shell\\{}'.format(target_class, verb)


def create_key(path):
    key = winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, rel(path), 0, ACCESS)
    winreg.CloseKey(key)


def write_string(path, name, value):
    key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, rel(path), 0, ACCESS)
    try:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
    finally:
        winreg.CloseKey(key)


def read_string(path, name):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, rel(path), 0,
                             winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return None
    try:
        value, _kind = winreg.QueryValueEx(key, name)
        return value
    except FileNotFoundError:
        return None
    finally:
        winreg.CloseKey(key)


def key_exists(path):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, rel(path), 0,
                             winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
    except FileNotFoundError:
        return False
    winreg.CloseKey(key)
    return True


def delete_tree(path):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, rel(path), 0, ACCESS)
    except FileNotFoundError:
        return
    try:
        while True:
            try:
                child = winreg.EnumKey(key, 0)
            except OSError:
                break
            delete_tree(path + '\\' + child)
    finally:
        winreg.CloseKey(key)
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, rel(path))
    except FileNotFoundError:
        pass


def run_cli(args):
    return subprocess.run([CLI] + args, capture_output=True, text=True)


def cli_json(args):
    result = run_cli(args)
    if result.returncode != 0:
        raise AssertionError('CLI {} failed: {}\n{}'.format(args, result.returncode, result.stderr))
    return json.loads(result.stdout)


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def main():
    if not os.path.isfile(CLI):
        print('INCONCLUSIVE: wcleaner-cli.exe missing at', CLI)
        return 2

    nonce = '{}-{}'.format(os.getpid(), time.time_ns())
    foreign_verb = 'WCleanerForeignSentinel.' + nonce
    foreign_keys = [class_shell_key(name, foreign_verb) for name in CLASSES]
    foreign_label = 'foreign sentinel ' + nonce
    foreign_command = r'C:\Windows\notepad.exe'
    nested_foreign = class_shell_key('*', FORCED_VERB) + '\\ForeignNestedSentinel.' + nonce

    os.makedirs(FIXTURE_ROOT, exist_ok=True)
    with open(os.path.join(FIXTURE_ROOT, 'remnant.txt'), 'w', encoding='utf-8') as handle:
        handle.write('synthetic remnant')

    registration_attempted = False
    try:
        before = cli_json(['shell-integration', 'status'])
        if any(verb.get('present') for verb in before['verbs']):
            print('INCONCLUSIVE: WCleaner shell verbs already exist; refusing to disturb them')
            return 2

        for key in foreign_keys:
            create_key(key)
            write_string(key, 'MUIVerb', foreign_label)
            create_key(key + '\\command')
            write_string(key + '\\command', '', foreign_command)

        def foreign_unchanged():
            return all(
                read_string(key, 'MUIVerb') == foreign_label
                and read_string(key + '\\command', '') == foreign_command
                for key in foreign_keys
            )

        require(foreign_unchanged(), 'foreign sentinel setup failed')

        for action in ('register', 'unregister'):
            denied = run_cli(['shell-integration', action])
            require(denied.returncode == 3,
                    '{} without --approve did not exit 3: {}'.format(action, denied.returncode))
            require(not denied.stdout, '{} without --approve emitted stdout'.format(action))

        registration_attempted = True
        registered = run_cli(['shell-integration', 'register', '--approve'])
        require(registered.returncode == 0,
                'register --approve failed: ' + registered.stderr)
        status = cli_json(['shell-integration', 'status'])
        require(all(verb.get('present') and verb.get('owned_by_wcleaner')
                    for verb in status['verbs']),
                'registered verbs are not all present/owned: ' + json.dumps(status))
        require(foreign_unchanged(), 'registration changed a foreign shell handler')

        scan = run_cli(['uninstall', 'forced-scan', '--path', FIXTURE_ROOT])
        require(scan.returncode == 0, 'registered forced-scan command shape failed: ' + scan.stderr)
        scan_json = json.loads(scan.stdout)
        require(scan_json.get('target_kind') == 'exact-path',
                'forced-scan did not resolve the intended exact-path fixture: ' + scan.stdout)

        create_key(nested_foreign)
        write_string(nested_foreign, 'MUIVerb', foreign_label)
        refused = run_cli(['shell-integration', 'unregister', '--approve'])
        require(refused.returncode != 0,
                'unregister recursively removed a verb containing foreign nested data')
        require('foreign shell data' in refused.stderr,
                'unexpected nested-foreign refusal detail: ' + refused.stderr)
        require(key_exists(nested_foreign),
                'foreign nested shell data was deleted despite refusal')
        require(foreign_unchanged(), 'refused unregistration changed a foreign shell handler')

        delete_tree(nested_foreign)
        removed = run_cli(['shell-integration', 'unregister', '--approve'])
        require(removed.returncode == 0,
                'unregister --approve failed after nested fixture cleanup: ' + removed.stderr)
        after = cli_json(['shell-integration', 'status'])
        require(all(not verb.get('present') for verb in after['verbs']),
                'WCleaner verbs remained after unregister: ' + json.dumps(after))
        require(foreign_unchanged(), 'unregistration changed a foreign shell handler')

        print('PASS: approval gates enforced before shell mutation')
        print('PASS: Analyze with WCleaner forced-scan command resolved the intended fixture')
        print('PASS: unregister refused foreign nested shell data without deleting it')
        print('PASS: removing integration restored the prior shell-menu state; foreign handlers unchanged')
        return 0
    finally:
        delete_tree(nested_foreign)
        # Best-effort restoration even on an assertion failure. If nested data is
        # still present removal is expected to refuse; deleting it first allows
        # the integration itself to be removed without touching foreign content.
        if registration_attempted:
            subprocess.run([CLI, 'shell-integration', 'unregister', '--approve'],
                           capture_output=True, text=True)
        for key in reversed(foreign_keys):
            delete_tree(key)
        shutil.rmtree(FIXTURE_ROOT, ignore_errors=True)


if __name__ == '__main__':
    try:
        sys.exit(main())
    except AssertionError as error:
        print('FAIL:', error)
        sys.exit(1)
