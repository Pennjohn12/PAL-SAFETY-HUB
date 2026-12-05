"""Isolated test-dependency probe inputs; no manager, SDK or network invocation."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[1]
WORKSPACE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-browser-grpc-probe-r01')
BROWSER_LOCK = '5466946ebd60ee8966ae6b4c02ef6f053decd53a630eacba8454ed1283f1f8b0'
BACKEND_LOCK = '15d0c1745b658d311c4b3d41662af450f93843871b4a102fbd1e9527fba0e48a'
OLD = '@grpc/grpc-js@1.9.16'
NEW = ('@grpc/grpc-js@1.14.5', '@grpc/proto-loader@0.8.1', '@js-sdsl/ordered-map@4.4.2')
PACKAGE = (json.dumps({'name': 'pal-browser-grpc-isolated-probe', 'private': True, 'type': 'module',
                      'dependencies': {'@firebase/rules-unit-testing': '4.0.1', 'firebase': '11.10.0'}}, indent=2) + '\n').encode()
WORKSPACE_YAML = b"packages:\n  - .\noverrides:\n  '@grpc/grpc-js': 1.14.5\nstrictDepBuilds: true\nallowBuilds:\n  '@firebase/util@1.12.1': false\n  'protobufjs@7.6.6': false\n"


def sha(body):
    return hashlib.sha256(body).hexdigest()


def blocks(text, section):
    start = text.index('\n' + section + ':\n') + len(section) + 3
    end = text.index('\nsnapshots:\n') if section == 'packages' else len(text)
    part = text[start:end]
    rows = list(re.finditer(r"^  (?:'([^']+)'|([^'\s][^'\n:]*)):(?: \{\})?$", part, re.M))
    if not rows or part[:rows[0].start()].strip():
        raise ValueError('section')
    result = {}
    for index, row in enumerate(rows):
        key = row[1] or row[2]
        if key in result:
            raise ValueError('duplicate')
        stop = rows[index + 1].start() if index + 1 < len(rows) else len(part)
        result[key] = part[row.start():stop].rstrip() + '\n'
    return result


def pinned_inputs():
    browser = (REPO / 'tests/security-emulator/pnpm-lock.yaml').read_bytes()
    backend = (REPO / 'functions-employee-link/pnpm-lock.yaml').read_bytes()
    if sha(browser) != BROWSER_LOCK or sha(backend) != BACKEND_LOCK:
        raise ValueError('baseline')
    return browser, backend


def validate_lock(candidate, browser, backend):
    if sha(browser) != BROWSER_LOCK or sha(backend) != BACKEND_LOCK or len(candidate) > 100000:
        raise ValueError('pins')
    text = candidate.decode()
    if '\r' in text or re.search(r"(?:^|[\s'\"{,])(?:https?://|file:|link:|git\+|tarball:)", text):
        raise ValueError('resolution surface')
    prefix = browser.decode().split('\npackages:\n', 1)[0]
    prefix = prefix.replace('\nimporters:\n', "\noverrides:\n  '@grpc/grpc-js': 1.14.5\n\nimporters:\n")
    prefix = prefix.replace('specifier: ^4.0.1', 'specifier: 4.0.1').replace('specifier: ^11.10.0', 'specifier: 11.10.0')
    if text.split('\npackages:\n', 1)[0] != prefix:
        raise ValueError('prefix or configuration drift')
    for token in ["\noverrides:\n  '@grpc/grpc-js': 1.14.5\n", 'specifier: 4.0.1\n', 'specifier: 11.10.0\n',
                  'version: 4.0.1(firebase@11.10.0)\n', 'version: 11.10.0\n']:
        if text.count(token) != 1:
            raise ValueError('importer')
    for section in ('packages', 'snapshots'):
        old = blocks(browser.decode(), section)
        trusted = blocks(backend.decode(), section)
        actual = blocks(text, section)
        if set(actual) != (set(old) - {OLD}) | set(NEW):
            raise ValueError('graph delta')
        for name in set(old) - {OLD}:
            expected = old[name]
            if section == 'snapshots' and name == '@firebase/firestore@4.8.0(@firebase/app@0.13.2)':
                if expected.count("'@grpc/grpc-js': 1.9.16") != 1:
                    raise ValueError('edge')
                expected = expected.replace("'@grpc/grpc-js': 1.9.16", "'@grpc/grpc-js': 1.14.5")
            if actual[name] != expected:
                raise ValueError('unrelated drift')
        for name in NEW:
            expected = trusted[name]
            if section == 'snapshots':
                if expected.count('    optional: true\n') != 1:
                    raise ValueError('optional context')
                expected = expected.replace('    optional: true\n', '')
                if len(expected.splitlines()) == 1:
                    expected = expected.rstrip() + ' {}\n'
            if actual[name] != expected:
                raise ValueError('new closure')
    packages = blocks(text, 'packages')
    if len(packages) != 88 or len(re.findall(r'resolution: \{integrity: sha512-[A-Za-z0-9+/]+={0,2}\}', text)) != 88:
        raise ValueError('integrity count')
    return {'candidateLockSha256': sha(candidate), 'packageVersions': 88,
            'sourceBrowserLockSha256': BROWSER_LOCK, 'sourceBackendLockSha256': BACKEND_LOCK}


def regular(file):
    if file.is_symlink() or file.is_junction() or not file.is_file() or file.stat().st_size > 262144:
        raise ValueError('file')


def project():
    if WORKSPACE.is_symlink() or WORKSPACE.is_junction() or WORKSPACE.resolve(strict=True) != WORKSPACE:
        raise ValueError('workspace')
    return WORKSPACE / 'candidate'


def prepare():
    source = project()
    if source.exists() or (WORKSPACE / 'pnpm').exists():
        raise ValueError('occupied')
    browser, _ = pinned_inputs()
    reader_file = REPO / 'tools/package8-current-source-offline-validation.py'
    regular(reader_file)
    if sha(reader_file.read_bytes()) != '49b6335c21cf94cb341c0efdfe51fef564dd4dc94d9d1a00c5d7a23ccbac2248':
        raise ValueError('reader')
    spec = importlib.util.spec_from_file_location('p8_browser_pnpm_reader', reader_file)
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    values = reader.pnpm_values()  # Existing pinned archive + all891 member hashes.
    for base, files in [(WORKSPACE / 'pnpm', values), (source, {
            'package.json': PACKAGE, 'pnpm-workspace.yaml': WORKSPACE_YAML, 'pnpm-lock.yaml': browser})]:
        base.mkdir(exist_ok=False)
        for name, body in files.items():
            destination = base / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if destination.resolve(strict=False) != destination:
                raise ValueError('destination')
            with destination.open('xb') as stream:
                stream.write(body)
            if destination.read_bytes() != body:
                raise ValueError('readback')


def verify(installed=False):
    source = project()
    for file, body in [('package.json', PACKAGE), ('pnpm-workspace.yaml', WORKSPACE_YAML)]:
        regular(source / file)
        if (source / file).read_bytes() != body:
            raise ValueError('input changed')
    regular(source / 'pnpm-lock.yaml')
    receipt = validate_lock((source / 'pnpm-lock.yaml').read_bytes(), *pinned_inputs())
    if installed:
        recorded_file = WORKSPACE / 'resolved-lock-receipt.json'
        regular(recorded_file)
        if json.loads(recorded_file.read_bytes()) != receipt:
            raise ValueError('post-audit lock drift')
        base = source.resolve()
        for name, version in [('@firebase/rules-unit-testing', '4.0.1'), ('firebase', '11.10.0'), ('@grpc/grpc-js', '1.14.5')]:
            # grpc is transitive; its canonical pnpm directory is explicit.
            relative = ('node_modules/.pnpm/@grpc+grpc-js@1.14.5/node_modules/@grpc/grpc-js/package.json'
                        if name == '@grpc/grpc-js' else 'node_modules/' + name + '/package.json')
            file = source / relative
            if not file.resolve(strict=True).is_relative_to(base):
                raise ValueError('installed path')
            regular(file)
            data = json.loads(file.read_bytes())
            if data.get('name') != name or data.get('version') != version:
                raise ValueError('installed version')
        installed_lock = source / 'node_modules/.pnpm/lock.yaml'
        if not installed_lock.resolve(strict=True).is_relative_to(base):
            raise ValueError('installed lock path')
        regular(installed_lock)
        if installed_lock.read_bytes() != (source / 'pnpm-lock.yaml').read_bytes():
            raise ValueError('installed lock')
    else:
        with (WORKSPACE / 'resolved-lock-receipt.json').open('xb') as stream:
            stream.write((json.dumps(receipt, sort_keys=True) + '\n').encode())


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['--prepare-approved-probe-root']:
            prepare()
        elif sys.argv[1:] == ['--verify-resolved-lock']:
            verify()
        elif sys.argv[1:] == ['--verify-installed-metadata']:
            verify(installed=True)
        else:
            raise ValueError('arguments')
        print('P8_BROWSER_PROBE_INPUTS_PASS')
    except Exception:
        print('P8_BROWSER_PROBE_INPUTS_DENIED')
        sys.exit(1)
