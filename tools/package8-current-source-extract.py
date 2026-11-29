"""Extract the exact reviewed Package 8 source and portable pnpm into a secured root."""
import hashlib
import importlib.util
from pathlib import Path, PurePosixPath
import sys

ROOT = Path(__file__).resolve().parents[1]
READER = ROOT / 'tools' / 'package8-current-source-offline-validation.py'
READER_PIN = '49b6335c21cf94cb341c0efdfe51fef564dd4dc94d9d1a00c5d7a23ccbac2248'
WORKSPACE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-registry-c93cb27-r2')
SDK14_WORKSPACE = Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b')


def sha(value):
    return hashlib.sha256(value).hexdigest()


def load_reader():
    body = READER.read_bytes()
    if sha(body) != READER_PIN:
        raise ValueError('reader pin')
    spec = importlib.util.spec_from_file_location('package8_source_reader', READER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def create_tree(root, values):
    if root.exists() or root.is_symlink():
        raise ValueError('destination occupied')
    root.mkdir(parents=False, exist_ok=False)
    for name in sorted(values):
        relative = PurePosixPath(name)
        if relative.is_absolute() or '..' in relative.parts or '\\' in name or ':' in name:
            raise ValueError('destination path')
        destination = root.joinpath(*relative.parts)
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.resolve(strict=False) != destination:
            raise ValueError('destination resolution')
        with destination.open('xb') as stream:
            stream.write(values[name])
    for name, expected in values.items():
        path = root.joinpath(*PurePosixPath(name).parts)
        if path.is_symlink() or not path.is_file() or path.read_bytes() != expected:
            raise ValueError('extracted bytes')


def extract_payload(workspace):
    payload = workspace / 'payload'
    if payload.exists() or payload.is_symlink():
        raise ValueError('payload occupied')
    payload.mkdir(exist_ok=False)
    tools = payload / 'tools'
    tools.mkdir(exist_ok=False)
    reader = load_reader()
    source, _ = reader.source_values()
    pnpm = reader.pnpm_values()
    create_tree(payload / 'source', source)
    create_tree(tools / 'pnpm', pnpm)
    return payload


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv not in (['--approved-secured-extraction'],
                        ['--approved-secured-extraction', '--sdk14-probe']):
            raise ValueError('argument')
        workspace = SDK14_WORKSPACE if '--sdk14-probe' in argv else WORKSPACE
        if (workspace.resolve(strict=True) != workspace or workspace.is_symlink() or
                not workspace.is_dir()):
            raise ValueError('workspace')
        extract_payload(workspace)
        print('P8_CURRENT_SOURCE_SECURED_EXTRACTION_PASS')
        return 0
    except Exception:
        print('P8_CURRENT_SOURCE_SECURED_EXTRACTION_STOP')
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
