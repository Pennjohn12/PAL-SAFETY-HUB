"""Create the next deterministic Package 8 disabled source checkpoint locally."""
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE_COMMIT = '4886cdeaaed0ca256746e2e7ce0386a868a382ea'
FUNCTIONS = 'functions-employee-link'
CONFIG_FILES = (
    'firebase.employee-link.staging.json',
    FUNCTIONS + '/.env.pal-safety-hub-staging',
    FUNCTIONS + '/package.json',
    FUNCTIONS + '/pnpm-lock.yaml',
    FUNCTIONS + '/pnpm-workspace.yaml',
)
EXPECTED_JS = frozenset(FUNCTIONS + '/' + name for name in (
    'activation-mode.js',
    'callable-error.js',
    'different-approver-provider.js',
    'employee-link-policy.js',
    'employee-link-production-binding.js',
    'employee-link-service.js',
    'employee-link-transaction-adapter.js',
    'endpoint-handlers.js',
    'firebase-admin-compat.js',
    'guarded-dispatch.js',
    'index.js',
    'privileged-auth-policy.js',
    'two-person-approval-policy.js',
))
EXPECTED_EXTERNAL = frozenset((
    'firebase-admin',
    'firebase-admin/auth',
    'firebase-admin/firestore',
    'firebase-admin/storage',
    'firebase-functions/params',
    'firebase-functions/v2/https',
    'node:crypto',
))
EXPECTED_EXPORTS = (
    'approveEmployeeLinkV1',
    'createEmployeeLinkPendingV1',
    'getMyLinkedEmployeeCenterV2',
    'relinkEmployeeIdentityV1',
    'resumeMyEmployeeLinkOperationV1',
    'revokeEmployeeLinkV1',
    'submitLinkedEmployeeFieldFormV2',
)
FILES = tuple(sorted(set(CONFIG_FILES) | EXPECTED_JS))
REQUIRE = re.compile(r"\brequire\s*\(\s*(['\"])([^'\"\r\n]+)\1\s*\)")
REQUIRE_TOKEN = re.compile(r'\brequire\b')
ES_IMPORT = re.compile(r'\b(?:import\s*(?:\(|[A-Za-z_*{])|export\s+(?:default|const|let|var|function|class|\{|\*))')
EXPORT = re.compile(r"^exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*callable\('([^']+)'\);$", re.MULTILINE)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def git_bytes(name):
    result = subprocess.run(
        ['git', 'show', SOURCE_COMMIT + ':' + name], cwd=ROOT,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15)
    return result.stdout


def _relative_target(source_name, request):
    if not request.startswith('./') or '\\' in request or '//' in request or ':' in request:
        raise ValueError('invalid relative require')
    request_path = PurePosixPath(request)
    if request_path.is_absolute() or '..' in request_path.parts or request_path.suffix not in ('', '.js'):
        raise ValueError('escaping or unsupported relative require')
    target = PurePosixPath(source_name).parent / request_path
    if not target.suffix:
        target = target.with_suffix('.js')
    normalized = target.as_posix()
    if not normalized.startswith(FUNCTIONS + '/'):
        raise ValueError('relative require escaped source')
    return normalized


def scan_contract(values):
    if not set(EXPECTED_JS).issubset(values):
        raise ValueError('missing expected JavaScript source')
    pending = [FUNCTIONS + '/index.js']
    observed = set()
    external = set()
    while pending:
        name = pending.pop()
        if name in observed:
            continue
        if name not in EXPECTED_JS or name not in values:
            raise ValueError('relative require allowlist drift')
        observed.add(name)
        text = values[name].decode('utf-8', errors='strict')
        if ES_IMPORT.search(text):
            raise ValueError('unsupported import syntax')
        tokens = list(REQUIRE_TOKEN.finditer(text))
        calls = []
        for token in tokens:
            call = REQUIRE.match(text, token.start())
            if call is None:
                raise ValueError('dynamic or malformed require')
            calls.append(call)
        if len({call.start() for call in calls}) != len(tokens):
            raise ValueError('ambiguous require')
        for call in calls:
            request = call.group(2)
            if request.startswith('.'):
                target = _relative_target(name, request)
                if target not in EXPECTED_JS or target not in values:
                    raise ValueError('unresolved relative require')
                pending.append(target)
            else:
                if request not in EXPECTED_EXTERNAL:
                    raise ValueError('external require allowlist drift')
                external.add(request)
    if observed != set(EXPECTED_JS):
        raise ValueError('entrypoint closure drift')
    if external != set(EXPECTED_EXTERNAL):
        raise ValueError('external require set drift')
    index = values[FUNCTIONS + '/index.js'].decode('utf-8', errors='strict')
    exports = EXPORT.findall(index)
    if len(exports) != len(EXPECTED_EXPORTS) or any(left != right for left, right in exports):
        raise ValueError('callable export form drift')
    if tuple(sorted(left for left, _ in exports)) != EXPECTED_EXPORTS:
        raise ValueError('callable export set drift')
    return tuple(sorted(observed)), tuple(sorted(external)), EXPECTED_EXPORTS


def validate_metadata(values):
    if set(values) != set(FILES):
        raise ValueError('unexpected source file set')
    config = json.loads(values['firebase.employee-link.staging.json'])
    if set(config) != {'functions'} or not isinstance(config['functions'], list) or len(config['functions']) != 1:
        raise ValueError('expanded deployment config')
    function = config['functions'][0]
    if function != {
        'source': FUNCTIONS,
        'codebase': 'employee-link-v1',
        'runtime': 'nodejs22',
        'ignore': ['node_modules', '.git', 'firebase-debug.log', 'firebase-debug.*.log'],
    }:
        raise ValueError('deployment config drift')
    env = values[FUNCTIONS + '/.env.pal-safety-hub-staging'].decode('utf-8').splitlines()
    if env != [
        'PAL_EMPLOYEE_LINK_SERVICE_ACCOUNT=pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com',
        'PAL_EMPLOYEE_LINK_ACTIVATION_MODE=disabled',
    ]:
        raise ValueError('disabled environment drift')
    package = json.loads(values[FUNCTIONS + '/package.json'])
    if package.get('engines') != {'node': '22', 'pnpm': '11.19.0'}:
        raise ValueError('runtime or package-manager drift')
    if package.get('dependencies') != {
        '@google-cloud/functions-framework': '5.0.5',
        'firebase-admin': '12.7.0',
        'firebase-functions': '6.6.0',
    } or 'devDependencies' in package or 'packageManager' in package:
        raise ValueError('dependency manifest drift')
    if package.get('scripts') != {
        'lint': 'node --check index.js',
        'audit:prod': 'pnpm audit --prod',
    }:
        raise ValueError('script contract drift')
    lock = values[FUNCTIONS + '/pnpm-lock.yaml'].decode('utf-8')
    workspace = values[FUNCTIONS + '/pnpm-workspace.yaml'].decode('utf-8')
    if not lock.startswith("lockfileVersion: '9.0'\n"):
        raise ValueError('lockfile version drift')
    for line in ('  qs: 6.16.0', '  uuid: 11.1.1'):
        if line not in lock or line not in workspace:
            raise ValueError('override drift')
    return scan_contract(values)


def source_files():
    values = {}
    for name in FILES:
        path = ROOT / name
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1048576:
            raise ValueError('source type or size')
        body = git_bytes(name)
        if not body or path.read_bytes() != body:
            raise ValueError('source differs from checkpoint')
        values[name] = body
    validate_metadata(values)
    return values


def archive(values):
    validate_metadata(values)
    for name in values:
        path = PurePosixPath(name)
        lowered = name.lower()
        if (path.is_absolute() or '..' in path.parts or '\\' in name or
                'node_modules' in path.parts or '.env.demo' in lowered or
                any(token in lowered for token in ('credential', 'service-account-key', 'private-key'))):
            raise ValueError('forbidden archive path')
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode='w', format=tarfile.USTAR_FORMAT) as output:
        for name in FILES:
            member = tarfile.TarInfo(name)
            member.size = len(values[name])
            member.mode = 0o600
            member.uid = member.gid = member.mtime = 0
            member.uname = member.gname = ''
            output.addfile(member, io.BytesIO(values[name]))
    gzip_buffer = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', compresslevel=9, fileobj=gzip_buffer, mtime=0) as output:
        output.write(tar_buffer.getvalue())
    return gzip_buffer.getvalue()


def build_manifest(values, payload):
    javascript, external, exports = validate_metadata(values)
    return {
        'format': 'pal-package8-disabled-source-v2',
        'sourceCommit': SOURCE_COMMIT,
        'pnpmVersion': '11.19.0',
        'callableExports': list(exports),
        'javascriptClosure': list(javascript),
        'externalRequires': list(external),
        'archiveBytes': len(payload),
        'archiveSha256': sha(payload),
        'files': [
            {'path': name, 'bytes': len(values[name]), 'sha256': sha(values[name])}
            for name in FILES
        ],
    }


def main():
    values = source_files()
    payload = archive(values)
    manifest = build_manifest(values, payload)
    destination = ROOT / 'output' / ('package8-disabled-' + SOURCE_COMMIT[:7])
    control_manifest = ROOT / 'PAL_CONTROL' / 'PACKAGE_8_DISABLED_CURRENT_SOURCE_MANIFEST.json'
    if destination.exists() or destination.is_symlink() or control_manifest.exists() or control_manifest.is_symlink():
        raise ValueError('destination already exists')
    destination.mkdir(parents=True, exist_ok=False)
    (destination / 'source.tgz').write_bytes(payload)
    serialized = json.dumps(manifest, indent=2) + '\n'
    (destination / 'manifest.json').write_text(serialized, encoding='utf-8', newline='\n')
    control_manifest.write_text(serialized, encoding='utf-8', newline='\n')
    if (destination / 'source.tgz').read_bytes() != payload:
        raise ValueError('archive write mismatch')
    print(json.dumps({
        'archiveBytes': manifest['archiveBytes'],
        'archiveSha256': manifest['archiveSha256'],
        'fileCount': len(manifest['files']),
        'sourceCommit': SOURCE_COMMIT,
    }, sort_keys=True))


if __name__ == '__main__':
    main()
