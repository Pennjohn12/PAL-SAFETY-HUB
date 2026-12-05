"""One read-only refresh, retaining evidence; no deployment, grants or deletion.

The upload directory contains five exact previously reviewed sources. Their
cloud queries and predicates are unchanged. Only inventory scratch retention
and its parser marker differ. Run once after independent review.
"""
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import sys

UPLOAD = Path('/home/jvpanettiere')
UPLOAD_PREFIX = 'pal-p8-refresh-73daf91-'
ROOT = Path('/home/jvpanettiere/.pal-p8-refresh-73daf91')
INVENTORY = ROOT / 'inventory'
PINS = {
    'package8-staging-readonly-inventory-v10.sh': (65526, 'c7ef787ea613f6f7a428ffa8c8cbca889d27dea43abe59677991a528bbcdd173'),
    'package8-inventory-output-parser-v10.sh': (3703, '906045870942766ddd89c365c48aecea740279baab19f82e1893c9218fc50132'),
    'package8-active-rules-predeploy.py': (4910, '054bd8a7d939371a9ab1143693141ce2a1b8ac2c647ba4463584fac8970a0b7a'),
    'package8-hosting-bytes-check.py': (2051, '18e135a94c68acda3813891aa68262d9f303427651ca2f5dcf0816c5caade0b4'),
    'package8-hosting-release-check.py': (4389, '7df2c3e6483924a3d55abc26b39c685a3ee6e68b6b78134065695a8d87525836'),
}
BASELINE_MANIFEST = '83aa3ebd88c9bf8493e8165ae28fd9305e08657670a9deef741a3a0b450a6ad5'
HOSTING_RELEASE_OUTPUT = (
    b'P8_HOSTING_RELEASE|1788135398604000|ce0dcb55fcb37d0d|DEPLOY|2026-08-31T00:16:38.604Z|FINALIZED\n'
    b'P8_HOSTING_RELEASE_SHA|484446bbf53fcd05435d12ab535b29f3bfbe56f0b3adc9dd515b79b29648aab8\n'
    b'P8_HOSTING_RELEASE_PASS\n'
)


def read_pin(path, size, digest):
    if path.resolve(strict=True) != path:
        raise ValueError('path')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) not in (0o600, 0o644) or before.st_size != size:
            raise ValueError('file')
        data = os.read(fd, size + 1)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    fields = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
    if any(getattr(before, k) != getattr(after, k) for k in fields) or len(data) != size or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError('integrity')
    return data


def retained_sources(source, parser):
    source = source.decode('utf-8')
    old_root = "readonly INVENTORY_ROOT='/tmp/pal-p8-readonly-inventory-v10-5521415'"
    if source.count(old_root) != 1:
        raise ValueError('root patch')
    source = source.replace(old_root, "readonly INVENTORY_ROOT='" + INVENTORY.as_posix() + "'")
    start = source.index('cleanup() {\n')
    end = source.index('trap cleanup EXIT\n', start) + len('trap cleanup EXIT\n')
    # Replace the entire exit trap. Retain files on success AND failure.
    source = source[:start] + '''retain_evidence() {
  local rc=$?
  if [[ $created_root -eq 1 ]]; then
    if [[ "$(realpath -e -- "$INVENTORY_ROOT" 2>/dev/null || true)" != "$INVENTORY_ROOT" ]] ||
       [[ ! -d "$INVENTORY_ROOT" || -L "$INVENTORY_ROOT" ]] ||
       [[ "$(stat -c %u -- "$INVENTORY_ROOT" 2>/dev/null || true)" != "$(id -u)" ]]; then
      printf '%s\\n' INVENTORY_RETAINED_FAIL
      exit 97
    fi
    printf '%s\\n' INVENTORY_RETAINED_PASS
  fi
  exit "$rc"
}
trap retain_evidence EXIT
''' + source[end:]
    if 'rm -' in source:
        raise ValueError('unexpected deletion')
    parser = parser.decode('utf-8')
    if parser.count('expect_exact INVENTORY_CLEANUP_PASS') != 1:
        raise ValueError('parser patch')
    return source.encode(), parser.replace('expect_exact INVENTORY_CLEANUP_PASS', 'expect_exact INVENTORY_RETAINED_PASS').encode()


def environment():
    return {
        'HOME': '/home/jvpanettiere',
        'PATH': '/usr/lib/google-cloud-sdk/bin:/usr/bin:/bin',
        'CLOUDSDK_CONFIG': '/home/jvpanettiere/.config/gcloud',
        'CLOUDSDK_PYTHON': '/usr/bin/python3.12',
        'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
        'CLOUDSDK_CORE_PROJECT': 'pal-safety-hub-staging',
        'PAL_P8_INVENTORY_MODE': 'inventory',
        'LC_ALL': 'C',
    }


def write_new(name, data):
    fd = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)


def run(args, seconds):
    command = ['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', str(seconds) + 's', *args]
    with subprocess.Popen(command, cwd=ROOT, env=environment(), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        data = process.stdout.read(65537)
        if len(data) > 65536:
            process.terminate()
            raise ValueError('output cap')
        rc = process.wait(timeout=seconds + 10)
    return rc, data


def match_inventory(data):
    lines = data.decode('ascii').splitlines()
    if lines.count('INVENTORY_MANIFEST_SHA=' + BASELINE_MANIFEST) != 1:
        raise ValueError('protected baseline drift')


def match_hosting_release(data):
    # Exact bounded three-line grammar also rejects duplicates and extra output.
    if data != HOSTING_RELEASE_OUTPUT:
        raise ValueError('Hosting release drift')


def main():
    stage = 'SOURCE'
    created = False
    try:
        sources = {name: read_pin(UPLOAD / (UPLOAD_PREFIX + name), *pin) for name, pin in PINS.items()}
        shell, parser = retained_sources(sources['package8-staging-readonly-inventory-v10.sh'], sources['package8-inventory-output-parser-v10.sh'])
        os.umask(0o077)
        ROOT.mkdir(mode=0o700)
        created = True
        write_new('STARTED', b'P8_PROTECTED_REFRESH_STARTED\n')
        write_new('inventory.sh', shell)
        write_new('parser.sh', parser)
        for name, data in sources.items():
            if name.endswith('.py'):
                write_new(name, data)
        stage = 'INVENTORY'
        rc, data = run(['/bin/bash', '--noprofile', '--norc', str(ROOT / 'inventory.sh')], 600)
        write_new('inventory.stdout', data)
        if rc:
            raise ValueError('inventory process')
        stage = 'PARSE'
        rc, parsed = run(['/bin/bash', '--noprofile', '--norc', str(ROOT / 'parser.sh'), str(ROOT / 'inventory.stdout')], 15)
        write_new('parser.stdout', parsed)
        if rc or parsed != b'P8_INVENTORY_PARSE_PASS\n':
            raise ValueError('parse')
        stage = 'BASELINE'
        match_inventory(data)
        checks = (
            ('RULES', 'package8-active-rules-predeploy.py', b'P8_ACTIVE_RULES_BASELINE_PASS\n'),
            ('HOSTING_BYTES', 'package8-hosting-bytes-check.py', b'P8_HOSTING_BYTES_PASS\n'),
            ('HOSTING_RELEASE', 'package8-hosting-release-check.py', b'P8_HOSTING_RELEASE_PASS\n'),
        )
        for stage, name, marker in checks:
            rc, output = run(['/usr/bin/python3.12', '-I', '-B', str(ROOT / name)], 150)
            write_new(stage + '.stdout', output)
            if rc or not output.endswith(marker):
                raise ValueError('content baseline')
            if stage == 'HOSTING_RELEASE':
                match_hosting_release(output)
        write_new('RESULT', b'P8_PROTECTED_REFRESH_PASS\n')
        print('P8_PROTECTED_REFRESH_PASS')
        print('P8_PROTECTED_MANIFEST_SHA=' + BASELINE_MANIFEST)
        return 0
    except Exception:
        if created:
            try:
                write_new('RESULT', ('P8_PROTECTED_REFRESH_STOP|' + stage + '\n').encode())
            except Exception:
                pass
        print('P8_PROTECTED_REFRESH_STOP|' + stage)
        return 1


if __name__ == '__main__':
    sys.exit(main())
