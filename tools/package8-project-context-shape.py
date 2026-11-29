"""Fixed-output probe for the Cloud SDK selected-project byte shape.

No token, API request, persistent configuration change, or arbitrary output.
"""
import hashlib
from pathlib import Path
import subprocess
import sys

HOME = Path('/home/jvpanettiere')
PROJECT = b'pal-safety-hub-staging'
GCLOUD = '/usr/lib/google-cloud-sdk/bin/gcloud'
CAP = 256


def shape(data):
    cases = {
        PROJECT + b'\n': 'STAGING_LF', PROJECT: 'STAGING_NO_LF', PROJECT + b'\r\n': 'STAGING_CRLF',
        b'(unset)\n': 'UNSET_LF', b'(unset)': 'UNSET_NO_LF', b'(unset)\r\n': 'UNSET_CRLF',
        b'': 'EMPTY', b'\n': 'LF_ONLY', b'\r\n': 'CRLF_ONLY',
    }
    return cases.get(data, 'OTHER')


def probe():
    env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'CLOUDSDK_CONFIG': str(HOME / '.config/gcloud'),
           'CLOUDSDK_PYTHON': '/usr/bin/python3.12', 'CLOUDSDK_CORE_DISABLE_PROMPTS': '1',
           'CLOUDSDK_CORE_DISABLE_FILE_LOGGING': 'true'}
    with subprocess.Popen(['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', '30s', GCLOUD,
                           'config', 'get-value', 'project'], env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        data = proc.stdout.read(CAP + 1)
        if len(data) > CAP:
            proc.terminate()
            return 'RC_NONZERO', 'OVERSIZE', 'UNAVAILABLE', 'OTHER'
        rc = proc.wait(timeout=35)
    return ('RC_ZERO' if rc == 0 else 'RC_NONZERO', str(len(data)), hashlib.sha256(data).hexdigest(), shape(data))


def main():
    if sys.argv[1:] != ['--read-only-project-shape']:
        print('P8_PROJECT_SHAPE_STOP|ARGUMENT'); return 1
    try:
        rc, length, digest, category = probe()
        print(f'P8_PROJECT_SHAPE|RC={rc}|BYTES={length}|SHA256={digest}|SHAPE={category}')
        print('P8_PROJECT_SHAPE_COMPLETE'); return 0
    except Exception:
        print('P8_PROJECT_SHAPE_STOP|PROBE'); return 1


if __name__ == '__main__':
    sys.exit(main())
