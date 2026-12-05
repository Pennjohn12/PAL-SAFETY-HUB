"""One exact operation GET; bootstrap supplies hash-verified p8_review_base."""
import json
import os
import re
import stat
import sys
import types
import hashlib
import p8_review_base as base


def redact(message, token):
    base.require(type(message) is str and len(message) <= 65536)
    if token:
        message = message.replace(token, '[REDACTED_TOKEN]')
    message = re.sub(r'-----BEGIN[^\n]*PRIVATE KEY-----.*?-----END[^\n]*PRIVATE KEY-----', '[REDACTED_KEY]', message, flags=re.S)
    message = re.sub(r'(?i)\bBearer\s+\S+', 'Bearer [REDACTED]', message)
    message = re.sub(r'(?i)\b(?:https?|gs)://\S+', '[REDACTED_URL]', message)
    message = re.sub(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b', '[REDACTED_EMAIL]', message)
    message = re.sub(r'(?i)(\b(?:access_token|refresh_token|id_token|password|secret|api_key|authorization)\b\s*[:=]\s*)[^\s,;]+', r'\1[REDACTED]', message)
    message = re.sub(r'\b(?:ya29\.[A-Za-z0-9._~-]+|AIza[A-Za-z0-9_-]+|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b', '[REDACTED_TOKEN]', message)
    message = ''.join(c for c in message if c in '\n\t' or c.isprintable())
    return message[:8192], len(message) > 8192


def main():
    record = {'status': 'STOP', 'stage': 'LOCAL', 'cli': 0, 'httpGets': 0, 'retryAllowed': False}
    token = None
    fd = None
    try:
        base.require(sys.argv[1:] == ['--read-once'])
        for directory in (base.ROOT, base.ROOT / 'tools'):
            s = directory.lstat()
            base.require(directory.resolve(strict=True) == directory and stat.S_ISDIR(s.st_mode)
                         and s.st_uid == os.getuid() and stat.S_IMODE(s.st_mode) == 0o700)
        modules = {}
        for name, (size, sha) in base.PINS.items():
            path = base.ROOT / 'tools' / name
            base.require(path.resolve(strict=True) == path)
            source_fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                s = os.fstat(source_fd)
                base.require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid()
                             and stat.S_IMODE(s.st_mode) == 0o600 and s.st_size == size)
                raw = os.read(source_fd, size + 1)
                after = os.fstat(source_fd)
                base.require(all(getattr(s, k) == getattr(after, k) for k in
                                 ('st_dev', 'st_ino', 'st_size', 'st_mode', 'st_uid', 'st_mtime_ns', 'st_ctime_ns')))
                base.require(len(raw) == size and hashlib.sha256(raw).hexdigest() == sha)
            finally:
                os.close(source_fd)
            module = types.ModuleType(name)
            module.__file__ = str(path)
            exec(compile(raw, str(path), 'exec'), module.__dict__)
            modules[name] = module
        transport = modules['package8-disabled-readback-diagnostic.py']
        upload = modules['package8-sdk14-source-upload.py']
        context = modules['package8-sdk14-build-context.py']
        transport.ROOT = base.ROOT
        fd = os.open(base.ROOT / 'readonly-error-88e2a9a.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)

        def command(args, cap=65536):
            base.require(record['cli'] < 3)
            record['cli'] += 1
            return transport.command([transport.GCLOUD, *args, '--project=' + base.PROJECT,
                                      '--account=' + base.ACCOUNT], cap)

        record['stage'] = 'SESSION'
        base.require(command(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256)
                     == (base.ACCOUNT + '\n').encode())
        config = upload.parse(command(['config', 'list', '--format=json']))
        context.require_standard_context(config)
        base.require(config.get('core', {}).get('project') == base.PROJECT and config.get('core', {}).get('account') == base.ACCOUNT)
        for section in ('functions', 'builds', 'run', 'storage', 'iam'):
            base.require(config.get(section, {}) == {})
        raw = command(['auth', 'print-access-token'], 16384)
        base.require(re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,16382}\n', raw))
        token = raw[:-1].decode('ascii')
        record['stage'] = 'OPERATION'
        record['httpGets'] = 1
        _, raw = upload.http_once('cloudfunctions.googleapis.com', '/v2/' + base.OPERATION,
                                 None, {'Authorization': 'Bearer ' + token}, 'GET')
        op = upload.parse(raw)
        base.require(op.get('name') == base.OPERATION and op.get('done') is True and 'response' not in op)
        meta = op.get('metadata', {})
        base.require(meta.get('target') == base.FUNCTION and meta.get('verb') == 'update'
                     and meta.get('@type') == 'type.googleapis.com/google.cloud.functions.v2.OperationMetadata')
        error = op.get('error', {})
        base.require(type(error.get('code')) is int and 1 <= error['code'] <= 16)
        record['message'], record['truncated'] = redact(error.get('message'), token)
        record['code'] = error['code']
        record['operation'] = base.OPERATION
        record['status'] = 'REDACTED_ERROR_READ_COMPLETE'
    except Exception:
        record['status'] = 'STOP'
    finally:
        token = None
        if fd is not None:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(json.dumps(record, sort_keys=True).encode('ascii') + b'\n')
                stream.flush()
                os.fsync(stream.fileno())
        print('P8_ERROR_READ|' + json.dumps(record, sort_keys=True))
    return 0 if record['status'] == 'REDACTED_ERROR_READ_COMPLETE' else 1


if __name__ == '__main__':
    sys.exit(main())
