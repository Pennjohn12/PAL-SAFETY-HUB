"""Read-only bounded CAFS byte/filename diagnostic; never restore or repair."""
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import sys

STORES = {
    'ORIGINAL': Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-current-source-sdk14-probe-8de4d9b\state\store\v11'),
    'R05': Path(r'C:\Users\JVPAN\AppData\Local\Temp\pal-p8-field-read-sdk14-r05\store\v11'),
}
MAX_BYTES = 268435456


def content_matches(prefix, leaf, body):
    # Pinned pnpm getFilePathByModeInCafs/contentPathFromHex uses two
    # hex prefix characters and the remaining digest, optional '-exec'.
    if not re.fullmatch(r'[0-9a-f]{2}', prefix):
        raise ValueError('shape')
    if not re.fullmatch(r'[0-9a-f]{126}(?:-exec)?', leaf):
        raise ValueError('shape')
    if len(body) > 16777216:
        raise ValueError('bound')
    return hashlib.sha512(body).hexdigest() == prefix + leaf.removesuffix('-exec')


def regular(path, directory=False):
    if path.is_symlink() or path.is_junction():
        raise ValueError('link')
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError('type')


def index_summary(connection):
    connection.execute('PRAGMA query_only=ON')
    total = connection.execute('SELECT count(*) FROM package_index').fetchone()[0]
    target = connection.execute('SELECT count(*) FROM package_index WHERE key LIKE ?',
                                ('%\tfirebase-functions@7.4.0',)).fetchone()[0]
    if not 0 < total <= 20000 or not 0 <= target <= 1:
        raise ValueError('index bound')
    return {'rows': total, 'targetRows': target}


def inspect_store(root):
    # Only fixed main paths are accepted. No source modification/WAL/checkpoint.
    if root not in STORES.values():
        raise ValueError('scope')
    for directory in (root.parent.parent, root.parent, root, root / 'files'):
        regular(directory, directory=True)
    index = root / 'index.db'
    regular(index)
    if index.stat().st_size > MAX_BYTES:
        raise ValueError('index size')
    before = hashlib.sha256(index.read_bytes()).hexdigest()
    with sqlite3.connect(index.as_uri() + '?mode=ro&immutable=1', uri=True) as connection:
        metadata = index_summary(connection)
    connection.close()
    counts = {'checked': 0, 'mismatches': 0, 'bytes': 0}
    prefixes = list((root / 'files').iterdir())
    if len(prefixes) > 256:
        raise ValueError('prefix bound')
    for prefix in prefixes:
        regular(prefix, directory=True)
        if not re.fullmatch(r'[0-9a-f]{2}', prefix.name):
            raise ValueError('prefix')
        leaves = list(prefix.iterdir())
        if len(leaves) + counts['checked'] > 20000:
            raise ValueError('file bound')
        for leaf in leaves:
            regular(leaf)
            size = leaf.stat().st_size
            if size > 16777216 or counts['bytes'] + size > MAX_BYTES:
                raise ValueError('byte bound')
            body = leaf.read_bytes()
            if len(body) != size:
                raise ValueError('changed')
            counts['checked'] += 1
            counts['bytes'] += size
            counts['mismatches'] += int(not content_matches(prefix.name, leaf.name, body))
    if before != hashlib.sha256(index.read_bytes()).hexdigest():
        raise ValueError('index changed')
    return {**metadata, **counts, 'indexSha256': before}


if __name__ == '__main__':
    try:
        if sys.argv[1:]:
            raise ValueError('arguments')
        result = {label: inspect_store(root) for label, root in STORES.items()}
        print('P8_STORE_CONTENT_READONLY|' + json.dumps(result, sort_keys=True))
    except Exception:
        print('P8_STORE_CONTENT_READONLY_STOP')
        sys.exit(1)
