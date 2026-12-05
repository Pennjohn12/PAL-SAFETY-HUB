"""Approved 00fcc78 source-data retrieval only. Never imports downloaded code."""
import base64
import difflib
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'output/package8-cli-15.32.0-review-227a09a'
META = 'https://registry.npmjs.org/firebase-tools/15.32.0'
TARBALL = 'https://registry.npmjs.org/firebase-tools/-/firebase-tools-15.32.0.tgz'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError('REDIRECT_DENIED')


def fetch(url, cap):
    # No proxy, cookies, credentials, redirects or retry loop.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    start = time.monotonic()
    with opener.open(urllib.request.Request(url, headers={'Accept-Encoding': 'identity'}), timeout=60) as response:
        if response.status != 200 or response.url != url or response.headers.get('Content-Encoding', 'identity') != 'identity':
            raise ValueError('HTTP_BOUNDARY')
        parts, count = [], 0
        while True:
            chunk = response.read(min(65536, cap + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > cap or time.monotonic() - start > 60:
                raise ValueError('RESPONSE_LIMIT')
            parts.append(chunk)
        return b''.join(parts)


def save(name, data):
    with (OUT / name).open('xb') as stream:
        stream.write(data)


def archive_files(data):
    files, seen, expanded = {}, set(), 0
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        for index, member in enumerate(archive, 1):
            name = member.name.rstrip('/') if member.isdir() else member.name
            parts = name.split('/')
            if (index > 10000 or not name or parts[0] != 'package'
                    or any(p in ('', '.', '..') or ':' in p or '\\' in p for p in parts)
                    or name.casefold() in seen or not (member.isfile() or member.isdir())):
                raise ValueError('ARCHIVE_PATH_OR_TYPE')
            seen.add(name.casefold())
            expanded += member.size
            if member.size < 0 or expanded > 64 * 1024 * 1024:
                raise ValueError('ARCHIVE_SIZE')
            if member.isfile():
                files[name] = archive.extractfile(member).read()
    return files, len(seen), expanded


def main():
    OUT.mkdir(exist_ok=False)
    metadata_bytes = fetch(META, 1024 * 1024)
    save('metadata.json', metadata_bytes)
    metadata = json.loads(metadata_bytes)
    dist = metadata['dist']
    if metadata['name'] != 'firebase-tools' or metadata['version'] != '15.32.0' or dist['tarball'] != TARBALL:
        raise ValueError('PACKAGE_IDENTITY')
    integrity = dist['integrity']
    if not re.fullmatch(r'sha512-[A-Za-z0-9+/]{86}==', integrity):
        raise ValueError('INTEGRITY_FORMAT')
    expected = base64.b64decode(integrity[7:], validate=True)
    data = fetch(TARBALL, 16 * 1024 * 1024)
    save('vendor.tgz', data)
    if hashlib.sha512(data).digest() != expected:
        raise ValueError('INTEGRITY_MISMATCH')
    current, entries, expanded = archive_files(data)
    old_data = (ROOT / 'output/package8-cli-15.28.1/vendor.tgz').read_bytes()
    old_manifest = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_FIREBASE_15_28_1_MANIFEST.json').read_text())
    if hashlib.sha256(old_data).hexdigest() != old_manifest['tarballSha256']:
        raise ValueError('OLD_ARCHIVE_HASH')
    old, _, _ = archive_files(old_data)
    observed = json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_SDK14_TOOL_FILES_RESULT_2026_10_16.json').read_text())
    records, diff = [], []
    for item in observed['files']:
        name = item['path']
        payload, prior = current['package/' + name], old['package/' + name]
        pin = old_manifest['files'][name]
        if len(prior) != pin['size'] or hashlib.sha256(prior).hexdigest() != pin['sha256']:
            raise ValueError('OLD_FILE_PIN')
        digest = hashlib.sha256(payload).hexdigest()
        matches = len(payload) == item['bytes'] and digest == item['sha256']
        records.append({'path': name, 'bytes': len(payload), 'sha256': digest, 'observedMatches': matches, 'changedFromReviewed': payload != prior})
        if payload != prior:
            diff.extend(difflib.unified_diff(prior.decode().splitlines(True), payload.decode().splitlines(True), fromfile='15.28.1/' + name, tofile='15.32.0/' + name))
    result = {'metadataSha256': hashlib.sha256(metadata_bytes).hexdigest(), 'archiveBytes': len(data), 'archiveSha256': hashlib.sha256(data).hexdigest(), 'integrity': integrity, 'entries': entries, 'expandedBytes': expanded, 'files': records, 'allObservedMatch': all(r['observedMatches'] for r in records), 'downloadedCodeExecuted': False}
    save('comparison.json', (json.dumps(result, indent=2) + '\n').encode())
    save('review.diff', ''.join(diff).encode())
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
