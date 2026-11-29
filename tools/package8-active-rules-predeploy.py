"""Four read-only GETs: verify active Staging rules remain at the rollback baseline."""
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

PROJECT = "pal-safety-hub-staging"
ACCOUNT = "jvpanettiere@gmail.com"
PREFIX = "projects/" + PROJECT
RELEASES = (PREFIX + "/releases/cloud.firestore", PREFIX + "/releases/firebase.storage/pal-safety-hub-staging.firebasestorage.app")
EXPECTED = ("54565e484da85ec99c0efb4f77183ad0f9e578ab0e39a065083a747d8d0509af", "2fb5033fa5ab6ad8bb95e4c33dba8b6e91fc1f74d74f339831d97cd38b7e2abf")
KINDS = ("FIRESTORE", "STORAGE")
LIMIT = 2097152
RULE_LIMIT = 1048576
RULESET = re.compile(re.escape(PREFIX) + r"/rulesets/[A-Za-z0-9_-]{1,128}\Z")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("redirect")


def bounded_gcloud(args, limit):
    # timeout bounds the child; only a bounded stdout prefix enters Python.
    with subprocess.Popen(["timeout", "--signal=TERM", "--kill-after=5s", "30s", "gcloud", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        value = process.stdout.read(limit + 1)
        if len(value) > limit:
            process.terminate()
            raise ValueError("process cap")
        if process.wait(timeout=35) != 0:
            raise ValueError("process")
        return value


def get_json(opener, name, token):
    if name not in RELEASES and not RULESET.fullmatch(name):
        raise ValueError("resource")
    url = "https://firebaserules.googleapis.com/v1/" + name
    req = urllib.request.Request(url, method="GET", headers={"Authorization": "Bearer " + token, "Accept-Encoding": "identity"})
    with opener.open(req, timeout=20) as response:
        if response.status != 200 or response.geturl() != url:
            raise ValueError("response")
        if response.headers.get("Content-Encoding", "identity") != "identity" or response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            raise ValueError("encoding")
        raw = response.read(LIMIT + 1)
        if not raw or len(raw) > LIMIT:
            raise ValueError("response cap")
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("schema")
        return value


def release_ruleset(value, expected):
    name = value.get("rulesetName")
    if value.get("name") != expected or not isinstance(name, str) or not RULESET.fullmatch(name):
        raise ValueError("release")
    return name


def source_bytes(value, name, index):
    if value.get("name") != name or not isinstance(value.get("source"), dict):
        raise ValueError("ruleset")
    files = value["source"].get("files")
    if not isinstance(files, list) or len(files) != 1 or not isinstance(files[0], dict):
        raise ValueError("files")
    entry = files[0]
    kind = KINDS[index].lower()
    if entry.get("name") not in (kind + ".rules", kind + ".staging.rules") or not isinstance(entry.get("content"), str):
        raise ValueError("file")
    data = entry["content"].encode("utf-8")
    if not data or len(data) > RULE_LIMIT:
        raise ValueError("source cap")
    return data, "STAGING" if ".staging." in entry["name"] else "DEFAULT"


EXPECTED_IDS = ('d7fc6efa-ead1-4570-9171-1bdcda11d27f', 'b4757717-e021-467f-a12d-2941c0929baf')
EXPECTED_SIZES = (13778, 4533)

def main():
    token = raw_token = None
    try:
        if len(sys.argv) != 1 or os.environ.get('CLOUDSDK_CORE_PROJECT') != PROJECT:
            raise ValueError('arguments')
        if bounded_gcloud(['auth', 'list', '--filter=status:ACTIVE', '--format=value(account)'], 256) != (ACCOUNT + '\n').encode():
            raise ValueError('account')
        raw_token = bounded_gcloud(['auth', 'print-access-token', '--account=' + ACCOUNT], 4096)
        if not re.fullmatch(rb'[A-Za-z0-9._~+/-]{20,4095}\n', raw_token):
            raise ValueError('token')
        token = raw_token[:-1].decode('ascii')
        raw_token = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        names = [release_ruleset(get_json(opener, release, token), release) for release in RELEASES]
        if names != [PREFIX + '/rulesets/' + rid for rid in EXPECTED_IDS]:
            raise ValueError('release drift')
        for index, name in enumerate(names):
            data, category = source_bytes(get_json(opener, name, token), name, index)
            if len(data) != EXPECTED_SIZES[index] or hashlib.sha256(data).hexdigest() != EXPECTED[index]:
                raise ValueError('source drift')
        token = None
        print('P8_ACTIVE_RULES_BASELINE_PASS')
        return 0
    except Exception:
        print('P8_ACTIVE_RULES_BASELINE_STOP')
        return 1
    finally:
        token = raw_token = None

if __name__ == '__main__':
    sys.exit(main())
