"""Four Staging rules metadata GETs; preserve exact rollback bytes privately."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import urllib.request

PROJECT = "pal-safety-hub-staging"
ACCOUNT = "jvpanettiere@gmail.com"
ROOT = Path("/home/jvpanettiere/.pal-p8-rules-baseline-1484a5c")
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


def write_once(name, data):
    if name not in ("STARTED", "firestore.rules", "storage.rules", "manifest.json", "RESULT"):
        raise ValueError("filename")
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or ROOT.resolve() != ROOT:
        raise ValueError("root")
    descriptor = os.open(ROOT / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as output:
        output.write(data)


def main():
    created = False
    token = None
    raw_token = None
    try:
        if len(sys.argv) != 1 or os.environ.get("CLOUDSDK_CORE_PROJECT") != PROJECT:
            raise ValueError("arguments")
        if ROOT.parent.resolve() != ROOT.parent or ROOT.parent.stat().st_uid != os.getuid():
            raise ValueError("parent")
        os.umask(0o077)
        ROOT.mkdir(mode=0o700)
        created = True
        write_once("STARTED", b"P8_RULES_SNAPSHOT_STARTED\n")
        if bounded_gcloud(["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"], 256) != (ACCOUNT + "\n").encode():
            raise ValueError("account")
        raw_token = bounded_gcloud(["auth", "print-access-token", "--account=" + ACCOUNT], 4096)
        if not re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,4095}\n", raw_token):
            raise ValueError("token")
        token = raw_token[:-1].decode("ascii")
        raw_token = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        names = [release_ruleset(get_json(opener, release, token), release) for release in RELEASES]
        records = []
        for index, name in enumerate(names):
            data, category = source_bytes(get_json(opener, name, token), name, index)
            digest = hashlib.sha256(data).hexdigest()
            write_once(KINDS[index].lower() + ".rules", data)
            records.append({"kind": KINDS[index], "ruleset": name.rsplit("/", 1)[1], "filename": category, "bytes": len(data), "sha256": digest, "expectedMatch": digest == EXPECTED[index]})
        token = None
        write_once("manifest.json", (json.dumps(records, sort_keys=True, separators=(",", ":")) + "\n").encode())
        matched = all(record["expectedMatch"] for record in records)
        result = "P8_RULES_SNAPSHOT_PASS" if matched else "P8_RULES_SNAPSHOT_REVIEW_REQUIRED"
        write_once("RESULT", (result + "\n").encode())
        for record in records:
            label = "KNOWN_MATCH" if record["kind"] == "FIRESTORE" else "EXPECTED_MATCH"
            if not record["expectedMatch"]:
                label = "DRIFT" if record["kind"] == "FIRESTORE" else "OBSERVED_DIFFERENT"
            print(f"P8_RULES_{record['kind']}|RULESET_{record['ruleset']}|FILE_{record['filename']}|BYTES_{record['bytes']}|SHA_{record['sha256']}|{label}")
        print(result)
        return 0 if matched else 1
    except Exception:
        if created:
            try:
                write_once("RESULT", b"P8_RULES_SNAPSHOT_PROCESS_FAIL\n")
            except Exception:
                pass
        print("P8_RULES_SNAPSHOT_PROCESS_FAIL")
        return 1
    finally:
        token = None
        raw_token = None


if __name__ == "__main__":
    sys.exit(main())
