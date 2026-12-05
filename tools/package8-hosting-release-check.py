"""One exact Staging live-channel metadata GET; no files or cloud writes."""
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.request

PROJECT = "pal-safety-hub-staging"
ACCOUNT = "jvpanettiere@gmail.com"
SITE = "sites/" + PROJECT
CHANNEL = SITE + "/channels/live"
URL = "https://firebasehosting.googleapis.com/v1beta1/" + CHANNEL
LIMIT = 2097152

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


def get_json(opener, token):
    url = URL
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



def identifier(value, pattern):
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        raise ValueError("identifier")
    return value.rsplit("/", 1)[1]


def project(value):
    if value.get("name") != CHANNEL:
        raise ValueError("channel")
    release = value.get("release")
    if not isinstance(release, dict) or not isinstance(release.get("version"), dict):
        raise ValueError("release")
    version = release["version"]
    rid = identifier(release.get("name"), re.escape(SITE) + r"/(?:channels/live/)?releases/[A-Za-z0-9_-]{1,128}")
    vid = identifier(version.get("name"), re.escape(SITE) + r"/versions/[A-Za-z0-9_-]{1,128}")
    kind = release.get("type")
    if kind not in ("DEPLOY", "ROLLBACK") or version.get("status") != "FINALIZED":
        raise ValueError("status")
    stamp = release.get("releaseTime")
    if not isinstance(stamp, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z", stamp):
        raise ValueError("time")
    datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    return {"release": rid, "version": vid, "type": kind, "time": stamp, "status": "FINALIZED"}


def main():
    token = raw_token = None
    try:
        if len(sys.argv) != 1 or os.environ.get("CLOUDSDK_CORE_PROJECT") != PROJECT:
            raise ValueError("arguments")
        if bounded_gcloud(["auth", "list", "--filter=status:ACTIVE", "--format=value(account)"], 256) != (ACCOUNT + "\n").encode():
            raise ValueError("account")
        raw_token = bounded_gcloud(["auth", "print-access-token", "--account=" + ACCOUNT], 4096)
        if not re.fullmatch(rb"[A-Za-z0-9._~+/-]{20,4095}\n", raw_token):
            raise ValueError("token")
        token = raw_token[:-1].decode("ascii")
        raw_token = None
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
        record = project(get_json(opener, token))
        token = None
        print("P8_HOSTING_RELEASE|" + "|".join(record[k] for k in ("release", "version", "type", "time", "status")))
        digest = hashlib.sha256((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()).hexdigest()
        print("P8_HOSTING_RELEASE_SHA|" + digest)
        print("P8_HOSTING_RELEASE_PASS")
        return 0
    except Exception:
        print("P8_HOSTING_RELEASE_PROCESS_FAIL")
        return 1
    finally:
        token = raw_token = None


if __name__ == "__main__":
    sys.exit(main())
