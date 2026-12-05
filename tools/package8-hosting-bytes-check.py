"""Two fixed public Staging index GETs; no credentials, redirects or disk writes."""
import hashlib
import sys
import urllib.request

URLS = (
    "https://pal-safety-hub-staging.web.app/",
    "https://pal-safety-hub-staging.firebaseapp.com/",
)
EXPECTED = "458e83113123394d2a9eb5d31ff726c5807a7e2cf534dc2fe67ce244aa669c91"
EXPECTED_SIZE = 518544
LIMIT = 2097152


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("redirect")


def collect(opener):
    results = []
    for url in URLS:
        request = urllib.request.Request(url, method="GET", headers={"Accept-Encoding": "identity"})
        with opener.open(request, timeout=20) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError("status")
            if response.headers.get("Content-Encoding", "identity") != "identity":
                raise ValueError("encoding")
            if response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "text/html":
                raise ValueError("content type")
            data = response.read(LIMIT + 1)
            if not data or len(data) > LIMIT:
                raise ValueError("size")
            results.append((len(data), hashlib.sha256(data).hexdigest()))
    return results


def main():
    try:
        if len(sys.argv) != 1:
            raise ValueError("arguments")
        results = collect(urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect()))
        for number, (size, digest) in enumerate(results, 1):
            print(f"P8_HOSTING_{number}|HTTP_200|HTML|BYTES_{size}|SHA_{digest}")
        matches = all(digest == EXPECTED and size == EXPECTED_SIZE for size, digest in results)
        print("P8_HOSTING_BYTES_PASS" if matches else "P8_HOSTING_BYTES_DRIFT")
        return 0 if matches else 1
    except Exception:
        print("P8_HOSTING_BYTES_PROCESS_FAIL")
        return 1


if __name__ == "__main__":
    sys.exit(main())
