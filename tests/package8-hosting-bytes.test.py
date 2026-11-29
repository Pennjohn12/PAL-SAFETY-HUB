import importlib.util
from pathlib import Path
import unittest
import contextlib
import io
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).resolve().parents[1] / "tools/package8-hosting-bytes-check.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class Response:
    def __init__(self, url, data=b"fixture", status=200, encoding="identity", content_type="text/html"):
        self.url, self.data, self.status = url, data, status
        self.headers = {"Content-Encoding": encoding, "Content-Type": content_type}
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def geturl(self): return self.url
    def read(self, amount):
        assert amount == probe.LIMIT + 1
        return self.data[:amount]


class Opener:
    def __init__(self, **options): self.options, self.calls = options, []
    def open(self, req, timeout):
        assert req.method == "GET" and timeout == 20
        assert not req.has_header("Authorization")
        self.calls.append(req.full_url)
        return Response(req.full_url, **self.options)


class Tests(unittest.TestCase):
    def test_exact_two_urls(self):
        opener = Opener()
        values = probe.collect(opener)
        self.assertEqual(opener.calls, list(probe.URLS))
        self.assertEqual(len(values), 2)
        self.assertEqual(values[0], values[1])
    def test_invalid_responses(self):
        for options in ({"data": b""}, {"data": b"x" * (probe.LIMIT + 1)}, {"status": 403}, {"encoding": "gzip"}, {"content_type": "application/json"}):
            with self.subTest(options=list(options)):
                with self.assertRaises(ValueError): probe.collect(Opener(**options))
    def test_redirect_rejected(self):
        with self.assertRaises(ValueError): probe.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.invalid/")
    def test_main_fixed_failure_suppresses_error(self):
        out = io.StringIO()
        with patch.object(probe, "collect", side_effect=ValueError("secret@example.invalid")), patch.object(probe.sys, "argv", ["probe"]), contextlib.redirect_stdout(out):
            self.assertEqual(probe.main(), 1)
        self.assertEqual(out.getvalue(), "P8_HOSTING_BYTES_PROCESS_FAIL\n")
    def test_main_pass_and_drift(self):
        for digest, status, marker in ((probe.EXPECTED, 0, "PASS"), ("0" * 64, 1, "DRIFT")):
            out = io.StringIO()
            with patch.object(probe, "collect", return_value=[(probe.EXPECTED_SIZE, digest), (probe.EXPECTED_SIZE, digest)]), patch.object(probe.sys, "argv", ["probe"]), contextlib.redirect_stdout(out):
                self.assertEqual(probe.main(), status)
            self.assertTrue(out.getvalue().endswith("P8_HOSTING_BYTES_" + marker + "\n"))


if __name__ == "__main__": unittest.main()
