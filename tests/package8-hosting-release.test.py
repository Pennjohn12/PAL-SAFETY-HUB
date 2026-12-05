import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location("probe", Path(__file__).resolve().parents[1] / "tools/package8-hosting-release-check.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def fixture():
    return {"name": p.CHANNEL, "release": {"name": p.SITE + "/releases/test-release", "type": "DEPLOY", "releaseTime": "2026-09-07T12:00:00.123456789Z", "version": {"name": p.SITE + "/versions/test-version", "status": "FINALIZED"}}}


class Tests(unittest.TestCase):
    def test_resource_forms(self):
        value = fixture()
        self.assertEqual(p.project(value)["version"], "test-version")
        value["release"]["name"] = p.CHANNEL + "/releases/test-release"
        self.assertEqual(p.project(value)["release"], "test-release")

    def test_rejects_foreign_and_escaped_resources(self):
        for key in ("name", "version"):
            for suffix in ("../escape", "x?token=secret", "x\n", "x/y", "x%2fy", "x" * 129):
                v = fixture()
                if key == "name":
                    v["release"]["name"] = p.SITE + "/releases/" + suffix
                else:
                    v["release"]["version"]["name"] = p.SITE + "/versions/" + suffix
                with self.assertRaises(ValueError):
                    p.project(v)
        v = fixture()
        v["name"] = "sites/production/channels/live"
        with self.assertRaises(ValueError):
            p.project(v)

    def test_bad_status_and_time(self):
        for field, value in (("type", "SITE_DISABLE"), ("releaseTime", "2026-99-07T12:00:00Z"), ("releaseTime", "raw secret"), ("version", {})):
            v = fixture()
            v["release"][field] = value
            with self.assertRaises(ValueError):
                p.project(v)

    def test_allowlisted_projection(self):
        v = fixture()
        v["url"] = "sensitive"
        v["release"]["releaseUser"] = {"email": "sensitive"}
        v["release"]["version"]["config"] = {"headers": "sensitive"}
        self.assertNotIn("sensitive", json.dumps(p.project(v)))
        self.assertEqual(len(p.project(v)), 5)

    def test_exact_get_and_caps(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = p.URL
        response.headers = {"Content-Type": "application/json"}
        response.read.return_value = json.dumps(fixture()).encode()
        opener = MagicMock()
        opener.open.return_value = response
        self.assertEqual(p.get_json(opener, "private"), fixture())
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, p.URL)
        self.assertEqual(req.method, "GET")
        response.read.assert_called_once_with(p.LIMIT + 1)
        response.read.return_value = b"x" * (p.LIMIT + 1)
        with self.assertRaises(ValueError):
            p.get_json(opener, "private")
        response.geturl.return_value = "https://other.invalid"
        with self.assertRaises(ValueError):
            p.get_json(opener, "private")

    def test_single_query_and_fixed_failure(self):
        for failure in (False, True):
            out = io.StringIO()
            with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": p.PROJECT}), patch.object(p, "bounded_gcloud", side_effect=[(p.ACCOUNT + "\n").encode(), b"a" * 30 + b"\n"]), patch.object(p, "get_json", side_effect=ValueError("private secret") if failure else None, return_value=fixture()) as get, contextlib.redirect_stdout(out):
                self.assertEqual(p.main(), int(failure))
            get.assert_called_once()
            self.assertNotIn("private", out.getvalue())
            self.assertIn("PROCESS_FAIL" if failure else "P8_HOSTING_RELEASE_PASS", out.getvalue())

    def test_wrong_project_stops_before_credentials(self):
        with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": "production"}), patch.object(p, "bounded_gcloud") as child, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(p.main(), 1)
            child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
