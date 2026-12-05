import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch, MagicMock

spec = importlib.util.spec_from_file_location("probe", Path(__file__).resolve().parents[1] / "tools/package8-auth-config-check-v2.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


def fixture():
    return {"name": "projects/" + p.PROJECT + "/config", "signIn": {"email": {"enabled": True, "passwordRequired": True}, "anonymous": {"enabled": False}}, "mfa": {"state": "DISABLED"}, "authorizedDomains": ["localhost", p.PROJECT + ".web.app"], "emailPrivacyConfig": {"enableImprovedEmailPrivacy": True}}


class Tests(unittest.TestCase):
    def test_project_binding(self):
        v = fixture()
        for name in ("projects/production/config", "projects/353920863212/config/", "projects/353920863212/config"):
            v["name"] = name
            if name == "projects/353920863212/config":
                self.assertEqual(p.project(v)["MFA_STATE"], "DISABLED")
            else:
                with self.assertRaises(ValueError):
                    p.project(v)

    def test_absent_is_not_false(self):
        r = p.project({"name": fixture()["name"]})
        self.assertTrue(all(x == "ABSENT" for x in r.values()))
        self.assertEqual(p.project(fixture())["ANONYMOUS_ENABLED"], "FALSE")

    def test_boolean_types(self):
        for value in (None, 0, 1, "false", [], {}):
            v = fixture()
            v["signIn"]["email"]["enabled"] = value
            with self.assertRaises(ValueError):
                p.project(v)

    def test_mfa_fail_closed_schema(self):
        for mfa in ({"state": "new-state"}, {"newProvider": {}}, {"enabledProviders": ["unknown"]}, {"providerConfigs": [{"other": {}}]}, {"providerConfigs": [{"totpProviderConfig": {}, "state": "unknown"}]}):
            v = fixture()
            v["mfa"] = mfa
            with self.assertRaises(ValueError):
                p.project(v)
        v["mfa"] = {"state": "ENABLED", "enabledProviders": ["PHONE_SMS"], "providerConfigs": [{"state": "ENABLED", "totpProviderConfig": {"adjacentIntervals": 5}}]}
        self.assertEqual(p.project(v)["MFA_TOTP_STATE"], "ENABLED")

    def test_secret_exclusion(self):
        v = fixture()
        v["signIn"]["hashConfig"] = {"signerKey": "secret-marker"}
        v["notification"] = {"password": "secret-marker"}
        v["signIn"]["phoneNumber"] = {"testPhoneNumbers": {"secret-marker": "secret-marker"}}
        v["blockingFunctions"] = {"url": "secret-marker"}
        encoded = json.dumps(p.project(v))
        self.assertNotIn("secret-marker", encoded)
        self.assertNotIn("localhost", encoded)

    def test_domains_bounds_and_canonical_hash(self):
        v = fixture()
        expected = p.project(v)["DOMAINS_SHA"]
        v["authorizedDomains"].reverse()
        self.assertEqual(p.project(v)["DOMAINS_SHA"], expected)
        for domains in (["x", "x"], ["x\n"], ["x/y"], [None], ["x" * 254], "x", [str(x) for x in range(257)]):
            v["authorizedDomains"] = domains
            with self.assertRaises(ValueError):
                p.project(v)

    def test_one_query_and_fixed_failure(self):
        for failure in (False, True):
            out = io.StringIO()
            with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": p.PROJECT}), patch.object(p, "bounded_gcloud", side_effect=[(p.ACCOUNT + "\n").encode(), b"a" * 30 + b"\n"]), patch.object(p, "get_json", side_effect=ValueError("secret-marker") if failure else None, return_value=fixture()) as get, contextlib.redirect_stdout(out):
                self.assertEqual(p.main(), int(failure))
            get.assert_called_once()
            self.assertNotIn("secret-marker", out.getvalue())
            self.assertIn("P8_AUTH_CONFIG_V2_FAIL|GET|OTHER" if failure else "P8_AUTH_CONFIG_V2_PASS", out.getvalue())

    def test_finite_diagnostic_categories(self):
        errors = [(p.urllib.error.HTTPError(p.URL, 403, "secret-marker", {}, None), "GET|HTTP_403"), (ValueError("secret-marker"), "GET|OTHER"), (ValueError("encoding"), "GET|ENCODING")]
        for error, expected in errors:
            out = io.StringIO()
            with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": p.PROJECT}), patch.object(p, "bounded_gcloud", side_effect=[(p.ACCOUNT + "\n").encode(), b"a" * 30 + b"\n"]), patch.object(p, "get_json", side_effect=error), contextlib.redirect_stdout(out):
                self.assertEqual(p.main(), 1)
            self.assertEqual(out.getvalue(), "P8_AUTH_CONFIG_V2_FAIL|" + expected + "\n")

    def test_stage_stops(self):
        for index, expected in ((0, "ACCOUNT|OTHER"), (1, "TOKEN|OTHER")):
            out = io.StringIO()
            values = [(p.ACCOUNT + "\n").encode(), b"a" * 30 + b"\n"]
            values[index] = RuntimeError("secret-marker")
            with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": p.PROJECT}), patch.object(p, "bounded_gcloud", side_effect=values), patch.object(p, "get_json") as get, contextlib.redirect_stdout(out):
                self.assertEqual(p.main(), 1)
                get.assert_not_called()
            self.assertEqual(out.getvalue(), "P8_AUTH_CONFIG_V2_FAIL|" + expected + "\n")
        out = io.StringIO()
        with patch.object(p.sys, "argv", ["probe"]), patch.dict(p.os.environ, {"CLOUDSDK_CORE_PROJECT": p.PROJECT}), patch.object(p, "bounded_gcloud", side_effect=[(p.ACCOUNT + "\n").encode(), b"a" * 30 + b"\n"]), patch.object(p, "get_json", return_value={"name": "wrong"}) as get, contextlib.redirect_stdout(out):
            self.assertEqual(p.main(), 1)
            get.assert_called_once()
        self.assertEqual(out.getvalue(), "P8_AUTH_CONFIG_V2_FAIL|PROJECTION|PROJECT_NAME\n")

    def test_exact_get(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = p.URL
        response.headers = {"Content-Type": "application/json"}
        response.read.return_value = json.dumps(fixture()).encode()
        opener = MagicMock()
        opener.open.return_value = response
        p.get_json(opener, "private")
        req = opener.open.call_args.args[0]
        self.assertEqual(req.full_url, "https://identitytoolkit.googleapis.com/admin/v2/projects/pal-safety-hub-staging/config")
        self.assertEqual(req.method, "GET")
        response.read.assert_called_once_with(p.LIMIT + 1)


if __name__ == "__main__":
    unittest.main()
