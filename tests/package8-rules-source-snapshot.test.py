import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).resolve().parents[1] / "tools/package8-rules-source-snapshot.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)
NAME = probe.PREFIX + "/rulesets/test-id"


class Tests(unittest.TestCase):
    def test_release_rejects_wrong_project_name_and_escape(self):
        self.assertEqual(probe.release_ruleset({"name": probe.RELEASES[0], "rulesetName": NAME}, probe.RELEASES[0]), NAME)
        for candidate in (NAME + "/../../other", NAME + "?token=secret", "projects/other/rulesets/id", None):
            with self.assertRaises(ValueError): probe.release_ruleset({"name": probe.RELEASES[0], "rulesetName": candidate}, probe.RELEASES[0])
        with self.assertRaises(ValueError): probe.release_ruleset({"name": "other", "rulesetName": NAME}, probe.RELEASES[0])
    def test_exact_source_bytes_and_names(self):
        for index, kind in enumerate(("firestore", "storage")):
            for ending in (".rules", ".staging.rules"):
                data = "rules_version = '2';\r\n// café\n"
                actual, category = probe.source_bytes({"name": NAME, "source": {"files": [{"name": kind + ending, "content": data}]}}, NAME, index)
                self.assertEqual(actual, data.encode())
                self.assertEqual(category, "STAGING" if "staging" in ending else "DEFAULT")
    def test_bad_file_schema_rejected(self):
        for files in ([], [{}, {}], [None], [{"name": "../firestore.rules", "content": "abc"}], [{"name": "firestore.rules", "content": ""}], [{"name": "firestore.rules", "content": 1}], [{"name": "firestore.rules", "content": "x" * (probe.RULE_LIMIT + 1)}]):
            with self.assertRaises(ValueError): probe.source_bytes({"name": NAME, "source": {"files": files}}, NAME, 0)
    def test_unsafe_get_rejected_before_network(self):
        opener = MagicMock()
        with self.assertRaises(ValueError): probe.get_json(opener, "https://other.invalid/", "SECRET")
        opener.open.assert_not_called()
    def test_redirect_refused(self):
        with self.assertRaises(ValueError): probe.NoRedirect().redirect_request()
    def test_get_is_bounded_and_authenticated_only_on_exact_host(self):
        response = MagicMock()
        response.status = 200
        response.geturl.return_value = "https://firebaserules.googleapis.com/v1/" + NAME
        response.headers = {"Content-Type": "application/json"}
        response.read.return_value = b'{"name":"fixture"}'
        opener = MagicMock()
        opener.open.return_value.__enter__.return_value = response
        self.assertEqual(probe.get_json(opener, NAME, "SECRET"), {"name": "fixture"})
        request = opener.open.call_args.args[0]
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.get_header("Authorization"), "Bearer SECRET")
        self.assertEqual(opener.open.call_args.kwargs, {"timeout": 20})
        response.read.assert_called_with(probe.LIMIT + 1)
        for body in (b"[]", b"{", b"x" * (probe.LIMIT + 1)):
            response.read.return_value = body
            with self.assertRaises((ValueError, json.JSONDecodeError)): probe.get_json(opener, NAME, "SECRET")
    def test_subprocess_output_cap_and_nonzero(self):
        for body, status, passes in ((b"abc", 0, True), (b"x" * 21, 0, False), (b"abc", 1, False)):
            child = MagicMock()
            child.stdout.read.return_value = body
            child.wait.return_value = status
            with patch.object(probe.subprocess, "Popen") as factory:
                factory.return_value.__enter__.return_value = child
                if passes: self.assertEqual(probe.bounded_gcloud(["auth", "list"], 20), body)
                else:
                    with self.assertRaises(ValueError): probe.bounded_gcloud(["auth", "list"], 20)
                child.stdout.read.assert_called_with(21)
                self.assertEqual(factory.call_args.args[0][:5], ["timeout", "--signal=TERM", "--kill-after=5s", "30s", "gcloud"])
                self.assertEqual(factory.call_args.kwargs["stderr"], probe.subprocess.DEVNULL)
    def run_main(self, expected_match=True, error=False):
        root = MagicMock()
        root.parent.resolve.return_value = root.parent
        root.parent.stat.return_value.st_uid = 0
        records, calls = {}, []
        contents = [b"firestore fixture\r\n", b"storage fixture\n"]
        def write(name, data):
            if name in records: raise FileExistsError()
            records[name] = data
        def get(opener, name, token):
            self.assertEqual(token, "x" * 32)
            calls.append(name)
            if error: raise ValueError("SECRET@example.invalid")
            if name in probe.RELEASES: return {"name": name, "rulesetName": NAME + str(probe.RELEASES.index(name))}
            index = int(name[-1])
            return {"name": name, "source": {"files": [{"name": probe.KINDS[index].lower() + ".rules", "content": contents[index].decode()}]}}
        expected = tuple(hashlib.sha256(x).hexdigest() for x in contents)
        if not expected_match: expected = (expected[0], "0" * 64)
        out = io.StringIO()
        with patch.object(probe, "ROOT", root), patch.object(probe.os, "getuid", return_value=0, create=True), patch.object(probe.os, "umask"), patch.object(probe.sys, "argv", ["probe"]), patch.dict(probe.os.environ, {"CLOUDSDK_CORE_PROJECT": probe.PROJECT}), patch.object(probe, "bounded_gcloud", side_effect=[(probe.ACCOUNT + "\n").encode(), b"x" * 32 + b"\n"]) as command, patch.object(probe, "get_json", side_effect=get), patch.object(probe, "write_once", side_effect=write), patch.object(probe, "EXPECTED", expected), contextlib.redirect_stdout(out):
            status = probe.main()
        self.assertNotIn("SECRET", out.getvalue())
        self.assertNotIn("x" * 32, out.getvalue())
        self.assertNotIn("fixture", out.getvalue())
        self.assertEqual(command.call_count, 2)
        return status, out.getvalue(), records, calls, contents
    def test_success_four_gets_and_private_exact_bytes(self):
        status, output, records, calls, contents = self.run_main()
        self.assertEqual(status, 0)
        self.assertEqual(calls, list(probe.RELEASES) + [NAME + "0", NAME + "1"])
        self.assertEqual(set(records), {"STARTED", "firestore.rules", "storage.rules", "manifest.json", "RESULT"})
        self.assertEqual(records["firestore.rules"], contents[0])
        self.assertEqual(records["storage.rules"], contents[1])
        self.assertEqual(len(json.loads(records["manifest.json"])), 2)
        self.assertTrue(output.endswith("P8_RULES_SNAPSHOT_PASS\n"))
    def test_storage_difference_requires_review(self):
        status, output, _, _, _ = self.run_main(expected_match=False)
        self.assertEqual(status, 1)
        self.assertIn("OBSERVED_DIFFERENT", output)
        self.assertTrue(output.endswith("P8_RULES_SNAPSHOT_REVIEW_REQUIRED\n"))
    def test_failure_preserves_only_fixed_records(self):
        status, output, records, calls, _ = self.run_main(error=True)
        self.assertEqual(status, 1)
        self.assertEqual(output, "P8_RULES_SNAPSHOT_PROCESS_FAIL\n")
        self.assertEqual(set(records), {"STARTED", "RESULT"})
        self.assertEqual(len(calls), 1)


if __name__ == "__main__": unittest.main()
