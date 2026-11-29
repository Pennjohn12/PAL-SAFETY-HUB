"""Focused offline helper/orchestration/HTTP-boundary tests. No credentials."""
import contextlib
import hashlib
import importlib.util
import io
import json
import tarfile
import stat
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load('tools_actas', ROOT / 'tools/package8-sdk14-tools-actas-1532.py')
p = load('private_helper', ROOT / 'tools/package8-private-readiness.py')
c = load('context_helper', ROOT / 'tools/package8-sdk14-build-context.py')


class ToolsActAsTests(unittest.TestCase):
    def run_main(self, fail=None, wrong_version=False, bad_token=False, prior_version=False):
        calls = []
        hits = {}
        def step(label):
            calls.append(label)
            hits[label] = hits.get(label, 0) + 1
            if fail == label or fail == label + '_' + str(hits[label]):
                raise ValueError('SENSITIVE token email path')
        def version(args, cap, name):
            self.assertEqual(args, ['--version'])
            self.assertEqual(cap, 256)
            step('version_' + name)
            if prior_version and name == 'firebase':
                return b'15.28.1\n'
            return b'wrong' if wrong_version else {'node': b'v22.23.2\n', 'firebase': b'15.32.0\n', 'pnpm': b'11.19.0\n'}[name]
        def command(args, cap):
            self.assertEqual(args[0], m.GCLOUD)
            self.assertIn('--project=' + m.PROJECT, args)
            if args[1:3] == ['auth', 'list']:
                step('account'); return (m.ACCOUNT + '\n').encode()
            self.assertIn('--account=' + m.ACCOUNT, args)
            if args[1:3] == ['config', 'list']:
                step('context'); return b'{}'
            if args[1:3] == ['projects', 'describe']:
                step('project'); return json.dumps({'projectId': m.PROJECT, 'projectNumber': m.NUMBER, 'lifecycleState': 'ACTIVE'}).encode()
            self.assertEqual(args[1:3], ['auth', 'print-access-token'])
            step('token'); return b'invalid\n' if bad_token else b'SYNTHETIC_ONLY_TOKEN_12345\n'
        def actas(opener, token):
            self.assertEqual(token, 'SYNTHETIC_ONLY_TOKEN_12345')
            step('actas')
        private = SimpleNamespace(verify_private=lambda: step('tree'), verify_cli=lambda: step('cli'),
                                  tool_identity=lambda name: step('identity_' + name), run=version,
                                  NoRedirect=p.NoRedirect, test_runtime_actas=actas)
        def helpers():
            step('helpers')
            return {'private': private, 'context': c, 'transport': SimpleNamespace(command=command)}
        out = io.StringIO()
        with patch.object(m, 'load_helpers', side_effect=helpers), patch.object(m.sys, 'argv', ['check', '--read-only-tools-actas']), contextlib.redirect_stdout(out):
            code = m.main()
        self.assertNotIn('SENSITIVE', out.getvalue())
        self.assertNotIn('SYNTHETIC_ONLY_TOKEN', out.getvalue())
        return code, out.getvalue(), calls

    def test_exact_sequence_no_retries_and_no_release_claim(self):
        code, out, calls = self.run_main()
        self.assertEqual(code, 0)
        self.assertEqual(calls, ['helpers', 'tree', 'cli', 'identity_node', 'identity_firebase', 'identity_pnpm', 'identity_gcloud',
                                 'version_node', 'version_firebase', 'version_pnpm', 'account', 'context', 'project', 'token', 'actas', 'tree', 'cli'])
        self.assertIn('P8_TOOLS_ACTAS_COMPLETE', out)
        self.assertIn('INCOMPLETE=COST_PROTECTED_COMPARISON_BUILD_AUTHORIZATION_RELEASE', out)

    def test_every_phase_failure_is_fixed_and_stops_without_retry(self):
        cases = {'helpers': 'LOCAL_PROVENANCE', 'tree_1': 'PRIVATE_TOOLCHAIN', 'cli_1': 'CLI_INTEGRITY',
                 **{'identity_' + n: 'CLI_INTEGRITY' for n in ('node', 'firebase', 'pnpm', 'gcloud')},
                 **{'version_' + n: 'VERSIONS' for n in ('node', 'firebase', 'pnpm')},
                 'account': 'ACCOUNT', 'context': 'CONTEXT', 'project': 'PROJECT', 'token': 'TOKEN',
                 'actas': 'RUNTIME_ACTAS', 'tree_2': 'FINAL_PROVENANCE', 'cli_2': 'FINAL_PROVENANCE'}
        for failure, stage in cases.items():
            with self.subTest(failure=failure):
                code, out, calls = self.run_main(fail=failure)
                self.assertEqual(code, 1)
                self.assertTrue(out.endswith('P8_TOOLS_ACTAS_STOP|' + stage + '\n'))
                self.assertNotIn('P8_TOOLS_ACTAS_COMPLETE', out)
                if stage in ('LOCAL_PROVENANCE', 'PRIVATE_TOOLCHAIN', 'CLI_INTEGRITY', 'VERSIONS'):
                    self.assertNotIn('account', calls)

    def test_bad_version_and_token_do_not_reach_permission_test(self):
        for kwargs, stage in [({'wrong_version': True}, 'VERSIONS'), ({'prior_version': True}, 'VERSIONS'), ({'bad_token': True}, 'TOKEN')]:
            code, out, calls = self.run_main(**kwargs)
            self.assertEqual(code, 1)
            self.assertIn('STOP|' + stage, out)
            self.assertNotIn('actas', calls)

    def test_actual_cli_verifier_all_fifteen_and_each_corruption(self):
        # Exercise unchanged verifier with new pins; downloaded JS is data only.
        archive = ROOT / 'output/package8-cli-15.32.0-review-227a09a/vendor.tgz'
        with tarfile.open(archive) as tar:
            payloads = {name: tar.extractfile('package/' + name).read() for name in m.CLI_FILES}
        names = list(payloads)
        opened, hits = [], {}
        corrupt = None
        fault = None
        def open_file(path, flags):
            name = path.as_posix().split('/firebase-tools/', 1)[1]
            opened.append(name)
            return names.index(name)
        def info(fd):
            hits[fd] = hits.get(fd, 0) + 1
            return SimpleNamespace(st_dev=1, st_ino=fd + 1, st_uid=0,
                st_mode=stat.S_IFREG | (0o666 if fault == 'write' else 0o644),
                st_size=len(payloads[names[fd]]) + (1 if fault == 'size' else 0),
                st_mtime_ns=hits[fd] if fault == 'changed' else 1, st_ctime_ns=1)
        def read(fd, cap):
            data = payloads[names[fd]]
            return (b'!' + data[1:]) if names[fd] == corrupt else data
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(p, 'CLI_FILES', m.CLI_FILES))
            stack.enter_context(patch.object(p.Path, 'resolve', lambda path, **kwargs: path))
            stack.enter_context(patch.object(p.os, 'open', side_effect=open_file))
            stack.enter_context(patch.object(p.os, 'fstat', side_effect=info))
            stack.enter_context(patch.object(p.os, 'read', side_effect=read))
            stack.enter_context(patch.object(p.os, 'close'))
            stack.enter_context(patch.object(p.os, 'getuid', return_value=1000, create=True))
            stack.enter_context(patch.object(p.os, 'O_NOFOLLOW', 0, create=True))
            stack.enter_context(patch.object(p.os, 'O_NONBLOCK', 0, create=True))
            p.verify_cli()
            self.assertEqual(opened, names)
            for corrupt in names:
                with self.subTest(file=corrupt):
                    opened.clear(); hits.clear()
                    with self.assertRaises(ValueError): p.verify_cli()
                    self.assertEqual(opened[-1], corrupt)
            corrupt = None
            for fault in ('write', 'size', 'changed'):
                with self.subTest(fault=fault):
                    opened.clear(); hits.clear()
                    with self.assertRaises(ValueError): p.verify_cli()
            fault = None
            with patch.object(p.Path, 'resolve', return_value=Path('/wrong')):
                with self.assertRaises(ValueError): p.verify_cli()

    def test_loader_keeps_historical_files_and_rebinds_in_memory_only(self):
        import ast
        source = (ROOT / 'tools/package8-sdk14-tools-actas-1532.py').read_text()
        tree = ast.parse(source)
        loader = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'load_helpers')
        assignments = [ast.unparse(n) for n in ast.walk(loader) if isinstance(n, ast.Assign)]
        self.assertIn("modules['private'].CLI_FILES = CLI_FILES", assignments)
        self.assertEqual(m.PINS['private'][0].parent, m.HISTORICAL_ROOT)
        self.assertNotEqual(m.ROOT, m.HISTORICAL_ROOT)
        self.assertIn("{'package8-sdk14-tools-actas-1532.py'}", source)
        for prohibited in ('write_bytes(', 'write_text(', 'unlink(', 'rmtree(', 'subprocess.'):
            self.assertNotIn(prohibited, source)

    def test_argument_guard_no_helper_or_cloud_action(self):
        with patch.object(m, 'load_helpers') as helper, patch.object(m.sys, 'argv', ['check']), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(m.main(), 1)
            helper.assert_not_called()

    def test_imported_helpers_are_exact_preserved_bytes(self):
        for path, size, sha in m.PINS.values():
            raw = (ROOT / 'tools' / path.name).read_bytes()
            self.assertEqual(len(raw), size)
            self.assertEqual(hashlib.sha256(raw).hexdigest(), sha)
        self.assertEqual(p.CLI_FILES, json.loads((ROOT / 'PAL_CONTROL/PACKAGE_8_FIREBASE_15_28_1_MANIFEST.json').read_text())['files'])
        self.assertEqual(len(m.CLI_FILES), 15)
        archive = ROOT / 'output/package8-cli-15.32.0-review-227a09a/vendor.tgz'
        self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), 'bbed008bb9d5c6e71805e96dfd1edf5b1c903602f911550cd04dfa506aa9eaf5')
        with tarfile.open(archive) as tar:
            for name, pin in m.CLI_FILES.items():
                data = tar.extractfile('package/' + name).read()
                self.assertEqual(len(data), pin['size'])
                self.assertEqual(hashlib.sha256(data).hexdigest(), pin['sha256'])

    def test_actual_permission_helper_exact_request_and_rejections(self):
        class Response:
            status = 200
            headers = {'Content-Type': 'application/json', 'Content-Encoding': 'identity'}
            def __init__(self, body): self.body = body
            def geturl(self): return p.ACTAS_URL
            def read(self, cap): self.cap = cap; return self.body
            def __enter__(self): return self
            def __exit__(self, *args): pass
        calls = []
        response = Response(b'{"permissions":["iam.serviceAccounts.actAs"]}')
        def open_request(request, timeout):
            calls.append(request)
            self.assertEqual(timeout, 20)
            self.assertEqual(request.full_url, 'https://iam.googleapis.com/v1/projects/pal-safety-hub-staging/serviceAccounts/pal-staging-employee-link@pal-safety-hub-staging.iam.gserviceaccount.com:testIamPermissions')
            self.assertEqual(request.method, 'POST')
            self.assertEqual(request.data, b'{"permissions":["iam.serviceAccounts.actAs"]}')
            self.assertEqual(request.get_header('Authorization'), 'Bearer synthetic')
            return response
        opener = SimpleNamespace(open=open_request)
        p.test_runtime_actas(opener, 'synthetic')
        self.assertEqual(len(calls), 1)
        for bad in (b'{}', b'{"permissions":[]}', b'{"permissions":["iam.serviceAccounts.actAs","iam.serviceAccounts.getAccessToken"]}', b'not-json', b'x' * 4097):
            response.body = bad
            with self.assertRaises((ValueError, json.JSONDecodeError)):
                p.test_runtime_actas(opener, 'synthetic')
        with self.assertRaises(ValueError): p.NoRedirect().redirect_request(None)


if __name__ == '__main__':
    unittest.main()
