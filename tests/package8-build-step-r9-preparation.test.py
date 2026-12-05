import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


parser = load('p8_step_parser_r9', 'tools/package8-build-step-parser-r9.py')
launcher = load('p8_step_launcher_r9', 'tools/package8-build-step-launcher-r9.py')
diagnostic = load('p8_step_diagnostic_r9', 'tools/package8-consolidated-diagnosis-r9.py')
diagnostic_tests = load('p8_step_diagnostic_tests_r9', 'tests/package8-consolidated-diagnosis.test.py')


def historical(name):
    return (f'P8_CAUSE_HISTORICAL|NAME={name}|STATE=FAILED|PROFILE=EXACT|MESSAGES=1'
            '|BUILD_VALID=1|WORKER_EXACT=1|RUNTIME_EXACT=1|SOURCE_PRESENT=1|SERVICE_BINDING=0'
            '|VALID_TIMESTAMPS=2|MESSAGE_ERRORS=1|MESSAGE_WARNINGS=0|MESSAGE_INFO=0|MESSAGE_UNKNOWN=0'
            '|TYPE_BUILD=1|TYPE_RUN=0|TYPE_UNKNOWN=0|DISABLED=0|CATEGORY=BUILD_FAILURE')


def evidence(category='DEPENDENCY_ENGINE'):
    lines = [historical(name) for name in parser.NAMES]
    lines += ['P8_CAUSE_HISTORICAL_TOTAL|FUNCTIONS=7|DEPLOY_EXIT=2|DISPOSITION=BUILD_STAGE_SYSTEMIC|EVIDENCE_SOURCE=FUNCTION_MESSAGES|LOG_CATEGORY=UNCLASSIFIED',
              'P8_CONTEXT|ACCOUNT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED', 'P8_CONTEXT|TOKEN_VALID']
    lines += [f'P8_STEP2_BUILD|NAME={name}|FUNCTION_GET=OK|BINDING=EXACT|BUILD_GET=OK|SCHEMA=VALID|STATUS=FAILURE|FAILURE_TYPE=USER_BUILD_STEP|WORKER=EXPECTED|SOURCE=PROVENANCE_MATCH|STEPS=ONLY_STEP_2_FAILURE|LOG_GET=OK|CATEGORY={category}' for name in parser.NAMES]
    counts = '|'.join(f'{name}={7 if name == category else 0}' for name in parser.ALL_CATEGORIES)
    lines += [f'P8_STEP2_TOTAL|{counts}|DISPOSITION=SYSTEMIC_{category}',
              'P8_STEP2_DIAGNOSTIC_COMPLETE', 'P8_CAUSE_DIAGNOSTIC_COMPLETE']
    return ('\n'.join(lines) + '\n').encode()


class Tests(unittest.TestCase):
    def test_resolved_provenance_not_input_source_controls_lineage_gate(self):
        build_name = f'projects/{diagnostic.PROJECT}/locations/us-central1/builds/fixed'
        resolved = {'bucket':'gcf-v2-sources-fixed','object':'archive.zip','generation':'7'}
        saved = {'name':build_name,
                 'source':{'bucket':'gcf-v2-uploads-fixed','object':'upload.zip','generation':'2'}}
        build = {'name':build_name,'status':'FAILURE','failureInfo':{'type':'USER_BUILD_STEP'},
                 'serviceAccount':'accepted-worker','sourceProvenance':{'resolvedStorageSource':dict(resolved)},
                 'steps':[{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'}]}
        function = {'buildConfig':{
            'source':{'storageSource':dict(saved['source'])},
            'sourceProvenance':{'resolvedStorageSource':dict(resolved)}}}
        check = type('Check',(),{'build_worker':lambda self,value:None})()
        result = diagnostic.step2_fields(build,saved,check,function)
        self.assertEqual(result['SOURCE'],'PROVENANCE_MATCH')
        changed = json.loads(json.dumps(function))
        changed['buildConfig']['sourceProvenance']['resolvedStorageSource']['generation']='8'
        self.assertEqual(diagnostic.step2_fields(build,saved,check,changed)['SOURCE'],'MISMATCH')
        changed['buildConfig'].pop('sourceProvenance')
        self.assertEqual(diagnostic.step2_fields(build,saved,check,changed)['SOURCE'],'INVALID')

    def test_informational_source_status_does_not_block_exact_named_build_log(self):
        ns,_ = diagnostic_tests.evidence()
        _,builds,_ = diagnostic.offline(ns)
        for index,name in enumerate(diagnostic_tests.p.m.NAMES):
            builds[name]['name'] = (f'projects/{diagnostic.PROJECT}/locations/us-central1/'
                                    f'builds/synthetic-{index}')
        ns.update({
            'NoRedirect':diagnostic.urllib.request.HTTPRedirectHandler,
            'load_postcheck':lambda:diagnostic_tests.p.m,
            'get_json':lambda opener,url,token:('OK',{
                'name':f'projects/{diagnostic.PROJECT}/locations/us-central1/functions/{url.rsplit("/",1)[1]}',
                'buildConfig':{'build':next(value['name'] for name,value in builds.items()
                                             if url.endswith('/'+name))}}),
        })
        def current(opener,identifier,token):
            return 'OK', {'name':identifier,'status':'FAILURE',
                          'failureInfo':{'type':'USER_BUILD_STEP'},
                          'serviceAccount':f'projects/{diagnostic.PROJECT}/serviceAccounts/{diagnostic_tests.p.m.BUILD_WORKER}',
                          'steps':[{'status':'SUCCESS'},{'status':'SUCCESS'},{'status':'FAILURE'}]}
        output=io.StringIO()
        with patch.object(diagnostic,'context',return_value='private-token'), \
                patch.object(diagnostic,'build_get',side_effect=current), \
                patch.object(diagnostic,'build_log',return_value=('OK',b'Step #2: EBADENGINE\n')) as logs, \
                contextlib.redirect_stdout(output):
            diagnostic.step_live(ns,builds)
        self.assertEqual(logs.call_count,7)
        self.assertEqual(output.getvalue().count('|SOURCE=INVALID|'),7)
        self.assertIn('DISPOSITION=SYSTEMIC_DEPENDENCY_ENGINE',output.getvalue())

        ns['get_json']=lambda opener,url,token:('OK',{
            'name':f'projects/{diagnostic.PROJECT}/locations/us-central1/functions/wrong',
            'buildConfig':{'build':next(value['name'] for name,value in builds.items()
                                         if url.endswith('/'+name))}})
        with patch.object(diagnostic,'context',return_value='private-token'), \
                patch.object(diagnostic,'build_get') as build_get, \
                patch.object(diagnostic,'build_log') as logs, \
                contextlib.redirect_stdout(io.StringIO()) as stopped:
            diagnostic.step_live(ns,builds)
        build_get.assert_not_called(); logs.assert_not_called()
        self.assertEqual(stopped.getvalue().count('|BINDING=DRIFT|'),7)

    def test_every_causal_category_has_one_exact_complete_contract(self):
        for category in parser.CAUSAL:
            self.assertEqual(parser.parse(evidence(category)), ('CAUSE', category))

    def test_parser_rejects_unknown_mixed_incomplete_missing_duplicate_and_sensitive(self):
        self.assertEqual(parser.parse(evidence('UNKNOWN')), ('PREREQ', parser.NAMES[0], 'CATEGORY'))
        data = evidence().decode().splitlines()
        for mutation in ('mixed', 'incomplete', 'missing', 'duplicate', 'sensitive'):
            lines = list(data)
            if mutation == 'mixed':
                lines[12] = lines[12].replace('DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK')
            elif mutation == 'incomplete':
                lines[18] = lines[18].replace('SYSTEMIC_DEPENDENCY_ENGINE', 'INCOMPLETE')
            elif mutation == 'missing':
                del lines[11]
            elif mutation == 'duplicate':
                lines.insert(11, lines[11])
            else:
                lines.insert(18, 'private@example.com TOKEN=secret /private/path')
            self.assertIsNone(parser.parse(('\n'.join(lines) + '\n').encode()))
        for bad in (b'', b'\xff\n', evidence().replace(b'\n', b'\r\n'), evidence() + b'\n', evidence() + b'\x00'):
            self.assertIsNone(parser.parse(bad))

    def test_parser_restricts_historical_and_log_categories_to_exact_allowlist(self):
        lines = evidence().decode().splitlines()
        mutations = []
        for value in ('PRIVATE', '', 'BUILD_FAILURE,'):
            changed = list(lines)
            changed[0] = changed[0].rsplit('CATEGORY=', 1)[0] + 'CATEGORY=' + value
            mutations.append(changed)
        for value in ('PRIVATE', '', 'UNCLASSIFIED,'):
            changed = list(lines)
            changed[7] = changed[7].rsplit('LOG_CATEGORY=', 1)[0] + 'LOG_CATEGORY=' + value
            mutations.append(changed)
        for changed in mutations:
            self.assertIsNone(parser.parse(('\n'.join(changed) + '\n').encode()))

        allowed = list(lines)
        allowed[0] = allowed[0].replace('CATEGORY=BUILD_FAILURE', 'CATEGORY=BUILD_FAILURE,DEPENDENCY_ENGINE')
        allowed[7] = allowed[7].replace('LOG_CATEGORY=UNCLASSIFIED', 'LOG_CATEGORY=BUILD_FAILURE,UNCLASSIFIED')
        self.assertEqual(parser.parse(('\n'.join(allowed) + '\n').encode()), ('CAUSE', 'DEPENDENCY_ENGINE'))

    def test_each_safe_prerequisite_gap_is_fixed_and_precedes_log_cause(self):
        expected = {
            'FUNCTION_GET': 'NOT_FOUND', 'BINDING': 'DRIFT', 'BUILD_GET': 'NOT_RUN',
            'SCHEMA': 'INVALID', 'STATUS': 'OTHER', 'FAILURE_TYPE': 'OTHER',
            'WORKER': 'OTHER', 'STEPS': 'OTHER',
            'LOG_GET': 'NOT_RUN', 'CATEGORY': 'UNKNOWN',
        }
        for field, value in expected.items():
            lines = evidence().decode().splitlines()
            index = 11
            lines[index] = lines[index].replace(f'{field}=' + dict(
                FUNCTION_GET='OK', BINDING='EXACT', BUILD_GET='OK', SCHEMA='VALID',
                STATUS='FAILURE', FAILURE_TYPE='USER_BUILD_STEP', WORKER='EXPECTED',
                SOURCE='PROVENANCE_MATCH', STEPS='ONLY_STEP_2_FAILURE', LOG_GET='OK',
                CATEGORY='DEPENDENCY_ENGINE')[field], f'{field}={value}')
            if field != 'CATEGORY':
                lines[index] = lines[index].replace('CATEGORY=DEPENDENCY_ENGINE', 'CATEGORY=UNKNOWN')
            counts = '|'.join(f'{name}={6 if name == "DEPENDENCY_ENGINE" else 1 if name == "UNKNOWN" else 0}' for name in parser.ALL_CATEGORIES)
            disposition = 'MIXED' if field == 'CATEGORY' else 'INCOMPLETE'
            lines[18] = f'P8_STEP2_TOTAL|{counts}|DISPOSITION={disposition}'
            self.assertEqual(parser.parse(('\n'.join(lines) + '\n').encode()),
                             ('PREREQ', parser.NAMES[0], field))

    def test_earlier_unknown_category_keeps_first_gap_when_later_row_is_incomplete(self):
        lines = evidence().decode().splitlines()
        lines[11] = lines[11].replace('CATEGORY=DEPENDENCY_ENGINE', 'CATEGORY=UNKNOWN')
        lines[12] = lines[12].replace('STEPS=ONLY_STEP_2_FAILURE', 'STEPS=OTHER')
        lines[12] = lines[12].replace('CATEGORY=DEPENDENCY_ENGINE', 'CATEGORY=UNKNOWN')
        counts = '|'.join(f'{name}={5 if name == "DEPENDENCY_ENGINE" else 2 if name == "UNKNOWN" else 0}'
                          for name in parser.ALL_CATEGORIES)
        lines[18] = f'P8_STEP2_TOTAL|{counts}|DISPOSITION=INCOMPLETE'
        self.assertEqual(parser.parse(('\n'.join(lines) + '\n').encode()),
                         ('PREREQ', parser.NAMES[0], 'CATEGORY'))

    def test_source_lineage_status_is_informational_for_exact_build_log_diagnosis(self):
        for source in ('PROVENANCE_MATCH','MISMATCH','INVALID','UNAVAILABLE'):
            lines=evidence().decode().splitlines()
            lines[11]=lines[11].replace('SOURCE=PROVENANCE_MATCH',f'SOURCE={source}')
            self.assertEqual(parser.parse(('\n'.join(lines)+'\n').encode()),
                             ('CAUSE','DEPENDENCY_ENGINE'))
        lines=evidence().decode().splitlines()
        lines[11]=lines[11].replace('SOURCE=PROVENANCE_MATCH','SOURCE=private-sensitive')
        self.assertIsNone(parser.parse(('\n'.join(lines)+'\n').encode()))

    def test_parser_cli_is_fixed_and_suppresses_sensitive_content(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'evidence'
            path.write_bytes(evidence() + b'private@example.com TOKEN=secret\n')
            out = io.StringIO()
            with patch.object(parser.sys, 'argv', ['parser', str(path)]), contextlib.redirect_stdout(out):
                self.assertEqual(parser.main(), 1)
            self.assertEqual(out.getvalue(), 'P8_STEP2_PARSE_FAIL|REASON=LINE_COUNT\n')

    def test_launcher_pins_fresh_paths_bytes_and_fixed_scope(self):
        source = (ROOT / 'tools/package8-build-step-launcher-r9.py').read_text()
        self.assertEqual(launcher.DIAGNOSTIC_PIN, (32114, '432c954a5a0ce54c2f1d3d881ab16ff20de625b03cc1b8a838fc89b1973d730c'))
        self.assertEqual(launcher.PARSER_PIN, (11032, 'ce62c8e0ddc8c8a1e0cb4ed1ef840c2f034c5ff24f425014d9001714805ef055'))
        self.assertEqual(launcher.DEPENDENCY_PIN, (13766, '800aa296c245be2194f1240c78137b12f78359538ef7b885bcc9d05e3db565a9'))
        self.assertIn("package8-consolidated-diagnosis-b615c95-r9.py", source)
        self.assertIn("package8-build-step-parser-b615c95-r9.py", source)
        self.assertIn("pal-p8-build-step-diagnostic-b615c95-r9.py", source)
        self.assertIn("pal-p8-build-step-parser-b615c95-r9.py", source)
        self.assertIn('.pal-p8-build-step-b615c95-r9', source)
        self.assertIn('pal-p8-disabled-readback-f5f3d24.py', source)
        for stale in ('package8-consolidated-diagnosis-7f1f592-r2.py',
                      'package8-step2-output-parser-7f1f592-r2.py',
                      'pal-p8-step2-diagnostic-7f1f592-r2.py',
                      'pal-p8-step2-parser-7f1f592-r2.py', '.pal-p8-step2-7f1f592-r2'):
            self.assertNotIn(stale, source)
        self.assertIn('--approved-current-seven-build-step-logs', source)
        for forbidden in ('deploy --only', 'add-iam-policy-binding', 'remove-iam-policy-binding', 'auth users', 'firestore documents', 'storage objects'):
            self.assertNotIn(forbidden, source)

    def test_r9_preflight_is_fixed_six_path_absence_only(self):
        path = ROOT / 'tools/package8-build-step-r9-preflight-command.txt'
        data = path.read_bytes()
        self.assertTrue(data.endswith(b'\n'))
        self.assertNotIn(b'\r', data)
        text = data.decode().strip()
        fresh = (
            '/home/jvpanettiere/package8-consolidated-diagnosis-b615c95-r9.py',
            '/home/jvpanettiere/package8-build-step-parser-b615c95-r9.py',
            '/home/jvpanettiere/package8-build-step-launcher-b615c95-r9.py',
            '/home/jvpanettiere/pal-p8-build-step-diagnostic-b615c95-r9.py',
            '/home/jvpanettiere/pal-p8-build-step-parser-b615c95-r9.py',
            '/home/jvpanettiere/.pal-p8-build-step-b615c95-r9',
        )
        self.assertEqual(len(fresh), len(set(fresh)))
        for item in fresh:
            self.assertEqual(text.count('"' + item + '"'), 2)
        self.assertEqual(text.count('P8_BUILD_STEP_R9_PREFLIGHT_PASS'), 1)
        self.assertEqual(text.count('P8_BUILD_STEP_R9_PREFLIGHT_FAIL'), 1)
        for item in fresh:
            self.assertIn('[ ! -e "' + item + '" ]', text)
            self.assertIn('[ ! -L "' + item + '" ]', text)
        for forbidden in ('rm ', 'mv ', 'cp ', 'curl ', 'wget ', 'gcloud ', 'firebase ',
                          'package8-consolidated-diagnosis.py"', '.pal-p8-step2-6a41921-r1'):
            self.assertNotIn(forbidden, text)

    def test_preexisting_destination_fails_without_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'existing'
            path.write_bytes(b'preserve')
            before = path.read_bytes()
            with self.assertRaises(launcher.Stop) as stopped:
                launcher.absent(path)
            self.assertEqual(stopped.exception.stage, 'DESTINATION')
            self.assertEqual(path.read_bytes(), before)

    def test_upload_provenance_requires_exact_mode_size_hash_lf_and_syntax(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            path = home / 'source.py'
            data = b'VALUE = 1\n'
            path.write_bytes(data); path.chmod(0o600)
            uid = path.stat().st_uid
            pin = (len(data), hashlib.sha256(data).hexdigest())
            with patch.object(launcher, 'HOME', home), patch.object(launcher.os, 'getuid', return_value=uid, create=True), patch.object(launcher.stat, 'S_IMODE', return_value=0o600):
                self.assertEqual(launcher.stable_file(path, *pin), data)
                for changed, size, digest in [(b'VALUE = 1\r\n', 11, hashlib.sha256(b'VALUE = 1\r\n').hexdigest()),
                                              (b'VALUE =\n', 8, hashlib.sha256(b'VALUE =\n').hexdigest()),
                                              (data, len(data), '0'*64)]:
                    path.write_bytes(changed); path.chmod(0o600)
                    with self.assertRaises(launcher.Stop):
                        launcher.stable_file(path, size, digest)

    def test_evidence_record_is_create_once_exact_and_collision_preserving(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            uid = root.stat().st_uid
            with patch.object(launcher, 'EVIDENCE', root), patch.object(launcher.os, 'getuid', return_value=uid, create=True), patch.object(launcher.stat, 'S_IMODE', return_value=0o600):
                launcher.record('fixed', b'FIXED\n')
                self.assertEqual((root / 'fixed').read_bytes(), b'FIXED\n')
                with self.assertRaises(launcher.Stop):
                    launcher.record('fixed', b'CHANGED\n')
                self.assertEqual((root / 'fixed').read_bytes(), b'FIXED\n')

    def test_exact_group_cleanup_passes_and_uncertainty_fails(self):
        class Proc:
            pid = 24680
            def wait(self, timeout): return 0
        calls = []
        def eventually_absent(pid, sig):
            calls.append((pid, sig))
            if sig == 0 and len(calls) > 2:
                raise ProcessLookupError
        with patch.object(launcher.os, 'killpg', side_effect=eventually_absent, create=True), patch.object(launcher.time, 'sleep'):
            self.assertTrue(launcher.settle_group(Proc()))
        self.assertIn((24680, signal.SIGTERM), calls)
        with patch.object(launcher.os, 'killpg', return_value=None, create=True), patch.object(launcher.time, 'monotonic', side_effect=range(30)), patch.object(launcher.time, 'sleep'):
            self.assertFalse(launcher.settle_group(Proc()))

    def test_bounded_timeout_invokes_exact_group_settlement(self):
        class Stream:
            def __init__(self, number): self.number = number; self.closed = False
            def fileno(self): return self.number
            def close(self): self.closed = True
        class Proc:
            pid = 11223
            stdout = Stream(10)
            stderr = Stream(11)
        class Selector:
            def __init__(self): self.items = {}
            def register(self, stream, event, name): self.items[stream.fileno()] = (stream, name)
            def get_map(self): return self.items
            def select(self, timeout): return []
        proc = Proc()
        with patch.object(launcher.subprocess, 'Popen', return_value=proc), patch.object(launcher.selectors, 'DefaultSelector', Selector), patch.object(launcher.os, 'set_blocking'), patch.object(launcher.time, 'monotonic', side_effect=[0, 2]), patch.object(launcher, 'settle_group', return_value=True) as settle:
            result = launcher.run_bounded(['fixed'], 1, 16, 16, '.')
        self.assertEqual(result, (None, b'', b'', 'TIMEOUT'))
        settle.assert_called_once_with(proc)
        self.assertTrue(proc.stdout.closed and proc.stderr.closed)

    def test_launcher_success_and_timeout_are_fixed_only(self):
        success = evidence()
        parser_pass = b'P8_BUILD_STEP_PARSE_CAUSE|CATEGORY=DEPENDENCY_ENGINE\n'
        runs = [(0, success, b'', 'COMPLETE'), (0, parser_pass, b'', 'COMPLETE')]
        out = io.StringIO()
        with patch.object(launcher, 'stable_file', side_effect=[b'dependency', b'diagnostic', b'parser']), patch.object(launcher, 'absent'), patch.object(launcher, 'install_exact'), patch.object(launcher, 'exact_evidence_root'), patch.object(launcher, 'record'), patch.object(launcher, 'run_bounded', side_effect=runs), contextlib.redirect_stdout(out):
            self.assertEqual(launcher.main([]), 0)
        self.assertEqual(out.getvalue(), 'P8_BUILD_STEP_R9_COMPLETE\nP8_BUILD_STEP_R9_CAUSE=DEPENDENCY_ENGINE\nP8_BUILD_STEP_R9_EXIT=0\n')

        out = io.StringIO()
        with patch.object(launcher, 'stable_file', side_effect=[b'dependency', b'diagnostic', b'parser']), patch.object(launcher, 'absent'), patch.object(launcher, 'install_exact'), patch.object(launcher, 'exact_evidence_root'), patch.object(launcher, 'record'), patch.object(launcher, 'run_bounded', return_value=(None, b'private@example.com TOKEN=secret', b'', 'TIMEOUT')), contextlib.redirect_stdout(out):
            self.assertEqual(launcher.main([]), 1)
        self.assertEqual(out.getvalue(), 'P8_BUILD_STEP_R9_FAIL|STAGE=OUTPUT\n')
        self.assertNotIn('private', out.getvalue()); self.assertNotIn('secret', out.getvalue())

    def test_launcher_rejects_parser_unknown_mixed_and_incomplete(self):
        for record in (b'P8_STEP2_PARSE_FAIL|REASON=LINE_COUNT\n',
                       b'P8_BUILD_STEP_PARSE_CAUSE|CATEGORY=UNKNOWN\n',
                       b'P8_BUILD_STEP_PARSE_CAUSE|CATEGORY=MIXED\n',
                       b'P8_BUILD_STEP_PARSE_PREREQ|NAME=PRIVATE|FIELD=STATUS\n'):
            runs = [(0, evidence(), b'', 'COMPLETE'), (0, record, b'', 'COMPLETE')]
            out = io.StringIO()
            with patch.object(launcher, 'stable_file', side_effect=[b'dependency', b'diagnostic', b'parser']), patch.object(launcher, 'absent'), patch.object(launcher, 'install_exact'), patch.object(launcher, 'exact_evidence_root'), patch.object(launcher, 'record'), patch.object(launcher, 'run_bounded', side_effect=runs), contextlib.redirect_stdout(out):
                self.assertEqual(launcher.main([]), 1)
            self.assertEqual(out.getvalue(), 'P8_BUILD_STEP_R9_FAIL|STAGE=PARSER\n')

    def test_launcher_accepts_one_fixed_prerequisite_gap_without_cause_credit(self):
        record = (b'P8_BUILD_STEP_PARSE_PREREQ|NAME=createEmployeeLinkPendingV1'
                  b'|FIELD=STATUS\n')
        runs = [(0, evidence(), b'', 'COMPLETE'), (0, record, b'', 'COMPLETE')]
        out = io.StringIO()
        with patch.object(launcher, 'stable_file', side_effect=[b'dependency', b'diagnostic', b'parser']), patch.object(launcher, 'absent'), patch.object(launcher, 'install_exact'), patch.object(launcher, 'exact_evidence_root'), patch.object(launcher, 'record'), patch.object(launcher, 'run_bounded', side_effect=runs), contextlib.redirect_stdout(out):
            self.assertEqual(launcher.main([]), 0)
        self.assertEqual(out.getvalue(), 'P8_BUILD_STEP_R9_COMPLETE\nP8_BUILD_STEP_R9_PREREQ|NAME=createEmployeeLinkPendingV1|FIELD=STATUS\nP8_BUILD_STEP_R9_EXIT=0\n')

    def test_launcher_rejects_arguments_before_any_file_access(self):
        out = io.StringIO()
        with patch.object(launcher, 'stable_file') as stable, contextlib.redirect_stdout(out):
            self.assertEqual(launcher.main(['private']), 1)
        stable.assert_not_called()
        self.assertEqual(out.getvalue(), 'P8_BUILD_STEP_R9_FAIL|STAGE=PROVENANCE\n')


if __name__ == '__main__':
    unittest.main()
