import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'tools' / 'package8-r13-saved-record-projection.py'
spec = importlib.util.spec_from_file_location('p8_r13_saved_record', SOURCE)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def record(route, transport, status, code='NO_KNOWN_ERROR_TOKEN', name=module.TARGET):
    return (f'P8_R13_RESULT|NAME={name}|ROUTE={route}|LOG_GET={transport}'
            f'|STATUS={status}|CODE={code}\nP8_R13_COMPLETE\n').encode('ascii')


class SavedR13Projection(unittest.TestCase):
    def test_every_valid_transport_status_shape_has_fixed_interpretation(self):
        cases = [
            ('CLOUD_LOGGING_ONLY', 'OK', 'VALID', 'NO_KNOWN_ERROR_TOKEN', 'SUCCEEDED', 'BOUNDED_VALID_OUTPUT'),
            ('LEGACY', 'OK', 'VALID', 'BAD_PM_VERSION', 'SUCCEEDED', 'BOUNDED_VALID_OUTPUT'),
            ('GCS_ONLY', 'OK', 'EMPTY_OUTPUT', 'NO_KNOWN_ERROR_TOKEN', 'SUCCEEDED', 'NO_OUTPUT'),
            ('DEFAULT_LEGACY', 'OK', 'OUTPUT_INVALID', 'NO_KNOWN_ERROR_TOKEN', 'SUCCEEDED', 'INVALID_OUTPUT'),
            ('LEGACY', 'OK', 'OVERSIZED_LINE', 'NO_KNOWN_ERROR_TOKEN', 'SUCCEEDED', 'OVERSIZED_OUTPUT'),
            ('GCS_ONLY', 'COMMAND_FAILED', 'EMPTY_OUTPUT', 'NO_KNOWN_ERROR_TOKEN', 'FAILED', 'NO_OUTPUT'),
            ('GCS_ONLY', 'TIMEOUT', 'EMPTY_OUTPUT', 'NO_KNOWN_ERROR_TOKEN', 'FAILED', 'NO_OUTPUT'),
            ('GCS_ONLY', 'CAPPED', 'EMPTY_OUTPUT', 'NO_KNOWN_ERROR_TOKEN', 'FAILED', 'NO_OUTPUT'),
            ('GCS_ONLY', 'TEARDOWN_FAILED', 'EMPTY_OUTPUT', 'NO_KNOWN_ERROR_TOKEN', 'FAILED', 'NO_OUTPUT'),
            ('NONE', 'NOT_RUN', 'LOGGING_NONE', 'NO_KNOWN_ERROR_TOKEN', 'NOT_APPLICABLE', 'NO_LOG_STORAGE'),
        ]
        for route, transport, status, code, transport_result, completeness in cases:
            with self.subTest(route=route, transport=transport, status=status):
                output = module.project_record(record(route, transport, status, code))
                self.assertEqual(output, f'P8_R13_SAVED_RECORD|ROUTE={route}|LOG_GET={transport}'
                                 f'|STATUS={status}|CODE={code}|TRANSPORT={transport_result}'
                                 f'|COMPLETENESS={completeness}')

    def test_all_other_transport_status_pairs_fail_closed(self):
        valid = {
            ('OK', 'VALID'), ('OK', 'EMPTY_OUTPUT'), ('OK', 'OUTPUT_INVALID'),
            ('OK', 'OVERSIZED_LINE'), ('COMMAND_FAILED', 'EMPTY_OUTPUT'),
            ('TIMEOUT', 'EMPTY_OUTPUT'), ('CAPPED', 'EMPTY_OUTPUT'),
            ('TEARDOWN_FAILED', 'EMPTY_OUTPUT'), ('NOT_RUN', 'LOGGING_NONE'),
        }
        for transport in module.TRANSPORTS:
            for status in module.STATUSES:
                if (transport, status) in valid:
                    continue
                with self.subTest(transport=transport, status=status):
                    with self.assertRaises(module.Stop):
                        module.project_record(record('CLOUD_LOGGING_ONLY', transport, status))

    def test_malformed_extra_and_sensitive_values_emit_no_sensitive_text(self):
        samples = [
            b'', b'not-a-record\n',
            record('CLOUD_LOGGING_ONLY', 'OK', 'VALID') + b'EXTRA\n',
            record('CLOUD_LOGGING_ONLY', 'OK', 'VALID').replace(b'\n', b'\r\n'),
            record('CLOUD_LOGGING_ONLY', 'OK', 'VALID', code='secret-token-value'),
            record('CLOUD_LOGGING_ONLY', 'OK', 'VALID', name='sensitive@example.com'),
            record('CLOUD_LOGGING_ONLY', 'NOT_RUN', 'EMPTY_OUTPUT'),
        ]
        for sample in samples:
            with self.subTest(sample=sample[:20]):
                out, err = io.StringIO(), io.StringIO()
                with mock.patch.object(module, 'stable_pinned'), \
                        mock.patch.object(module, 'stable_record_bytes', return_value=sample), \
                        mock.patch.object(module.sys, 'argv', ['projection', '--approved-offline-record-projection']), \
                        redirect_stdout(out), redirect_stderr(err):
                    self.assertEqual(module.main(), 1)
                self.assertEqual(out.getvalue(), 'P8_R13_SAVED_RECORD_FAIL|STAGE=RECORD\n')
                self.assertEqual(err.getvalue(), '')
                self.assertNotIn('secret', out.getvalue())
                self.assertNotIn('sensitive', out.getvalue())

    def test_exact_saved_shape_reports_original_fields_and_interpretation(self):
        saved = record('CLOUD_LOGGING_ONLY', 'OK', 'VALID', 'NO_KNOWN_ERROR_TOKEN')
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(module, 'stable_pinned') as pinned, \
                mock.patch.object(module, 'stable_record_bytes', return_value=saved), \
                mock.patch.object(module.sys, 'argv', ['projection', '--approved-offline-record-projection']), \
                redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(module.main(), 0)
        self.assertEqual(pinned.call_count, 2)
        self.assertEqual(out.getvalue().splitlines(), [
            'P8_R13_SAVED_RECORD_PROJECTION_PASS',
            'P8_R13_SAVED_RECORD|ROUTE=CLOUD_LOGGING_ONLY|LOG_GET=OK|STATUS=VALID'
            '|CODE=NO_KNOWN_ERROR_TOKEN|TRANSPORT=SUCCEEDED|COMPLETENESS=BOUNDED_VALID_OUTPUT',
        ])
        self.assertEqual(err.getvalue(), '')

    def test_source_is_offline_and_bound_to_preserved_record(self):
        source = SOURCE.read_text(encoding='utf-8')
        for required in [
            "'.pal-p8-routed-build-log-bfd4dcf-r13'", "'diagnostic.record'",
            "PRODUCER_PIN = (9046, 'f1d6a4b2", "LAUNCHER_PIN = (8549, 'a28a40d8",
            'os.O_NOFOLLOW', "stat.S_IMODE(before.st_mode) != 0o600",
        ]:
            self.assertIn(required, source)
        for forbidden in ['subprocess', 'gcloud', 'googleapis.com', 'urllib', 'requests',
                          'importlib', 'exec(', 'compile(', 'Popen', 'socket']:
            self.assertNotIn(forbidden, source)


if __name__ == '__main__':
    unittest.main()
