"""Strict cause-or-prerequisite parser for Package 8 R8 step-2 evidence."""
from pathlib import Path
import re
import sys

NAMES = (
    'createEmployeeLinkPendingV1', 'approveEmployeeLinkV1', 'revokeEmployeeLinkV1',
    'relinkEmployeeIdentityV1', 'resumeMyEmployeeLinkOperationV1',
    'getMyLinkedEmployeeCenterV2', 'submitLinkedEmployeeFieldFormV2',
)
CAUSAL = (
    'DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK', 'DEPENDENCY_RESOLUTION',
    'REGISTRY_NETWORK', 'PACKAGE_MANIFEST', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'USER_SCRIPT',
)
ALL_CATEGORIES = CAUSAL + ('UNKNOWN', 'MIXED', 'MALFORMED')
HISTORICAL_CATEGORIES = (
    'API_DISABLED', 'BUILD_FAILURE', 'BUILD_PERMISSION', 'CLI_ORCHESTRATION',
    'DEPENDENCY_ENGINE', 'DEPENDENCY_LOCK', 'IAM_INVOKER', 'QUOTA',
    'RUN_CREATE', 'RUN_HEALTH', 'TIMEOUT', 'UNCLASSIFIED',
)
REASONS = (
    'INPUT_TYPE', 'INPUT_SIZE', 'INPUT_ENCODING', 'INPUT_FRAMING', 'LINE_COUNT',
    'HISTORICAL_PREFIX', 'HISTORICAL_FIELDS', 'HISTORICAL_NAME',
    'HISTORICAL_STATE', 'HISTORICAL_PROFILE', 'HISTORICAL_MESSAGES',
    'HISTORICAL_FLAGS', 'HISTORICAL_TIMESTAMPS', 'HISTORICAL_COUNTERS',
    'HISTORICAL_CATEGORY', 'HISTORICAL_TOTAL_PREFIX', 'HISTORICAL_TOTAL_FIELDS',
    'HISTORICAL_TOTAL_VALUES', 'HISTORICAL_TOTAL_CATEGORY',
    'CONTEXT_ACCOUNT', 'CONTEXT_PROJECT', 'CONTEXT_TOKEN',
    'CURRENT_PREFIX', 'CURRENT_FIELDS', 'CURRENT_NAME', 'CURRENT_FUNCTION_GET',
    'CURRENT_BINDING', 'CURRENT_BUILD_GET', 'CURRENT_SCHEMA', 'CURRENT_STATUS',
    'CURRENT_FAILURE_TYPE', 'CURRENT_WORKER', 'CURRENT_SOURCE', 'CURRENT_STEPS',
    'CURRENT_LOG_GET',
    'CURRENT_CATEGORY', 'CAUSE_CONSISTENCY', 'TOTAL_PREFIX', 'TOTAL_FIELDS',
    'TOTAL_COUNTS', 'TOTAL_DISPOSITION', 'TERMINAL_STEP2', 'TERMINAL_CAUSE',
)
MAXIMUM = 65536

HISTORICAL_KEYS = (
    'NAME', 'STATE', 'PROFILE', 'MESSAGES', 'BUILD_VALID', 'WORKER_EXACT',
    'RUNTIME_EXACT', 'SOURCE_PRESENT', 'SERVICE_BINDING', 'VALID_TIMESTAMPS',
    'MESSAGE_ERRORS', 'MESSAGE_WARNINGS', 'MESSAGE_INFO', 'MESSAGE_UNKNOWN',
    'TYPE_BUILD', 'TYPE_RUN', 'TYPE_UNKNOWN', 'DISABLED', 'CATEGORY',
)
HISTORICAL_FLAG_KEYS = (
    'BUILD_VALID', 'WORKER_EXACT', 'RUNTIME_EXACT', 'SOURCE_PRESENT',
    'SERVICE_BINDING', 'DISABLED',
)
HISTORICAL_COUNTER_KEYS = (
    'MESSAGE_ERRORS', 'MESSAGE_WARNINGS', 'MESSAGE_INFO', 'MESSAGE_UNKNOWN',
    'TYPE_BUILD', 'TYPE_RUN', 'TYPE_UNKNOWN',
)
HISTORICAL_TOTAL_KEYS = (
    'FUNCTIONS', 'DEPLOY_EXIT', 'DISPOSITION', 'EVIDENCE_SOURCE', 'LOG_CATEGORY',
)
CURRENT_KEYS = (
    'NAME', 'FUNCTION_GET', 'BINDING', 'BUILD_GET', 'SCHEMA', 'STATUS',
    'FAILURE_TYPE', 'WORKER', 'SOURCE', 'STEPS', 'LOG_GET', 'CATEGORY',
)
TOTAL_KEYS = ALL_CATEGORIES + ('DISPOSITION',)
GAP_FIELDS = (
    'FUNCTION_GET', 'BINDING', 'BUILD_GET', 'SCHEMA', 'STATUS',
    'FAILURE_TYPE', 'WORKER', 'SOURCE', 'STEPS', 'LOG_GET', 'CATEGORY',
)
EXPECTED = {
    'FUNCTION_GET': 'OK', 'BINDING': 'EXACT', 'BUILD_GET': 'OK',
    'SCHEMA': 'VALID', 'STATUS': 'FAILURE',
    'FAILURE_TYPE': 'USER_BUILD_STEP', 'WORKER': 'EXPECTED',
    'SOURCE': 'MATCH_SAVED', 'STEPS': 'ONLY_STEP_2_FAILURE', 'LOG_GET': 'OK',
}
ALLOWED = {
    'FUNCTION_GET': ('OK', 'NOT_FOUND', 'FORBIDDEN', 'HTTP_OTHER', 'TIMEOUT',
                     'TRANSPORT_ERROR', 'MALFORMED'),
    'BINDING': ('EXACT', 'DRIFT'),
    'BUILD_GET': ('OK', 'NOT_RUN', 'NOT_FOUND', 'FORBIDDEN', 'HTTP_OTHER',
                  'TIMEOUT', 'TRANSPORT_ERROR', 'MALFORMED'),
    'SCHEMA': ('VALID', 'INVALID', 'UNAVAILABLE'),
    'STATUS': ('FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'),
    'FAILURE_TYPE': ('USER_BUILD_STEP', 'OTHER', 'INVALID', 'UNAVAILABLE'),
    'WORKER': ('EXPECTED', 'OTHER', 'UNAVAILABLE'),
    'SOURCE': ('MATCH_SAVED', 'MISMATCH', 'INVALID', 'UNAVAILABLE'),
    'STEPS': ('ONLY_STEP_2_FAILURE', 'OTHER', 'INVALID', 'UNAVAILABLE'),
    'LOG_GET': ('OK', 'NOT_RUN', 'CAPPED', 'TIMEOUT', 'COMMAND_FAILED',
                'TEARDOWN_FAILED'),
    'CATEGORY': ALL_CATEGORIES,
}


def fail(reason='INPUT_TYPE'):
    fixed = reason if reason in REASONS else 'INPUT_TYPE'
    print('P8_STEP2_PARSE_FAIL|REASON=' + fixed)
    return 1


def split_fields(line, prefix, keys, prefix_reason, fields_reason):
    parts = line.split('|')
    if not parts or parts[0] != prefix:
        return None, prefix_reason
    if len(parts) != len(keys) + 1:
        return None, fields_reason
    result = {}
    for part, expected in zip(parts[1:], keys):
        if '=' not in part:
            return None, fields_reason
        key, value = part.split('=', 1)
        if key != expected or key in result:
            return None, fields_reason
        result[key] = value
    return result, None


def decimal(value):
    return re.fullmatch(r'[0-9]{1,2}', value) is not None


def sorted_unique_allowed(value, allowed):
    values = value.split(',')
    return (bool(values) and tuple(values) == tuple(sorted(set(values)))
            and all(item in allowed for item in values))


def parse_record(data):
    if not isinstance(data, bytes):
        return None, 'INPUT_TYPE'
    if not data or len(data) > MAXIMUM:
        return None, 'INPUT_SIZE'
    if b'\x00' in data or b'\r' in data:
        return None, 'INPUT_FRAMING'
    try:
        text = data.decode('utf-8', errors='strict')
    except Exception:
        return None, 'INPUT_ENCODING'
    if not text.endswith('\n') or text.endswith('\n\n'):
        return None, 'INPUT_FRAMING'
    lines = text[:-1].split('\n')
    if len(lines) != 21:
        return None, 'LINE_COUNT'

    for expected, line in zip(NAMES, lines[:7]):
        fields, reason = split_fields(
            line, 'P8_CAUSE_HISTORICAL', HISTORICAL_KEYS,
            'HISTORICAL_PREFIX', 'HISTORICAL_FIELDS')
        if reason:
            return None, reason
        if fields['NAME'] != expected:
            return None, 'HISTORICAL_NAME'
        if fields['STATE'] not in ('ACTIVE', 'FAILED', 'DEPLOYING', 'DELETING', 'UNKNOWN'):
            return None, 'HISTORICAL_STATE'
        if fields['PROFILE'] not in ('EXACT', 'DRIFT'):
            return None, 'HISTORICAL_PROFILE'
        if not decimal(fields['MESSAGES']):
            return None, 'HISTORICAL_MESSAGES'
        if any(fields[key] not in ('0', '1') for key in HISTORICAL_FLAG_KEYS):
            return None, 'HISTORICAL_FLAGS'
        if fields['VALID_TIMESTAMPS'] not in ('0', '1', '2'):
            return None, 'HISTORICAL_TIMESTAMPS'
        if any(not decimal(fields[key]) for key in HISTORICAL_COUNTER_KEYS):
            return None, 'HISTORICAL_COUNTERS'
        values = fields['CATEGORY'].split(',')
        if values == ['NONE']:
            zero_keys = ('MESSAGES',) + HISTORICAL_COUNTER_KEYS
            if any(int(fields[key]) != 0 for key in zero_keys):
                return None, 'HISTORICAL_CATEGORY'
            values = ['UNCLASSIFIED']
        if (tuple(values) != tuple(sorted(set(values)))
                or any(value not in HISTORICAL_CATEGORIES for value in values)):
            return None, 'HISTORICAL_CATEGORY'

    historical_total, reason = split_fields(
        lines[7], 'P8_CAUSE_HISTORICAL_TOTAL', HISTORICAL_TOTAL_KEYS,
        'HISTORICAL_TOTAL_PREFIX', 'HISTORICAL_TOTAL_FIELDS')
    if reason:
        return None, reason
    if (historical_total['FUNCTIONS'] != '7' or historical_total['DEPLOY_EXIT'] != '2'
            or historical_total['DISPOSITION'] not in (
                'BUILD_STAGE_SYSTEMIC', 'RUN_CREATE_SYSTEMIC', 'INVOKER_STAGE_SYSTEMIC',
                'PLATFORM_STAGE_SYSTEMIC', 'CLI_STAGE_SYSTEMIC',
                'INSUFFICIENT_OFFLINE_EVIDENCE', 'MIXED')
            or historical_total['EVIDENCE_SOURCE'] not in ('FUNCTION_MESSAGES', 'LOG_ONLY', 'NONE')):
        return None, 'HISTORICAL_TOTAL_VALUES'
    if not sorted_unique_allowed(historical_total['LOG_CATEGORY'], HISTORICAL_CATEGORIES):
        return None, 'HISTORICAL_TOTAL_CATEGORY'

    if lines[8] != 'P8_CONTEXT|ACCOUNT_EXACT':
        return None, 'CONTEXT_ACCOUNT'
    if lines[9] not in ('P8_CONTEXT|PROJECT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED'):
        return None, 'CONTEXT_PROJECT'
    if lines[10] != 'P8_CONTEXT|TOKEN_VALID':
        return None, 'CONTEXT_TOKEN'

    categories = []
    first_gap = None
    incomplete = False
    for expected, line in zip(NAMES, lines[11:18]):
        fields, reason = split_fields(
            line, 'P8_STEP2_BUILD', CURRENT_KEYS, 'CURRENT_PREFIX', 'CURRENT_FIELDS')
        if reason:
            return None, reason
        if fields['NAME'] != expected:
            return None, 'CURRENT_NAME'
        for key in GAP_FIELDS:
            if fields[key] not in ALLOWED[key]:
                return None, 'CURRENT_' + key
        if any(fields[key] != EXPECTED[key] for key in GAP_FIELDS if key != 'CATEGORY'):
            incomplete = True
        if first_gap is None:
            for key in GAP_FIELDS:
                if key == 'CATEGORY':
                    if fields[key] not in CAUSAL:
                        first_gap = (expected, key)
                        break
                elif fields[key] != EXPECTED[key]:
                    first_gap = (expected, key)
                    break
        categories.append(fields['CATEGORY'])

    total, reason = split_fields(
        lines[18], 'P8_STEP2_TOTAL', TOTAL_KEYS, 'TOTAL_PREFIX', 'TOTAL_FIELDS')
    if reason:
        return None, reason
    observed_counts = {name: str(categories.count(name)) for name in ALL_CATEGORIES}
    if any(not re.fullmatch(r'[0-9]+', total[name]) for name in ALL_CATEGORIES):
        return None, 'TOTAL_COUNTS'
    if any(total[name] != observed_counts[name] for name in ALL_CATEGORIES):
        return None, 'TOTAL_COUNTS'
    observed = {name for name in ALL_CATEGORIES if categories.count(name) and name != 'MALFORMED'}
    disposition = ('INCOMPLETE' if incomplete or 'MALFORMED' in categories
                   else 'SYSTEMIC_' + categories[0] if len(set(categories)) == 1
                   else 'MIXED')
    if total['DISPOSITION'] != disposition:
        return None, 'TOTAL_DISPOSITION'
    if lines[19] != 'P8_STEP2_DIAGNOSTIC_COMPLETE':
        return None, 'TERMINAL_STEP2'
    if lines[20] != 'P8_CAUSE_DIAGNOSTIC_COMPLETE':
        return None, 'TERMINAL_CAUSE'
    if first_gap is not None:
        return ('PREREQ', first_gap[0], first_gap[1]), 'PASS'
    if len(set(categories)) != 1:
        return ('PREREQ', 'AGGREGATE', 'CAUSE_CONSISTENCY'), 'PASS'
    return ('CAUSE', categories[0]), 'PASS'


def parse(data):
    result, _ = parse_record(data)
    return result


def main():
    if len(sys.argv) != 2:
        return fail('INPUT_TYPE')
    try:
        data = Path(sys.argv[1]).read_bytes()
    except Exception:
        return fail('INPUT_TYPE')
    result, reason = parse_record(data)
    if result is None:
        return fail(reason)
    if result[0] == 'CAUSE':
        print('P8_BUILD_STEP_PARSE_CAUSE|CATEGORY=' + result[1])
    else:
        print('P8_BUILD_STEP_PARSE_PREREQ|NAME=' + result[1] + '|FIELD=' + result[2])
    return 0


if __name__ == '__main__':
    sys.exit(main())
