"""Strict fixed-output parser for preserved Package 8 step-2 evidence."""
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
    'INPUT_INVALID', 'CARDINALITY_INVALID', 'ORDER_INVALID',
    'HISTORICAL_CATEGORY_INVALID', 'CURRENT_CATEGORY_INVALID',
    'CAUSE_INVALID', 'TERMINAL_INVALID',
)
MAXIMUM = 65536


def fail(reason='INPUT_INVALID'):
    fixed = reason if reason in REASONS else 'INPUT_INVALID'
    print('P8_STEP2_PARSE_FAIL|REASON=' + fixed)
    return 1


def parse_record(data):
    if not isinstance(data, bytes) or not data or len(data) > MAXIMUM or b'\x00' in data or b'\r' in data:
        return None, 'INPUT_INVALID'
    try:
        text = data.decode('utf-8', errors='strict')
    except Exception:
        return None, 'INPUT_INVALID'
    if not text.endswith('\n') or text.endswith('\n\n'):
        return None, 'INPUT_INVALID'
    lines = text[:-1].split('\n')
    if len(lines) != 21:
        return None, 'CARDINALITY_INVALID'

    historical_pattern = re.compile(
        r'^P8_CAUSE_HISTORICAL\|NAME=(?P<name>[A-Za-z0-9]+)'
        r'\|STATE=(?:ACTIVE|FAILED|DEPLOYING|DELETING|UNKNOWN)\|PROFILE=(?:EXACT|DRIFT)'
        r'\|MESSAGES=(?P<messages>[0-9]{1,2})\|BUILD_VALID=[01]\|WORKER_EXACT=[01]'
        r'\|RUNTIME_EXACT=[01]\|SOURCE_PRESENT=[01]\|SERVICE_BINDING=[01]\|VALID_TIMESTAMPS=[0-2]'
        r'\|MESSAGE_ERRORS=(?P<errors>[0-9]{1,2})\|MESSAGE_WARNINGS=(?P<warnings>[0-9]{1,2})'
        r'\|MESSAGE_INFO=(?P<info>[0-9]{1,2})\|MESSAGE_UNKNOWN=(?P<unknown>[0-9]{1,2})'
        r'\|TYPE_BUILD=(?P<build>[0-9]{1,2})\|TYPE_RUN=(?P<run>[0-9]{1,2})'
        r'\|TYPE_UNKNOWN=(?P<type_unknown>[0-9]{1,2})\|DISABLED=[01]'
        r'\|CATEGORY=(?P<category>[A-Z_]+(?:,[A-Z_]+)*)$')
    for expected, line in zip(NAMES, lines[:7]):
        match = historical_pattern.fullmatch(line)
        if match is None:
            return None, 'INPUT_INVALID'
        if match.group('name') != expected:
            return None, 'ORDER_INVALID'
        values = match.group('category').split(',')
        if values == ['NONE']:
            zero_fields = ('messages', 'errors', 'warnings', 'info', 'unknown', 'build', 'run', 'type_unknown')
            if any(int(match.group(field)) != 0 for field in zero_fields):
                return None, 'HISTORICAL_CATEGORY_INVALID'
            values = ['UNCLASSIFIED']
        if (tuple(values) != tuple(sorted(set(values)))
                or any(value not in HISTORICAL_CATEGORIES for value in values)):
            return None, 'HISTORICAL_CATEGORY_INVALID'

    total = re.fullmatch(
        r'P8_CAUSE_HISTORICAL_TOTAL\|FUNCTIONS=7\|DEPLOY_EXIT=2'
        r'\|DISPOSITION=(?:BUILD_STAGE_SYSTEMIC|RUN_CREATE_SYSTEMIC|INVOKER_STAGE_SYSTEMIC|PLATFORM_STAGE_SYSTEMIC|CLI_STAGE_SYSTEMIC|INSUFFICIENT_OFFLINE_EVIDENCE|MIXED)'
        r'\|EVIDENCE_SOURCE=(?:FUNCTION_MESSAGES|LOG_ONLY|NONE)\|LOG_CATEGORY=([A-Z_]+(?:,[A-Z_]+)*)',
        lines[7])
    if total is None:
        return None, 'INPUT_INVALID'
    log_values = total.group(1).split(',')
    if (tuple(log_values) != tuple(sorted(set(log_values)))
            or any(value not in HISTORICAL_CATEGORIES for value in log_values)):
        return None, 'HISTORICAL_CATEGORY_INVALID'
    if (lines[8] != 'P8_CONTEXT|ACCOUNT_EXACT'
            or lines[9] not in ('P8_CONTEXT|PROJECT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED')
            or lines[10] != 'P8_CONTEXT|TOKEN_VALID'):
        return None, 'ORDER_INVALID'

    row_pattern = re.compile(
        r'^P8_STEP2_BUILD\|NAME=([A-Za-z0-9]+)\|FUNCTION_GET=OK\|BINDING=EXACT'
        r'\|BUILD_GET=OK\|METADATA=EXACT\|LOG_GET=OK\|CATEGORY=([A-Z_]+)$')
    categories = []
    for expected, line in zip(NAMES, lines[11:18]):
        match = row_pattern.fullmatch(line)
        if match is None:
            return None, 'INPUT_INVALID'
        if match.group(1) != expected:
            return None, 'ORDER_INVALID'
        if match.group(2) not in CAUSAL:
            return None, 'CURRENT_CATEGORY_INVALID'
        categories.append(match.group(2))
    if len(set(categories)) != 1:
        return None, 'CAUSE_INVALID'
    category = categories[0]
    expected_counts = '|'.join(f'{name}={7 if name == category else 0}' for name in ALL_CATEGORIES)
    if lines[18] != f'P8_STEP2_TOTAL|{expected_counts}|DISPOSITION=SYSTEMIC_{category}':
        return None, 'CAUSE_INVALID'
    if lines[19:] != ['P8_STEP2_DIAGNOSTIC_COMPLETE', 'P8_CAUSE_DIAGNOSTIC_COMPLETE']:
        return None, 'TERMINAL_INVALID'
    return category, 'PASS'


def parse(data):
    category, _ = parse_record(data)
    return category


def main():
    if len(sys.argv) != 2:
        return fail('INPUT_INVALID')
    try:
        data = Path(sys.argv[1]).read_bytes()
    except Exception:
        return fail('INPUT_INVALID')
    category, reason = parse_record(data)
    if category is None:
        return fail(reason)
    print('P8_STEP2_PARSE_PASS|CATEGORY=' + category)
    return 0


if __name__ == '__main__':
    sys.exit(main())
