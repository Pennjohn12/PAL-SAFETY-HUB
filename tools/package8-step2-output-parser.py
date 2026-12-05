"""Strict fixed-output parser for the Package 8 seven-build step-2 diagnostic."""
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
MAXIMUM = 65536


def fail():
    print('P8_STEP2_PARSE_FAIL')
    return 1


def parse(data):
    if not isinstance(data, bytes) or not data or len(data) > MAXIMUM or b'\x00' in data or b'\r' in data:
        return None
    try:
        text = data.decode('utf-8', errors='strict')
    except Exception:
        return None
    if not text.endswith('\n') or text.endswith('\n\n'):
        return None
    lines = text[:-1].split('\n')
    if len(lines) != 21:
        return None

    history = lines[:7]
    historical_pattern = re.compile(
        r'^P8_CAUSE_HISTORICAL\|NAME=([A-Za-z0-9]+)\|STATE=(?:ACTIVE|FAILED|DEPLOYING|DELETING|UNKNOWN)'
        r'\|PROFILE=(?:EXACT|DRIFT)\|MESSAGES=[0-9]{1,2}\|BUILD_VALID=[01]\|WORKER_EXACT=[01]'
        r'\|RUNTIME_EXACT=[01]\|SOURCE_PRESENT=[01]\|SERVICE_BINDING=[01]\|VALID_TIMESTAMPS=[0-2]'
        r'\|MESSAGE_ERRORS=[0-9]{1,2}\|MESSAGE_WARNINGS=[0-9]{1,2}\|MESSAGE_INFO=[0-9]{1,2}'
        r'\|MESSAGE_UNKNOWN=[0-9]{1,2}\|TYPE_BUILD=[0-9]{1,2}\|TYPE_RUN=[0-9]{1,2}'
        r'\|TYPE_UNKNOWN=[0-9]{1,2}\|DISABLED=[01]\|CATEGORY=([A-Z_]+(?:,[A-Z_]+)*)$')
    for expected, line in zip(NAMES, history):
        match = historical_pattern.fullmatch(line)
        if match is None or match.group(1) != expected:
            return None
        values = match.group(2).split(',')
        if tuple(values) != tuple(sorted(set(values))) or any(value not in HISTORICAL_CATEGORIES for value in values):
            return None
    total = re.fullmatch(
        r'P8_CAUSE_HISTORICAL_TOTAL\|FUNCTIONS=7\|DEPLOY_EXIT=2'
        r'\|DISPOSITION=(?:BUILD_STAGE_SYSTEMIC|RUN_CREATE_SYSTEMIC|INVOKER_STAGE_SYSTEMIC|PLATFORM_STAGE_SYSTEMIC|CLI_STAGE_SYSTEMIC|INSUFFICIENT_OFFLINE_EVIDENCE|MIXED)'
        r'\|EVIDENCE_SOURCE=(?:FUNCTION_MESSAGES|LOG_ONLY|NONE)\|LOG_CATEGORY=([A-Z_]+(?:,[A-Z_]+)*)', lines[7])
    if total is None:
        return None
    log_values = total.group(1).split(',')
    if (tuple(log_values) != tuple(sorted(set(log_values)))
            or any(value not in HISTORICAL_CATEGORIES for value in log_values)):
        return None
    if lines[8] != 'P8_CONTEXT|ACCOUNT_EXACT':
        return None
    if lines[9] not in ('P8_CONTEXT|PROJECT_EXACT', 'P8_CONTEXT|PROJECT_UNSET_OVERRIDE_VERIFIED'):
        return None
    if lines[10] != 'P8_CONTEXT|TOKEN_VALID':
        return None

    row_pattern = re.compile(
        r'^P8_STEP2_BUILD\|NAME=([A-Za-z0-9]+)\|FUNCTION_GET=OK\|BINDING=EXACT'
        r'\|BUILD_GET=OK\|METADATA=EXACT\|LOG_GET=OK\|CATEGORY=([A-Z_]+)$')
    categories = []
    for expected, line in zip(NAMES, lines[11:18]):
        match = row_pattern.fullmatch(line)
        if match is None or match.group(1) != expected or match.group(2) not in CAUSAL:
            return None
        categories.append(match.group(2))
    if len(set(categories)) != 1:
        return None
    category = categories[0]
    expected_counts = '|'.join(f'{name}={7 if name == category else 0}' for name in ALL_CATEGORIES)
    if lines[18] != f'P8_STEP2_TOTAL|{expected_counts}|DISPOSITION=SYSTEMIC_{category}':
        return None
    if lines[19:] != ['P8_STEP2_DIAGNOSTIC_COMPLETE', 'P8_CAUSE_DIAGNOSTIC_COMPLETE']:
        return None
    return category


def main():
    if len(sys.argv) != 2:
        return fail()
    try:
        path = Path(sys.argv[1])
        data = path.read_bytes()
    except Exception:
        return fail()
    category = parse(data)
    if category is None:
        return fail()
    print('P8_STEP2_PARSE_PASS|CATEGORY=' + category)
    return 0


if __name__ == '__main__':
    sys.exit(main())
