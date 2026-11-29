"""Strict parser for the Package 8 R13 routed build-log record."""
import re
import sys

TARGET = 'createEmployeeLinkPendingV1'
ROUTES = {'DEFAULT_LEGACY', 'LEGACY', 'GCS_ONLY', 'CLOUD_LOGGING_ONLY', 'NONE'}
TRANSPORTS = {'OK', 'COMMAND_FAILED', 'TIMEOUT', 'CAPPED', 'TEARDOWN_FAILED', 'NOT_RUN'}
STATUSES = {'VALID', 'EMPTY_OUTPUT', 'OUTPUT_INVALID', 'OVERSIZED_LINE', 'LOGGING_NONE'}
ERROR_CODES = {
    'LOCKFILE_CONFIG_MISMATCH', 'BAD_PM_VERSION', 'INSTALL_SCRIPTS_DISABLED',
    'FUNCTIONS_FRAMEWORK_MISSING', 'DEPENDENCY_ENGINE',
    'DEPENDENCY_RESOLUTION', 'REGISTRY_NETWORK', 'RESOURCE_LIMIT',
    'FILESYSTEM_PERMISSION', 'PNPM_INSTALL_FAILED', 'PNPM_PRUNE_FAILED',
    'MULTIPLE_KNOWN_ERROR_TOKENS', 'NO_KNOWN_ERROR_TOKEN',
}


def main():
    if len(sys.argv) != 2:
        print('P8_R13_PARSE_FAIL|STAGE=ARGUMENT')
        return 1
    try:
        data = open(sys.argv[1], 'rb').read(4097)
        text = data.decode('ascii', errors='strict')
    except Exception:
        print('P8_R13_PARSE_FAIL|STAGE=INPUT')
        return 1
    lines = text.splitlines()
    if len(data) > 4096 or len(lines) != 2 or lines[1] != 'P8_R13_COMPLETE':
        print('P8_R13_PARSE_FAIL|STAGE=RECORD')
        return 1
    match = re.fullmatch(
        r'P8_R13_RESULT\|NAME=([^|]+)\|ROUTE=([^|]+)\|LOG_GET=([^|]+)'
        r'\|STATUS=([^|]+)\|CODE=([^|]+)', lines[0])
    if not match:
        print('P8_R13_PARSE_FAIL|STAGE=RECORD')
        return 1
    name, route, transport, status, code = match.groups()
    if (name != TARGET or route not in ROUTES or transport not in TRANSPORTS
            or status not in STATUSES or code not in ERROR_CODES):
        print('P8_R13_PARSE_FAIL|STAGE=VALUE')
        return 1
    if route == 'NONE':
        valid = (transport == 'NOT_RUN' and status == 'LOGGING_NONE'
                 and code == 'NO_KNOWN_ERROR_TOKEN')
    elif transport == 'NOT_RUN':
        valid = False
    elif transport != 'OK':
        valid = status == 'EMPTY_OUTPUT' and code == 'NO_KNOWN_ERROR_TOKEN'
    elif status != 'VALID':
        valid = status in {'EMPTY_OUTPUT', 'OUTPUT_INVALID', 'OVERSIZED_LINE'} \
            and code == 'NO_KNOWN_ERROR_TOKEN'
    else:
        valid = True
    if not valid:
        print('P8_R13_PARSE_FAIL|STAGE=CONJUNCTION')
        return 1
    if route == 'NONE':
        print('P8_R13_GAP=LOGGING_NONE|ROUTE=NONE')
    elif transport != 'OK':
        print('P8_R13_GAP=LOG_' + transport + '|ROUTE=' + route)
    elif status != 'VALID':
        print('P8_R13_GAP=' + status + '|ROUTE=' + route)
    else:
        print(f'P8_R13_BUILD_LEVEL={code}|ROUTE={route}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
