#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

emit(){ printf '%s\n' "$1"; }
fail(){ emit "P8_V4_TRANSFER_FAIL_${1}"; exit 1; }
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }

readonly UID_EXPECTED="$(id -u)"
readonly DIAG_SOURCE='/home/jvpanettiere/.codex-package8-v4-diagnostic-readback-candidate.tgz'
readonly EXEC_SOURCE='/home/jvpanettiere/.codex-package8-v4-inventory-execution-candidate.tgz'
readonly ORCH_SOURCE='/home/jvpanettiere/.codex-package8-v4-orchestrator-candidate.tgz'
readonly DIAG_TARGET='/tmp/pal-p8-v4-diagnostic-readback-db63225.tgz'
readonly EXEC_TARGET='/tmp/pal-p8-v4-inventory-execution-db63225.tgz'
readonly ORCH_TARGET='/tmp/pal-p8-v4-orchestrator-db63225.tgz'
readonly ORCH_ROOT='/tmp/pal-p8-v4-orchestrator-verify-db63225'
readonly ORCH_SCRIPT="$ORCH_ROOT/tools/package8-v4-cloudshell-orchestrator.sh"

check_file(){
  local path="$1" size="$2" digest="$3" label="$4"
  [[ -f "$path" && ! -L "$path" ]] || fail "${label}_TYPE"
  [[ "$(realpath -e -- "$path")" == "$path" ]] || fail "${label}_PATH"
  [[ "$(stat -c %u:%a -- "$path")" == "$UID_EXPECTED:600" ]] || fail "${label}_OWNER_MODE"
  [[ "$(stat -c %s -- "$path")" == "$size" && "$(sha "$path")" == "$digest" ]] || fail "${label}_PROVENANCE"
}

move_exact(){
  local source="$1" target="$2" size="$3" digest="$4" label="$5"
  check_file "$source" "$size" "$digest" "${label}_UPLOAD"
  [[ ! -e "$target" && ! -L "$target" ]] || fail "${label}_TARGET_EXISTS"
  mv -- "$source" "$target" || fail "${label}_MOVE"
  check_file "$target" "$size" "$digest" "${label}_TARGET"
}

for tool in bash cut id mkdir mv realpath sha256sum stat tar tr wc chmod; do
  command -v -- "$tool" >/dev/null 2>&1 || fail TOOL
done
[[ ! -e "$ORCH_ROOT" && ! -L "$ORCH_ROOT" ]] || fail ORCH_ROOT_EXISTS

move_exact "$DIAG_SOURCE" "$DIAG_TARGET" 1705 28c9cf5040ac322d698959af7118b021551a402d40b47d488113c7c640528577 DIAG
move_exact "$EXEC_SOURCE" "$EXEC_TARGET" 12721 a9f2c87b76eb646c48a002aba0c5598034447f9314fca6c53fdb8c25e859dbbc EXEC
move_exact "$ORCH_SOURCE" "$ORCH_TARGET" 3166 e9e3914c79e15661a9549345b73c87a52114e6f390a15de2f3cdf389647c6fc1 ORCH

[[ "$(tar -tzf "$ORCH_TARGET")" == 'tools/package8-v4-cloudshell-orchestrator.sh' ]] || fail ORCH_MEMBERS
mkdir -m 700 -- "$ORCH_ROOT" || fail ORCH_ROOT_CREATE
tar -xzf "$ORCH_TARGET" -C "$ORCH_ROOT" --no-same-owner --no-same-permissions || fail ORCH_EXTRACT
[[ -f "$ORCH_SCRIPT" && ! -L "$ORCH_SCRIPT" && "$(realpath -e -- "$ORCH_SCRIPT")" == "$ORCH_SCRIPT" && "$(stat -c %u -- "$ORCH_SCRIPT")" == "$UID_EXPECTED" ]] || fail ORCH_SCRIPT_TYPE
chmod 600 -- "$ORCH_SCRIPT" || fail ORCH_SCRIPT_MODE
check_file "$ORCH_SCRIPT" 10616 b4b66e3ef2b756e8e52b16b68a6f3b3c0082cd9f04a52e62e78c77cc8d92410e ORCH_SCRIPT
[[ "$(LC_ALL=C tr -cd '\r' <"$ORCH_SCRIPT" | wc -c | tr -d '[:space:]')" == 0 ]] || fail ORCH_SCRIPT_CR
/usr/bin/bash -n "$ORCH_SCRIPT" || fail ORCH_SCRIPT_SYNTAX

emit P8_V4_TRANSFER_PASS
/usr/bin/bash "$ORCH_SCRIPT"
