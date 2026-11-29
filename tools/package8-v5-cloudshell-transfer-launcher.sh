#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

emit(){ printf '%s\n' "$1"; }
fail(){ emit "P8_V5_TRANSFER_FAIL_${1}"; exit 1; }
sha(){ sha256sum -- "$1" | cut -d' ' -f1; }

readonly UID_EXPECTED="$(id -u)"
readonly DIAG_SOURCE='/home/jvpanettiere/.codex-package8-v5-diagnostic-readback-candidate.tgz'
readonly EXEC_SOURCE='/home/jvpanettiere/.codex-package8-v5-inventory-execution-candidate.tgz'
readonly ORCH_SOURCE='/home/jvpanettiere/.codex-package8-v5-orchestrator-candidate.tgz'
readonly DIAG_TARGET='/tmp/pal-p8-v5-diagnostic-readback-c7319af.tgz'
readonly EXEC_TARGET='/tmp/pal-p8-v5-inventory-execution-c7319af.tgz'
readonly ORCH_TARGET='/tmp/pal-p8-v5-orchestrator-c7319af.tgz'
readonly ORCH_ROOT='/tmp/pal-p8-v5-orchestrator-verify-c7319af'
readonly ORCH_SCRIPT="$ORCH_ROOT/tools/package8-v5-cloudshell-orchestrator.sh"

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

move_exact "$DIAG_SOURCE" "$DIAG_TARGET" 1670 ce85e3d2efcb3fbeec99c2db56a66f122ab1bdc9b8f5fdd3da99b222e3ca1b56 DIAG
move_exact "$EXEC_SOURCE" "$EXEC_TARGET" 12953 0d523283a54550043b382d97b855a8d8cc657ac69d8d4e857032da8a159ddb9b EXEC
move_exact "$ORCH_SOURCE" "$ORCH_TARGET" 3143 b6862c078599d8008fe948c242341261224546724f218d9149b7138c9139862c ORCH

[[ "$(tar -tzf "$ORCH_TARGET")" == 'tools/package8-v5-cloudshell-orchestrator.sh' ]] || fail ORCH_MEMBERS
mkdir -m 700 -- "$ORCH_ROOT" || fail ORCH_ROOT_CREATE
tar -xzf "$ORCH_TARGET" -C "$ORCH_ROOT" --no-same-owner --no-same-permissions || fail ORCH_EXTRACT
[[ -f "$ORCH_SCRIPT" && ! -L "$ORCH_SCRIPT" && "$(realpath -e -- "$ORCH_SCRIPT")" == "$ORCH_SCRIPT" && "$(stat -c %u -- "$ORCH_SCRIPT")" == "$UID_EXPECTED" ]] || fail ORCH_SCRIPT_TYPE
chmod 600 -- "$ORCH_SCRIPT" || fail ORCH_SCRIPT_MODE
check_file "$ORCH_SCRIPT" 10616 b6990b7de7b281b01f9f8e127518adec51fc043cac2958514b801cfd440a6388 ORCH_SCRIPT
[[ "$(LC_ALL=C tr -cd '\r' <"$ORCH_SCRIPT" | wc -c | tr -d '[:space:]')" == 0 ]] || fail ORCH_SCRIPT_CR
/usr/bin/bash -n "$ORCH_SCRIPT" || fail ORCH_SCRIPT_SYNTAX

emit P8_V5_TRANSFER_PASS
/usr/bin/bash "$ORCH_SCRIPT"
