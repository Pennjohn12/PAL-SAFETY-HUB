#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null
readonly SOURCE='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-29f60aa-upload.sh'
readonly EXPECTED_SIZE='10218'
readonly EXPECTED_SHA='1f8e513b19af8a35ea846cfd98379989d6f8b594522f5dd301971cad45b07e5c'
done_flag=0
fail(){ trap - ERR EXIT; printf 'P8_V5_SOURCE_DIAGNOSTIC_%s\n' "$1"; exit 1; }
on_err(){ fail INTERNAL; }; on_exit(){ [[ $done_flag == 1 ]] || fail INCOMPLETE; }
trap on_err ERR; trap on_exit EXIT
emit(){ printf 'P8_V5_SOURCE_%s_%s\n' "$1" "$2"; }
sha(){ /usr/bin/sha256sum -- "$1" | /usr/bin/cut -d' ' -f1; }
metadata_of(){ /usr/bin/stat -c '%u|%a|%s|%Y|%Z' -- "$1"; }
final_metadata(){ /usr/bin/stat -c '%u:%a:%s' -- "$1"; }
[[ $# == 0 ]] || fail ARGUMENTS
for tool in /usr/bin/bash /usr/bin/chmod /usr/bin/cut /usr/bin/id /usr/bin/realpath /usr/bin/sha256sum /usr/bin/stat /usr/bin/tr /usr/bin/wc; do [[ -x "$tool" ]] || fail TOOL_MISSING; done
type=FAIL; resolution=FAIL; owner=FAIL; mode600=FAIL; mode644=FAIL; size=FAIL; hash=FAIL; lf=FAIL; syntax=FAIL
if [[ -f "$SOURCE" && ! -L "$SOURCE" ]]; then type=PASS; fi
if [[ $type == PASS && "$(/usr/bin/realpath -e -- "$SOURCE")" == "$SOURCE" ]]; then resolution=PASS; fi
metadata=''
if [[ $resolution == PASS ]]; then metadata="$(metadata_of "$SOURCE")" || fail STAT_FAILED; fi
IFS='|' read -r source_uid source_mode source_size source_mtime source_ctime <<<"$metadata"
if [[ $resolution == PASS && "$source_uid" == "$(/usr/bin/id -u)" ]]; then owner=PASS; fi
if [[ $resolution == PASS && "$source_mode" == 600 ]]; then mode600=PASS; fi
if [[ $resolution == PASS && "$source_mode" == 644 ]]; then mode644=PASS; fi
if [[ $resolution == PASS && "$source_size" == "$EXPECTED_SIZE" ]]; then size=PASS; fi
source_hash=''
if [[ $resolution == PASS ]]; then source_hash="$(sha "$SOURCE")" || fail HASH_FAILED; fi
if [[ $resolution == PASS && "$source_hash" == "$EXPECTED_SHA" ]]; then hash=PASS; fi
if [[ $resolution == PASS && "$(LC_ALL=C /usr/bin/tr -cd '\r' <"$SOURCE" | /usr/bin/wc -c | /usr/bin/tr -d '[:space:]')" == 0 ]]; then lf=PASS; fi
if [[ $resolution == PASS ]] && /usr/bin/bash -n "$SOURCE"; then syntax=PASS; fi
emit TYPE "$type"; emit RESOLUTION "$resolution"; emit OWNER "$owner"; emit MODE_600 "$mode600"; emit MODE_644 "$mode644"; emit SIZE "$size"; emit HASH "$hash"; emit LF "$lf"; emit SYNTAX "$syntax"
after_type=FAIL; if [[ -f "$SOURCE" && ! -L "$SOURCE" ]]; then after_type=PASS; fi
after_resolution=FAIL; if [[ $after_type == PASS && "$(/usr/bin/realpath -e -- "$SOURCE")" == "$SOURCE" ]]; then after_resolution=PASS; fi
after_metadata=''; after_hash=''
if [[ $after_resolution == PASS ]]; then after_metadata="$(metadata_of "$SOURCE")" || fail POST_STAT_FAILED; after_hash="$(sha "$SOURCE")" || fail POST_HASH_FAILED; fi
post_snapshot="$after_type|$after_resolution|$after_metadata|$after_hash"
pre_snapshot="$type|$resolution|$metadata|$source_hash"
[[ "$post_snapshot" == "$pre_snapshot" ]] || fail CHANGED
emit DIAGNOSTIC UNCHANGED
for value in "$type" "$resolution" "$owner" "$size" "$hash" "$lf" "$syntax"; do [[ $value == PASS ]] || { done_flag=1; fail GATES_FAILED; }; done
if [[ $mode600 == PASS && $mode644 == FAIL ]]; then emit ALREADY EXACT; done_flag=1; trap - ERR EXIT; exit 0; fi
[[ $mode600 == FAIL && $mode644 == PASS ]] || { done_flag=1; fail MODE_UNSUPPORTED; }
/usr/bin/chmod 600 -- "$SOURCE" || fail NORMALIZE_FAILED
[[ -f "$SOURCE" && ! -L "$SOURCE" && "$(/usr/bin/realpath -e -- "$SOURCE")" == "$SOURCE" && "$(final_metadata "$SOURCE")" == "$(/usr/bin/id -u):600:$EXPECTED_SIZE" && "$(sha "$SOURCE")" == "$EXPECTED_SHA" && "$(LC_ALL=C /usr/bin/tr -cd '\r' <"$SOURCE" | /usr/bin/wc -c | /usr/bin/tr -d '[:space:]')" == 0 ]] && /usr/bin/bash -n "$SOURCE" || fail NORMALIZE_POSTCHECK
emit MODE_NORMALIZED PASS
done_flag=1
trap - ERR EXIT
exit 0
