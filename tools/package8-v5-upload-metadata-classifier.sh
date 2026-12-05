#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

TARGET='/home/jvpanettiere/pal-p8-v5-preserved-evidence-classifier-29f60aa-upload.sh'
EXPECTED_SIZE='10218'
EXPECTED_SHA='1f8e513b19af8a35ea846cfd98379989d6f8b594522f5dd301971cad45b07e5c'

fixed() { printf '%s\n' "$1"; }
fail_check() { trap - ERR; fixed 'P8_V5_UPLOAD_CHECK_FAILED'; exit 1; }
trap 'fail_check' ERR

[[ $# -eq 0 ]] || fail_check
for tool in /usr/bin/bash /usr/bin/id /usr/bin/realpath /usr/bin/stat /usr/bin/sha256sum /usr/bin/wc /usr/bin/tr; do
  [[ -x "$tool" ]] || fail_check
done
if [[ ! -e "$TARGET" && ! -L "$TARGET" ]]; then fixed 'P8_V5_UPLOAD_ABSENT'; exit 0; fi
[[ ! -L "$TARGET" && -f "$TARGET" ]] || { fixed 'P8_V5_UPLOAD_UNSAFE'; exit 1; }
resolved="$(/usr/bin/realpath -- "$TARGET")" || fail_check
[[ "$resolved" == "$TARGET" ]] || { fixed 'P8_V5_UPLOAD_UNSAFE'; exit 1; }
owner="$(/usr/bin/stat -c %u -- "$TARGET")" || fail_check
current="$(/usr/bin/id -u)" || fail_check
[[ "$owner" == "$current" ]] || { fixed 'P8_V5_UPLOAD_UNSAFE'; exit 1; }
mode="$(/usr/bin/stat -c %a -- "$TARGET")" || fail_check
[[ "$mode" == '600' || "$mode" == '644' ]] || { fixed 'P8_V5_UPLOAD_UNSAFE'; exit 1; }

before="$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$TARGET")" || fail_check
before_sha="$(/usr/bin/sha256sum -- "$TARGET")" || fail_check
before_sha="${before_sha%% *}"
size="$(/usr/bin/stat -c %s -- "$TARGET")" || fail_check
cr_count="$(LC_ALL=C /usr/bin/tr -cd '\r' < "$TARGET" | /usr/bin/wc -c)" || fail_check
cr_count="${cr_count//[[:space:]]/}"
classification='P8_V5_UPLOAD_EXACT'
if [[ "$size" != "$EXPECTED_SIZE" || "$before_sha" != "$EXPECTED_SHA" || "$cr_count" != '0' ]] || ! /usr/bin/bash -n -- "$TARGET"; then classification='P8_V5_UPLOAD_MISMATCH'; fi
after="$(/usr/bin/stat -c '%F|%u|%a|%s|%Y|%Z' -- "$TARGET")" || fail_check
after_sha="$(/usr/bin/sha256sum -- "$TARGET")" || fail_check
after_sha="${after_sha%% *}"
[[ "$before" == "$after" && "$before_sha" == "$after_sha" ]] || fail_check
fixed "${classification}|P8_V5_UPLOAD_POSTCHECK_UNCHANGED"
[[ "$classification" == 'P8_V5_UPLOAD_EXACT' ]] || exit 1
