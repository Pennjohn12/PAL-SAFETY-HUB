#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
exec 2>/dev/null

ROOT=/tmp/pal-p8-transfer-2e71a26
INDEX="$ROOT/chunk-index.txt"
SCRATCH="$ROOT/work"
JOINED="$SCRATCH/source.b64"
DECODED="$SCRATCH/source.decoded"
TARGET=/tmp/pal-p8-processor-selftest-2e71a26-complete.sh
EXPECTED_INDEX_SHA=8cd18b07972d1eff6bc6026e4db5bb5a0fe899850bfc0da4965aa530e0eccb2f
EXPECTED_ENCODED_SHA=6b778fc1be325d1dbe1c7da6760216972b946e97871c7e2705301c5b2a05f79d
EXPECTED_SOURCE_SHA=9cc5aeb9042166284f722032339d46014e66c9047ae618a680607f8e6ffe43e9

fail() { printf '%s\n' 'P8_TRANSFER_VERIFY_FAIL'; exit 1; }
[[ $# -eq 0 ]] || fail
[[ "$(id -u)" =~ ^[0-9]+$ ]] || fail
uid=$(id -u)

[[ -d "$ROOT" && ! -L "$ROOT" && "$(realpath -e -- "$ROOT")" == "$ROOT" ]] || fail
[[ "$(stat -c %u -- "$ROOT")" == "$uid" && "$(stat -c %a -- "$ROOT")" == 700 ]] || fail
[[ ! -e "$TARGET" && ! -L "$TARGET" ]] || fail
[[ ! -e "$SCRATCH" && ! -L "$SCRATCH" ]] || fail
[[ -f "$INDEX" && ! -L "$INDEX" && "$(realpath -e -- "$INDEX")" == "$INDEX" ]] || fail
[[ "$(stat -c %u -- "$INDEX")" == "$uid" && "$(stat -c %a -- "$INDEX")" == 600 ]] || fail
[[ "$(sha256sum -- "$INDEX" | cut -d' ' -f1)" == "$EXPECTED_INDEX_SHA" ]] || fail

mapfile -t index_lines < "$INDEX"
[[ ${#index_lines[@]} -eq 100 ]] || fail
expected_names=(chunk-{001..100}.b64)
mapfile -t actual_names < <(find "$ROOT" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
allowed_names=(chunk-index.txt "${expected_names[@]}")
IFS=$'\n' sorted_allowed=($(printf '%s\n' "${allowed_names[@]}" | sort)); unset IFS
[[ "${actual_names[*]}" == "${sorted_allowed[*]}" ]] || fail

mkdir -m 700 -- "$SCRATCH" || fail
[[ -d "$SCRATCH" && ! -L "$SCRATCH" && "$(realpath -e -- "$SCRATCH")" == "$SCRATCH" ]] || fail
[[ "$(stat -c %u -- "$SCRATCH")" == "$uid" && "$(stat -c %a -- "$SCRATCH")" == 700 ]] || fail
[[ ! -e "$JOINED" && ! -L "$JOINED" && ! -e "$DECODED" && ! -L "$DECODED" ]] || fail
( set -C; : > "$JOINED" ) || fail
( set -C; : > "$DECODED" ) || fail
chmod 600 -- "$JOINED" "$DECODED"
for scratch_file in "$JOINED" "$DECODED"; do
  [[ -f "$scratch_file" && ! -L "$scratch_file" ]] || fail
  [[ "$(realpath -e -- "$scratch_file")" == "$scratch_file" ]] || fail
  [[ "$(stat -c %u -- "$scratch_file")" == "$uid" && "$(stat -c %a -- "$scratch_file")" == 600 ]] || fail
done
mapfile -t scratch_names < <(find "$SCRATCH" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort)
[[ "${scratch_names[*]}" == 'source.b64 source.decoded' ]] || fail
for i in $(seq 1 100); do
  ordinal=$(printf '%03d' "$i")
  line=${index_lines[$((i - 1))]}
  [[ "$line" =~ ^([0-9]{3})\ ([0-9]{1,3})\ ([0-9a-f]{64})$ ]] || fail
  [[ "${BASH_REMATCH[1]}" == "$ordinal" ]] || fail
  length=${BASH_REMATCH[2]}
  digest=${BASH_REMATCH[3]}
  file="$ROOT/chunk-$ordinal.b64"
  [[ -f "$file" && ! -L "$file" && "$(realpath -e -- "$file")" == "$file" ]] || fail
  [[ "$(stat -c %u -- "$file")" == "$uid" && "$(stat -c %a -- "$file")" == 600 ]] || fail
  [[ "$(wc -c < "$file" | tr -d ' ')" == "$length" ]] || fail
  [[ "$(sha256sum -- "$file" | cut -d' ' -f1)" == "$digest" ]] || fail
  [[ ! $(LC_ALL=C tr -d 'A-Za-z0-9+/=' < "$file") ]] || fail
  cat -- "$file" >> "$JOINED"
done

[[ "$(wc -c < "$JOINED" | tr -d ' ')" == 51032 ]] || fail
[[ "$(sha256sum -- "$JOINED" | cut -d' ' -f1)" == "$EXPECTED_ENCODED_SHA" ]] || fail
base64 --decode -- "$JOINED" | dd of="$DECODED" conv=notrunc status=none || fail
[[ "$(wc -c < "$DECODED" | tr -d ' ')" == 38272 ]] || fail
[[ "$(sha256sum -- "$DECODED" | cut -d' ' -f1)" == "$EXPECTED_SOURCE_SHA" ]] || fail
[[ "$(LC_ALL=C tr -cd '\r' < "$DECODED" | wc -c | tr -d ' ')" == 0 ]] || fail
bash -n "$DECODED" || fail
mv -n -- "$DECODED" "$TARGET" || fail
[[ ! -e "$DECODED" && ! -L "$DECODED" ]] || fail
chmod 600 -- "$TARGET"
[[ -f "$TARGET" && ! -L "$TARGET" && "$(realpath -e -- "$TARGET")" == "$TARGET" ]] || fail
[[ "$(stat -c %u -- "$TARGET")" == "$uid" && "$(stat -c %a -- "$TARGET")" == 600 ]] || fail
[[ "$(sha256sum -- "$TARGET" | cut -d' ' -f1)" == "$EXPECTED_SOURCE_SHA" ]] || fail
printf '%s\n' 'P8_TRANSFER_VERIFY_PASS'
