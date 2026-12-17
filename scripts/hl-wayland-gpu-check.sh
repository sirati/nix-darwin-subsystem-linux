#!/usr/bin/env bash
# Check complete per-process logs, including frames after the first map.
set -euo pipefail
face=${1:?face log}
compositor=${2:?compositor log}
client=${3:?client log}
grep -q 'submitted work settled; no clients or pending native PRIME frames' "$compositor"
grep -q 'HEADLESS_FACE_PASS .*immutable=true' "$face"
grep -q 'Metal tree composition with no CPU readback' "$compositor"
grep -q 'pixels served by Metal original backing (a native PRIME IOSurface)' "$compositor"
if grep -E 'copying frames|sv-icd: the token for' "$client"; then
  echo 'the client refused an export or copied frames' >&2; exit 1
fi
if grep -E 'native PRIME frame discarded before producer completion|Metal surface capture refused|Metal tree composition refused|is drawn from its shadow|pixels served by .*wl_shm|surface commit: .*producer fence incomplete|no pixel source could read the committed buffer' "$compositor"; then
  echo 'a committed frame lost its original GPU backing' >&2; exit 1
fi
