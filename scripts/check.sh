#!/bin/sh
# usage: scripts/check.sh [blood test arguments]
# Type check and unit tests in Docker. Without arguments the page is checked and tested too.
. "$(dirname "$0")/toolchain.sh"
. "$(dirname "$0")/assets.sh"
work=$(mktemp -d "$cache/check.XXXXXX")
trap 'rm -rf "$work"' EXIT
copy_sources "$work"
gen_assets "$work"
if [ $# -eq 0 ]; then
    copy_web "$work/webtest"
    cp "$proj/src/dashboard/stats.blood" "$proj/src/dashboard/data.blood" "$work/webtest/"
    in_builder "$work/webtest" "${HEMUX_STORE:-db-check}-web" "blood check && blood test"
    rm -rf "$work/webtest"
fi
in_builder "$work" "${HEMUX_STORE:-db-check}" "blood check && blood test $*"
