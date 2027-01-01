#!/bin/sh
# usage: scripts/e2e.sh [-b BINARY] [unittest arguments, e.g. test_upstream -k h3]
# End to end tests in a container without network. Builds hemux first unless a binary is given.
. "$(dirname "$0")/toolchain.sh"
bin=
if [ "${1:-}" = -b ]; then bin=$2; shift 2; fi
work=$(mktemp -d "$cache/e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
# A test runs hemux as nobody, who has to get into the mounted folder.
chmod 755 "$work"
if [ -n "$bin" ]; then cp "$bin" "$work/hemux"; else "$proj/scripts/build.sh" "$work/hemux"; fi
e2e_image=hemux-e2e:2
docker image inspect $e2e_image >/dev/null 2>&1 || docker build -q -t $e2e_image - <<'EOF'
FROM golang:1.27-alpine AS build
RUN CGO_ENABLED=0 go install -ldflags "-s -w" github.com/AdguardTeam/dnsproxy@v0.87.2 && mv /go/bin/* /doh-server
FROM alpine:3.24
RUN apk add --no-cache python3 py3-dnspython py3-cryptography openssl curl ldns-tools
COPY --from=build /doh-server /usr/bin/doh-server
EOF
[ $# -gt 0 ] || set -- discover -v
docker run --rm --network none --cap-add NET_ADMIN -v "$work:/w:ro" -v "$proj/test/e2e:/e2e:ro" --tmpfs /t:exec -w /e2e \
    -e PYTHONDONTWRITEBYTECODE=1 $e2e_image python3 -W ignore::ResourceWarning -m unittest "$@"
