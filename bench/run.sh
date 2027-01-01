#!/bin/sh
# usage: sh bench/run.sh PATH_TO_HEMUX
# Benchmarks hemux, dnsproxy and numa in Docker (arm64) and writes bench/results.md.
# Uses 14 CPUs; with fewer, name them: SCPUS=0-1 GCPUS=2-3 sh bench/run.sh ...
set -eu
# Servers and load generator (with the local upstreams) never share a CPU.
SCPUS=${SCPUS:-0-7}
GCPUS=${GCPUS:-8-13}
ROUNDS=${ROUNDS:-3}
SECS=${SECS:-6}

NUMA=v0.26.0
NUMA_SHA=4274db600d67759720e512fa418ac20f4381f2f74e80078f3a671a59d9a7fa1d
DNSPROXY=v0.87.2
DNSPROXY_SHA=e5d3042c863520d0af9c7785873155947b6910b8c131ebe0860ed9cb13fe880f
LIST=https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt
IMAGE=hemux-bench:1

[ $# -eq 1 ] && [ -f "$1" ] || { echo "usage: $0 PATH_TO_HEMUX" >&2; exit 2; }
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cache=${BENCH_CACHE:-$HOME/.cache/hemux/bench}
mkdir -p "$cache"

# fetch URL FILE [SHA256]: downloaded once.
fetch() {
    [ -f "$cache/$2" ] || { curl -fsSL -o "$cache/$2.part" "$1" && mv "$cache/$2.part" "$cache/$2"; }
    [ -z "${3:-}" ] || echo "$3  $cache/$2" | shasum -a 256 -c - >/dev/null || { echo "bad checksum: $cache/$2" >&2; exit 1; }
}
fetch "https://github.com/razvandimescu/numa/releases/download/$NUMA/numa-linux-aarch64.tar.gz" "numa-$NUMA.tar.gz" $NUMA_SHA
fetch "https://github.com/AdguardTeam/dnsproxy/releases/download/$DNSPROXY/dnsproxy-linux-arm64-$DNSPROXY.tar.gz" "dnsproxy-$DNSPROXY.tar.gz" $DNSPROXY_SHA
fetch "$LIST" filter_48.txt
tar xzf "$cache/numa-$NUMA.tar.gz" -C "$cache"
tar xzf "$cache/dnsproxy-$DNSPROXY.tar.gz" -C "$cache"

docker image inspect $IMAGE >/dev/null 2>&1 || docker build -q -t $IMAGE - <<'EOF'
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends dnsperf python3 python3-dnspython openssl ca-certificates && rm -rf /var/lib/apt/lists/*
EOF

name=hemux-bench-$$
trap 'docker rm -f $name >/dev/null 2>&1 || true' EXIT INT TERM
docker run --rm --name $name --network none --cpuset-cpus "$SCPUS,$GCPUS" --memory 4g \
    -v "$bin:/in/hemux:ro" -v "$cache/numa:/in/numa:ro" -v "$cache/linux-arm64/dnsproxy:/in/dnsproxy:ro" \
    -v "$cache/filter_48.txt:/in/filter_48.txt:ro" -v "$here:/b" --tmpfs /t:exec \
    -e SCPUS="$SCPUS" -e GCPUS="$GCPUS" -e ROUNDS="$ROUNDS" -e SECS="$SECS" -e PYTHONDONTWRITEBYTECODE=1 \
    $IMAGE python3 /b/bench.py
echo "wrote $here/results.md"
