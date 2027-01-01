#!/bin/sh
# usage: scripts/build.sh OUTPUT [arm64|amd64]
# Static Linux musl build in Docker, for the host's architecture unless one is named.
# With HEMUX_NATIVE=1 on macOS or Windows: a build for that system, made on the machine itself.
arch=${2:-}
case $#:$arch in
    1: | 2:arm64 | 2:amd64) ;;
    *) echo "usage: $0 OUTPUT [arm64|amd64]" >&2; exit 2 ;;
esac
. "$(dirname "$0")/toolchain.sh"
. "$(dirname "$0")/assets.sh"
mkdir -p "$(dirname "$1")"
out=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
work=$(mktemp -d "$cache/build.XXXXXX")
trap 'rm -rf "$work"' EXIT
copy_sources "$work"
copy_web "$work/web"
in_builder "$work/web" "${HEMUX_STORE:-db-build}-web" 'blood build --target wasm32-unknown-unknown --emit cdylib --lto full -o app.wasm && llvm-strip app.wasm'
gen_assets "$work" "$work/web/app.wasm"
# arm64: Blood's default CPU (armv8.2-a+dotprod+lse) traps on Cortex-A53 and A72, so plain ARMv8.0. amd64: the default
# needs AVX2, which small x86 routers lack.
case $os-$arch in
    linux-arm64) target=aarch64-unknown-linux-musl cpu="BLOOD_CPU=generic" ;;
    linux-amd64) target=x86_64-unknown-linux-musl cpu="BLOOD_CPU=x86-64-v2" ;;
    macos-arm64) target=macos-arm64 ;;
    macos-amd64) target=macos-x64 cpu="BLOOD_CPU=x86-64-v2" ;;
    windows-amd64) target=windows-x64 cpu="BLOOD_CPU=x86-64-v2" exe=.exe ;;
esac
# Blood strips what it links; llvm-strip finds more in an ELF file, and would break the signature of a macOS one.
[ $os != linux ] || strip="&& llvm-strip hemux"
in_builder "$work" "${HEMUX_STORE:-db-build}" "${cpu:-} blood build --target $target --opt 2 -o hemux ${strip:-}"
cp "$work/hemux${exe:-}" "$out"
ls -l "$out"
