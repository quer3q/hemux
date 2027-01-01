# Sourced by toolchain.sh for HEMUX_NATIVE=1: the libraries and in_builder for macOS and Windows, without Docker.
# Needs clang and cmake in PATH. Windows: also wasm-ld and llvm-strip there, and Visual Studio's C++ build tools.
# macOS: Apple's clang cannot build WebAssembly, so HEMUX_LLVM names a folder with another clang, wasm-ld and llvm-strip,
# such as Homebrew's /opt/homebrew/opt/llvm@18/bin. Only the page is built with it.
prefix=$cache/$os-$arch-$libver
# PATH takes no C:/ paths.
bin=$cache
[ $os != windows ] || bin=$(cygpath "$cache")
export PATH="$bin/$blood:$bin/$blood/bin:$bin/nasm-2.16.03:$PATH" BLOOD_TOOLCHAIN=local BLOOD_PKG_CACHE="$cache/pkgs"
case $os-$arch in
    macos-arm64) ;;
    macos-amd64) export cmake_args="-DCMAKE_OSX_ARCHITECTURES=x86_64" ;;
    windows-amd64)
        # AWS-LC's assembly for Windows is written for NASM.
        fetch https://www.nasm.us/pub/nasm/releasebuilds/2.16.03/win64/nasm-2.16.03-win64.zip \
            3ee4782247bcb874378d02f7eab4e294a84d3d15f3f6ee2de2f47a46aa7226e6
        [ -d "$cache/nasm-2.16.03" ] || unzip "$cache/nasm-2.16.03-win64.zip" "$cache"
        export flags= ssl_libs="$prefix/lib/ssl.lib;$prefix/lib/crypto.lib"
        ;;
    *) echo "no build for $os $arch" >&2; exit 1 ;;
esac
if [ ! -f "$prefix/.done" ]; then
    rm -rf "$prefix"
    mkdir -p "$prefix"
    prefix=$prefix sh -eu "$libs/libs.sh"
    touch "$prefix/.done"
fi
if [ $os = macos ]; then
    # Blood's quic package takes ngtcp2 and the TLS library from Homebrew or /usr/local, and Blood refuses headers
    # from anywhere else. Homebrew's are others, so the compiler does not get to see those folders, and the
    # libraries built here are copied into /usr/local, for the CPU of this build.
    if [ -e /usr/local/include/openssl ] && [ ! -e /usr/local/include/openssl/.hemux ]; then
        echo "/usr/local/include/openssl is not from here: move it away for the build" >&2
        exit 1
    fi
    [ -w /usr/local/include ] && [ -w /usr/local/lib ] || sudo=sudo
    ${sudo:-} mkdir -p /usr/local/include /usr/local/lib
    ${sudo:-} cp -R "$prefix/include/openssl" "$prefix/include/ngtcp2" /usr/local/include/
    ${sudo:-} touch /usr/local/include/openssl/.hemux
    ${sudo:-} cp "$prefix"/lib/*.a /usr/local/lib/
    cat >"$cache/cc" <<'EOF'
#!/bin/sh
for a do
    shift
    case $a in
        -I/opt/homebrew/* | -L/opt/homebrew/* | -Wl,-rpath,/opt/homebrew/*) ;;
        *) set -- "$@" "$a" ;;
    esac
done
exec clang "$@"
EOF
    chmod +x "$cache/cc"
    export BLOOD_CC="$cache/cc"
fi

# in_builder DIR STORE COMMAND: as in toolchain.sh, but STORE is not used.
# shortcut: the store is made anew each time, because DIR is a new folder each time; keep both when builds get slow.
in_builder() {
    (
        store=$(mktemp -d "$cache/store.XXXXXX")
        trap 'rm -rf "$store"' EXIT
        cd "$1"
        export BLOOD_DB="$store"
        case $os:$3 in
            macos:*wasm32*) export PATH="$HEMUX_LLVM:$PATH" BLOOD_CC="$HEMUX_LLVM/clang" BLOOD_WASM_LD="$HEMUX_LLVM/wasm-ld" ;;
        esac
        if [ $os = windows ] && grep -qs '"quic"' package.lock; then
            # Blood's quic package builds its C part for Linux and macOS only: package.blood names this copy.
            blood pkg fetch
            mkdir -p gen
            cp -R "$prefix/include" "$prefix/lib" gen/
            cp "$BLOOD_PKG_CACHE/$(sed -n '/name: "quic"/,/hash:/s/.*blake3:\([0-9a-f]*\).*/\1/p' package.lock)/quic_shim.c" gen/
        fi
        sh -euc "$3"
    )
}
