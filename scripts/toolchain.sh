# Sourced by the other scripts: sets proj, cache and blood, and prepares the Docker build environment.
# arch (arm64 or amd64) picks the musl sysroot of the target; unset, it is the host's.
# HEMUX_NATIVE=1 on macOS or Windows (in Git's shell) builds for that system on the machine itself, without Docker.
set -eu
proj=$(cd "$(dirname "$0")/.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/hemux
os=linux
[ -z "${HEMUX_NATIVE:-}" ] || case $(uname -s) in
    Darwin) os=macos ;;
    # Programs that are not part of the shell want C:/ paths.
    MINGW* | MSYS*) os=windows cache=$(cygpath -m "$cache") ;;
esac
pack=tar.gz
case $os:$(uname -m) in
    linux:arm64 | linux:aarch64) host=arm64 blood=blood-0.0.30-linux-arm64 blood_sum=db755c912a1de54152ba1cb7bebcc0cf7266356416df4f29e650df3bae96a387 ;;
    linux:x86_64) host=amd64 blood=blood-0.0.30-linux-x86_64 blood_sum=634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab ;;
    # Blood has no compiler for Intel Macs: their build is made on an arm64 one.
    macos:arm64) host=arm64 blood=blood-0.0.30-macos-arm64 blood_sum=302e8fa1c7cdf15822870f8c4577eb7fd1f4796f06beedba6f545f2ac55007ed ;;
    windows:x86_64) host=amd64 blood=blood-0.0.30-windows-x86_64 pack=zip blood_sum=cd2afe5aeeb4a63d72cf7800b27bb349a99b069ddbae7592852778dbf9fddbec ;;
    *) echo "unsupported host: $(uname -sm)" >&2; exit 1 ;;
esac
arch=${arch:-$host}
ngtcp2=ngtcp2-1.27.1
awslc=aws-lc-5.19.0
# Goes into the names of the cached libraries: raise it when scripts/ngtcp2_ossl.c or their build changes.
rev=2
libver=$awslc-$ngtcp2-$rev
image=hemux-builder:awslc
mkdir -p "$cache"

# Downloads happen on the host: containers here often cannot reach github.com.
fetch() { # url sha256 [file name]
    f=$cache/${3:-${1##*/}}
    [ -f "$f" ] || { curl -fsSL -o "$f.tmp" "$1" && mv "$f.tmp" "$f"; }
    # Git's shell on Windows has no shasum, macOS before 15 no sha256sum.
    echo "$2  $f" | if command -v sha256sum >/dev/null; then sha256sum -c -; else shasum -a 256 -c -; fi >/dev/null
}
# unzip FILE DIR: Git's shell on Windows has no unzip, and its tar reads no zip files; the system's tar does.
unzip() { "$(cygpath "$SYSTEMROOT")/System32/tar.exe" -xf "$1" -C "$2"; }
fetch https://github.com/anomalyco/blood/releases/download/v0.0.30/$blood.$pack \
    $blood_sum
fetch https://github.com/ngtcp2/ngtcp2/releases/download/v1.27.1/$ngtcp2.tar.xz \
    efca0b48921a3228f09d902680779654e3b0f96d8bd171f3d38107936d6067b4
if [ ! -d "$cache/$blood" ]; then
    mkdir -p "$cache/$blood.tmp"
    if [ $pack = zip ]; then unzip "$cache/$blood.zip" "$cache/$blood.tmp"; else tar xzf "$cache/$blood.tar.gz" -C "$cache/$blood.tmp"; fi
    mv "$cache/$blood.tmp" "$cache/$blood"
fi
fetch https://github.com/aws/aws-lc/archive/refs/tags/v${awslc#aws-lc-}.tar.gz \
    c11806b5b53c781916d31e1e966ba68ee76d5c3ec30e0b11fab25702736a2929 $awslc.tar.gz

# libs.sh builds AWS-LC and ngtcp2 into $prefix, for the sysroot and for the image. ngtcp2's BoringSSL backend gets
# the functions of scripts/ngtcp2_ossl.c and the name of the OpenSSL one, which is what Blood's quic package links.
# CPU jitter entropy is off as in Blood's own AWS-LC archives: the kernel's generator is the only source.
libs=$cache/libs-$libver
mkdir -p "$libs"
ln -f "$cache/$awslc.tar.gz" "$cache/$ngtcp2.tar.xz" "$libs/"
cp "$proj/scripts/ngtcp2_ossl.c" "$libs/"
cat >"$libs/libs.sh" <<EOF
t=\$(mktemp -d /tmp/hemux.XXXXXX)
trap 'rm -rf "\$t"' EXIT
quiet() { "\$@" >"\$t/log" 2>&1 || { tail -30 "\$t/log" >&2; exit 1; }; }
cd "\$(dirname "\$0")"
tar xzf $awslc.tar.gz -C "\$t" --exclude="*/third_party/wycheproof*" --exclude="*/third_party/vectors*"
tar xJf $ngtcp2.tar.xz -C "\$t"
cat ngtcp2_ossl.c >>"\$t/$ngtcp2/crypto/boringssl/boringssl.c"
# flags, cmake_args and ssl_libs are set by the build for Windows or for another CPU.
flags="\${flags--ffunction-sections -fdata-sections -fno-asynchronous-unwind-tables}"
ssl_libs="\${ssl_libs:-\$prefix/lib/libssl.a;\$prefix/lib/libcrypto.a}"
quiet cmake -S "\$t/$awslc" -B "\$t/a" -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS="\$flags" -DCMAKE_CXX_FLAGS="\$flags" \\
    -DCMAKE_INSTALL_PREFIX="\$prefix" -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF \\
    -DDISABLE_GO=ON -DDISABLE_PERL=ON -DDISABLE_CPU_JITTER_ENTROPY=ON -DENABLE_SOURCE_MODIFICATION=OFF \${cmake_args:-}
quiet cmake --build "\$t/a" -j8 --config MinSizeRel
quiet cmake --install "\$t/a" --config MinSizeRel
quiet cmake -S "\$t/$ngtcp2" -B "\$t/b" -DCMAKE_BUILD_TYPE=MinSizeRel -DCMAKE_C_FLAGS="\$flags" \\
    -DCMAKE_INSTALL_PREFIX="\$prefix" -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_LIB_ONLY=ON -DENABLE_SHARED_LIB=OFF -DENABLE_STATIC_LIB=ON \\
    -DENABLE_OPENSSL=OFF -DENABLE_BORINGSSL=ON -DBORINGSSL_INCLUDE_DIR="\$prefix/include" \\
    -DBORINGSSL_LIBRARIES="\$ssl_libs" \${cmake_args:-}
quiet cmake --build "\$t/b" -j8 --config MinSizeRel
quiet cmake --install "\$t/b" --config MinSizeRel
cp "\$t/$ngtcp2/crypto/includes/ngtcp2/ngtcp2_crypto_ossl.h" "\$prefix/include/ngtcp2/"
for f in "\$prefix"/lib/*ngtcp2_crypto_boringssl.*; do mv "\$f" "\$(echo "\$f" | sed 's/boringssl\\./ossl./')"; done
EOF

# copy_sources DIR: the project directory itself is never written to.
copy_sources() {
    cp -R "$proj/src" "$proj/package.blood" "$proj/package.lock" "$proj/hemux.example.toml" "$1/"
}

if [ $os != linux ]; then
    . "$proj/scripts/native.sh"
    return 0
fi

# Sysroot: Alpine's musl and libgcc, AWS-LC and ngtcp2. The other architecture's is built under emulation, once.
# shortcut: the cached sysroot and builder image are never refreshed; delete both after a version bump.
sysroot=sysroot-$libver
[ "$arch" = arm64 ] || sysroot=$sysroot-$arch
if [ ! -f "$cache/$sysroot/.done" ]; then
    rm -rf "$cache/$sysroot"
    mkdir -p "$cache/$sysroot"
    docker run --rm --platform linux/$arch -v "$cache:/c" alpine:3.24 sh -euc '
        apk add -q gcc g++ musl-dev linux-headers cmake make xz
        prefix=/usr sh -eu /c/'${libs##*/}'/libs.sh
        s=/c/'$sysroot'/usr
        mkdir -p $s/lib
        cp -r /usr/include $s/include
        gcc=$(dirname "$(gcc -print-libgcc-file-name)")
        cp /usr/lib/*crt*.o /usr/lib/lib*.a $gcc/crt*.o $gcc/libgcc*.a $s/lib/
        test -f $s/lib/libngtcp2_crypto_ossl.a
        touch /c/'$sysroot'/.done
    '
    # An emulated run leaves the local alpine tag on the other architecture; later image builds would pick it up.
    [ "$arch" = "$host" ] || docker pull -q --platform linux/$host alpine:3.24 >/dev/null
fi

# The image has the compilers only. A glibc build of both libraries, so that tests link natively, is kept in the
# cache and mounted as /usr/local.
docker image inspect $image >/dev/null 2>&1 || docker build -q --platform linux/$host -t $image - <<EOF
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends clang lld llvm git ca-certificates cmake make xz-utils && rm -rf /var/lib/apt/lists/*
EOF
native=native-$libver
if [ ! -f "$cache/$native/.done" ]; then
    rm -rf "$cache/$native"
    mkdir -p "$cache/$native"
    docker run --rm -v "$cache:/c" --tmpfs /tmp:exec -e CC=clang -e CXX=clang++ -e prefix=/c/$native $image \
        sh -euc 'sh -eu /c/'${libs##*/}'/libs.sh && touch $prefix/.done'
fi

# in_builder DIR STORE COMMAND: runs COMMAND with DIR as /src. A Blood store belongs to one tree, so name one for each.
in_builder() {
    docker run --rm -v "$cache:/c" -v "$cache/$native:/usr/local:ro" -v "$1:/src" -w /src \
        -e PATH=/c/$blood:/usr/bin:/bin -e BLOOD_TOOLCHAIN=local -e BLOOD_DB=/c/$2 -e XDG_CACHE_HOME=/c/xdg \
        -e BLOOD_MUSL_SYSROOT=/c/$sysroot $image sh -euc "
            # Made here and not on the host: Blood refuses a store of another user, and the container is root.
            mkdir -p /c/$2
            # libnoeh.a is a linker script that drops the unwind tables (200 KB): nothing here unwinds.
            for d in /c/$sysroot/usr/lib /c/$native/lib; do
                [ -f \$d/libnoeh.a ] || echo 'SECTIONS { /DISCARD/ : { *(.eh_frame .eh_frame_hdr) } } INSERT AFTER .rodata;' >\$d/libnoeh.a
            done
            $3"
}

