# Sourced after toolchain.sh.
# gen_assets DIR [WASM]: writes DIR/gen/assets.c, which holds the page gzip-compressed, or nothing without WASM.
# The ids are those of src/dashboard/assets.blood.
gen_assets() {
    mkdir -p "$1/gen"
    {
        printf '#include <stddef.h>\n#include <stdint.h>\n#include <string.h>\n'
        files=
        sizes=
        if [ $# -gt 1 ]; then
            i=0
            total=0
            for f in "$proj/web/index.html" "$proj/web/loader.js" "$2" "$proj/web/style.css" "$proj/web/icon.svg"; do
                gzip -9nc "$f" >"$1/gen/a.gz"
                printf 'static const unsigned char a%s[] = {\n' $i
                od -An -v -tx1 "$1/gen/a.gz" | sed 's/ *\([0-9a-f][0-9a-f]\)/0x\1,/g'
                printf '};\n'
                files="$files{a$i, sizeof a$i},"
                total=$((total + $(wc -c <"$1/gen/a.gz")))
                i=$((i + 1))
            done
            rm "$1/gen/a.gz"
            echo "page: $total bytes compressed" >&2
            [ $total -le 409600 ] || { echo "page: over 400 KB" >&2; exit 1; }
        else
            files='{0, 0}'
        fi
        printf 'static const struct { const unsigned char *p; size_t n; } files[] = {%s};\n' "$files"
        cat <<'EOF'
#define COUNT (sizeof files / sizeof files[0])
int hx_asset_size(uint32_t id) { return id < COUNT ? (int)files[id].n : 0; }
int hx_asset(uint32_t id, uint64_t offset, uint8_t *out, size_t cap) {
    if (id >= COUNT || offset >= files[id].n) return 0;
    size_t n = files[id].n - offset;
    if (n > cap) n = cap;
    memcpy(out, files[id].p + offset, n);
    return (int)n;
}
EOF
    } >"$1/gen/assets.c"
}

# copy_web DIR: the page's package, with the encoder beside its decoder for the tests.
copy_web() {
    mkdir -p "$1"
    cp "$proj/web/"*.blood "$1/"
}
