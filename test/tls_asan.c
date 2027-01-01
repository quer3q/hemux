// docker run --rm -v "$PWD:/src:ro" -v "$HOME/.cache/hemux/native-aws-lc-5.19.0-2:/usr/local:ro" hemux-builder:awslc sh -c 'cd /tmp && clang -g -O1 -fsanitize=address -Wall -Wextra -c /src/test/tls_asan.c /src/src/net/tls.c && clang -o t tls_asan.o tls.o -L/usr/lib/gcc/aarch64-linux-gnu/14 -lasan -L/usr/local/lib -lssl -lcrypto && ./t'
// The image has the sanitizer runtime of GCC only, so the link step names it.
// Runs src/net/tls.c against a TLS server in the same process, and its signature check and HPKE against keys made here.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <openssl/ec.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

struct hx;
SSL_CTX *hx_ctx(void);
int hx_lazy_ca(SSL_CTX *c);
struct hx *hx_new(SSL_CTX *c, const unsigned char *name, size_t n, int is_ip, const unsigned char *alpn, size_t alpn_len);
int hx_feed(struct hx *x, const unsigned char *p, size_t n);
int hx_drain(struct hx *x, unsigned char *p, size_t n);
int hx_handshake(struct hx *x);
int hx_read(struct hx *x, unsigned char *p, size_t n);
int hx_write(struct hx *x, const unsigned char *p, size_t n);
int hx_alpn(struct hx *x, unsigned char *p, size_t n);
int hx_reason(struct hx *x);
void hx_free(struct hx *x);
int hx_verify(int alg, const unsigned char *key, size_t key_len, const unsigned char *data, size_t data_len,
              const unsigned char *sig, size_t sig_len);
int hx_hpke_seal(const unsigned char *pk, size_t pk_len, const unsigned char *info, size_t info_len, const unsigned char *aad,
                 size_t aad_len, const unsigned char *pt, size_t pt_len, const unsigned char *label, size_t label_len,
                 unsigned char *secret, size_t secret_len, unsigned char *out, size_t cap);

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
// tls.c must never leave an error behind.
#define CLEAN(e) do { e; CHECK(ERR_peek_error() == 0); } while (0)

static const unsigned char ALPN[] = "\x02h2\x08http/1.1";
#define U(s) ((const unsigned char *)(s))

// A new key: EVP_PKEY_EC with a curve, EVP_PKEY_RSA with a size, or EVP_PKEY_ED25519.
static EVP_PKEY *gen(int type, int curve, int bits) {
    EVP_PKEY *pk = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(type, NULL);
    CHECK(c && EVP_PKEY_keygen_init(c) == 1);
    if (curve) CHECK(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, curve) == 1);
    if (bits) CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits) == 1);
    CHECK(EVP_PKEY_keygen(c, &pk) == 1);
    EVP_PKEY_CTX_free(c);
    return pk;
}
#define P256 gen(EVP_PKEY_EC, NID_X9_62_prime256v1, 0)

static EVP_PKEY *ca_key, *ca2_key, *mid_key;
static X509 *ca, *ca2, *mid;

static X509 *make_cert(EVP_PKEY *key, EVP_PKEY *signer, X509 *issuer, const char *cn, const char *san, long from, long to) {
    X509 *c = X509_new();
    CHECK(c);
    X509_set_version(c, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(c), 1 + rand());
    X509_gmtime_adj(X509_getm_notBefore(c), from);
    X509_gmtime_adj(X509_getm_notAfter(c), to);
    X509_set_pubkey(c, key);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(c), "CN", MBSTRING_ASC, U(cn), -1, -1, 0);
    X509_set_issuer_name(c, X509_get_subject_name(issuer ? issuer : c));
    X509V3_CTX v;
    X509V3_set_ctx(&v, issuer ? issuer : c, c, NULL, NULL, 0);
    X509_EXTENSION *e = X509V3_EXT_conf_nid(NULL, &v, san ? NID_subject_alt_name : NID_basic_constraints, san ? san : "critical,CA:TRUE");
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
    // Key identifiers, as real CAs have: two CAs of one name are told apart by them.
    e = X509V3_EXT_conf_nid(NULL, &v, issuer ? NID_authority_key_identifier : NID_subject_key_identifier, issuer ? "keyid" : "hash");
    CHECK(e && X509_add_ext(c, e, -1));
    X509_EXTENSION_free(e);
    CHECK(X509_sign(c, signer, EVP_sha256()));
    return c;
}

static int pick_alpn(SSL *s, const unsigned char **out, unsigned char *out_len, const unsigned char *in, unsigned in_len, void *arg) {
    (void)s, (void)arg;
    return SSL_select_next_proto((unsigned char **)out, out_len, ALPN, sizeof ALPN - 1, in, in_len) == OPENSSL_NPN_NEGOTIATED
               ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

struct pair {
    struct hx *x;
    SSL_CTX *sctx;
    SSL *s;
    BIO *sin, *sout;
};

// A client for `name` and a server whose certificate is for `san`, valid from `from` to `to` seconds from now.
// trusted 0: signed by a key no CA has, 1: by the CA, 2: by the second CA of the same name, 3: by itself,
// 4: by a CA of the bundle that the first CA signed.
static struct pair make_pair(SSL_CTX *ctx, const char *name, int is_ip, const char *san, long from, long to, int trusted) {
    struct pair p = {0};
    EVP_PKEY *key = P256, *rogue = P256;
    X509 *cert = make_cert(key, trusted == 4 ? mid_key : trusted == 3 ? key : trusted == 2 ? ca2_key : trusted ? ca_key : rogue,
                           trusted == 4 ? mid : trusted == 3 ? NULL : trusted == 2 ? ca2 : ca, "server", san, from, to);
    p.sctx = SSL_CTX_new(TLS_server_method());
    CHECK(p.sctx && SSL_CTX_use_certificate(p.sctx, cert) == 1 && SSL_CTX_use_PrivateKey(p.sctx, key) == 1);
    SSL_CTX_set_alpn_select_cb(p.sctx, pick_alpn, NULL);
    p.s = SSL_new(p.sctx);
    p.sin = BIO_new(BIO_s_mem());
    p.sout = BIO_new(BIO_s_mem());
    SSL_set_bio(p.s, p.sin, p.sout);
    SSL_set_accept_state(p.s);
    CLEAN(p.x = hx_new(ctx, U(name), strlen(name), is_ip, ALPN, sizeof ALPN - 1));
    CHECK(p.x);
    X509_free(cert);
    EVP_PKEY_free(key);
    EVP_PKEY_free(rogue);
    return p;
}

static void free_pair(struct pair p) {
    CLEAN(hx_free(p.x));
    SSL_free(p.s);
    SSL_CTX_free(p.sctx);
}

// Moves bytes both ways, to the client in pieces of 7 so that records arrive split.
static void carry(struct pair *p) {
    unsigned char b[4096];
    int n;
    CLEAN(n = hx_drain(p->x, b, sizeof b));
    while (n > 0) {
        BIO_write(p->sin, b, n);
        CLEAN(n = hx_drain(p->x, b, sizeof b));
    }
    while ((n = BIO_read(p->sout, b, 7)) > 0) CLEAN(CHECK(hx_feed(p->x, b, (size_t)n) == 0));
}

static int handshake(struct pair *p) {
    for (int i = 0; i < 20; i++) {
        int r;
        CLEAN(r = hx_handshake(p->x));
        if (r != 0) {
            carry(p);
            return r;
        }
        carry(p);
        SSL_do_handshake(p->s);
        ERR_clear_error();
        carry(p);
    }
    return 0;
}

static void refused(SSL_CTX *ctx, const char *name, int is_ip, const char *san, long from, long to, int trusted, int reason) {
    struct pair p = make_pair(ctx, name, is_ip, san, from, to, trusted);
    CHECK(handshake(&p) == -2);
    CLEAN(CHECK(hx_reason(p.x) == reason));
    free_pair(p);
}

static void write_bundle(const char *path) {
    FILE *f = fopen(path, "w");
    CHECK(f && PEM_write_X509(f, ca) == 1 && PEM_write_X509(f, ca2) == 1 && PEM_write_X509(f, mid) == 1 && fclose(f) == 0);
}

static void accepted(SSL_CTX *ctx, int trusted) {
    struct pair p = make_pair(ctx, "dns.test", 0, "DNS:dns.test", -60, 3600, trusted);
    CHECK(handshake(&p) == 1);
    free_pair(p);
}

static int stored(SSL_CTX *ctx) {
    return (int)sk_X509_OBJECT_num(X509_STORE_get0_objects(SSL_CTX_get_cert_store(ctx)));
}

static void test_tls(void) {
    char path[] = "/tmp/ca.XXXXXX";
    ca_key = P256;
    ca2_key = P256;
    ca = make_cert(ca_key, ca_key, NULL, "test ca", NULL, -60, 3600);
    ca2 = make_cert(ca2_key, ca2_key, NULL, "test ca", NULL, -60, 3600);
    mid_key = P256;
    mid = make_cert(mid_key, ca_key, ca, "test mid", NULL, -60, 3600);
    close(mkstemp(path));
    remove(path);
    setenv("SSL_CERT_FILE", path, 1);
    setenv("SSL_CERT_DIR", "/nowhere", 1);
    SSL_CTX *ctx;
    CLEAN(ctx = hx_ctx());
    CHECK(ctx);

    // No bundle, then one that appears while the context is in use.
    refused(ctx, "dns.test", 0, "DNS:dns.test", -60, 3600, 1, 4);
    write_bundle(path);
    // An unknown issuer keeps nothing.
    refused(ctx, "dns.test", 0, "DNS:dns.test", -60, 3600, 3, 4);
    CHECK(stored(ctx) == 0);
    // Two CAs with one subject: both are kept at the first question, so the other one works without the file.
    accepted(ctx, 2);
    CHECK(stored(ctx) == 2);
    remove(path);
    accepted(ctx, 1);
    write_bundle(path);
    // A bundle certificate that is not a root brings its issuer along: a second context has neither yet.
    SSL_CTX *fresh;
    CLEAN(fresh = hx_ctx());
    accepted(fresh, 4);
    CHECK(stored(fresh) == 3);
    SSL_CTX_free(fresh);

    // A context made elsewhere, as the one for QUIC: what its store held is not trusted, the bundle is.
    SSL_CTX *other = SSL_CTX_new(TLS_client_method());
    CHECK(other && X509_STORE_add_cert(SSL_CTX_get_cert_store(other), ca) == 1);
    SSL_CTX_set_verify(other, SSL_VERIFY_PEER, NULL);
    remove(path);
    CLEAN(CHECK(hx_lazy_ca(other) == 1));
    CHECK(stored(other) == 0);
    refused(other, "dns.test", 0, "DNS:dns.test", -60, 3600, 1, 4);
    write_bundle(path);
    accepted(other, 1);
    // The second call leaves the store alone.
    CLEAN(CHECK(hx_lazy_ca(other) == 1));
    CHECK(stored(other) == 2);
    refused(other, "other.test", 0, "DNS:dns.test", -60, 3600, 1, 3);
    refused(other, "dns.test", 0, "DNS:dns.test", -7200, -3600, 1, 2);
    SSL_CTX_free(other);

    const char *san = "DNS:dns.test,IP:127.0.0.2";
    unsigned char b[4096], big[40000], got[40000];
    struct pair p = make_pair(ctx, "dns.test", 0, san, -60, 3600, 1);
    CHECK(handshake(&p) == 1 && SSL_do_handshake(p.s) == 1);
    CLEAN(CHECK(hx_reason(p.x) == 0));
    CLEAN(CHECK(hx_alpn(p.x, b, sizeof b) == 2 && memcmp(b, "h2", 2) == 0));
    CLEAN(CHECK(hx_alpn(p.x, b, 1) == 0));
    CHECK(SSL_get_negotiated_group(p.s) == NID_X25519MLKEM768);
    CLEAN(CHECK(hx_write(p.x, U("ping"), 4) == 4));
    CLEAN(CHECK(hx_write(p.x, b, 0) == 0 && hx_read(p.x, b, 0) == 0 && hx_feed(p.x, b, 0) == 0 && hx_drain(p.x, b, 0) == 0));
    carry(&p);
    CHECK(SSL_read(p.s, b, sizeof b) == 4 && memcmp(b, "ping", 4) == 0);
    for (size_t i = 0; i < sizeof big; i++) big[i] = (unsigned char)(i * 7);
    CHECK(SSL_write(p.s, big, sizeof big) == sizeof big);
    carry(&p);
    size_t at = 0;
    int n;
    CLEAN(n = hx_read(p.x, got, 1000));
    while (n > 0) {
        at += (size_t)n;
        CLEAN(n = hx_read(p.x, got + at, sizeof got - at));
    }
    CHECK(n == 0 && at == sizeof big && memcmp(big, got, at) == 0);
    SSL_shutdown(p.s);
    carry(&p);
    CLEAN(CHECK(hx_read(p.x, b, sizeof b) == -1));
    free_pair(p);

    p = make_pair(ctx, "127.0.0.2", 1, san, -60, 3600, 1);
    CHECK(handshake(&p) == 1);
    free_pair(p);

    refused(ctx, "other.test", 0, san, -60, 3600, 1, 3);
    refused(ctx, "127.0.0.9", 1, san, -60, 3600, 1, 3);
    refused(ctx, "dns.test", 0, san, 3600, 7200, 1, 1);
    refused(ctx, "dns.test", 0, san, -7200, -3600, 1, 2);
    refused(ctx, "dns.test", 0, san, -60, 3600, 0, 4);

    // A server that does not speak TLS, and a stream that is dropped in mid-handshake.
    p = make_pair(ctx, "dns.test", 0, san, -60, 3600, 1);
    CLEAN(CHECK(hx_handshake(p.x) == 0));
    memset(b, 'x', sizeof b);
    CLEAN(CHECK(hx_feed(p.x, b, sizeof b) == 0));
    CLEAN(CHECK(hx_handshake(p.x) == -2 && hx_reason(p.x) == 0));
    CLEAN(CHECK(hx_read(p.x, b, sizeof b) < 0 && hx_write(p.x, b, 10) < 0));
    free_pair(p);
    p = make_pair(ctx, "dns.test", 0, san, -60, 3600, 1);
    CLEAN(CHECK(hx_handshake(p.x) == 0));
    free_pair(p);

    memset(b, 'a', sizeof b);
    CLEAN(CHECK(!hx_new(ctx, b, 0, 0, ALPN, sizeof ALPN - 1)));
    CLEAN(CHECK(!hx_new(ctx, b, 256, 0, ALPN, sizeof ALPN - 1)));
    CLEAN(CHECK(!hx_new(ctx, U("a\0b"), 3, 0, ALPN, sizeof ALPN - 1)));
    CLEAN(CHECK(!hx_new(ctx, U("dns.test"), 8, 1, ALPN, sizeof ALPN - 1)));
    CLEAN(CHECK(!hx_new(ctx, U("dns.test"), 8, 0, U("\x05h2"), 3)));
    CLEAN(CHECK(!hx_new(ctx, U("dns.test"), 8, 0, b, 256)));
    CLEAN(CHECK(!hx_new(NULL, U("dns.test"), 8, 0, ALPN, sizeof ALPN - 1)));
    struct hx *x;
    CLEAN(x = hx_new(ctx, b, 255, 0, NULL, 0));
    CHECK(x);
    hx_free(x);
    hx_free(NULL);

    SSL_CTX_free(ctx);
    remove(path);

    // A directory with hashed names and no bundle.
    char dir[] = "/tmp/cadir.XXXXXX", hashed[64];
    CHECK(mkdtemp(dir));
    snprintf(hashed, sizeof hashed, "%s/%08x.0", dir, X509_subject_name_hash(ca));
    FILE *f = fopen(hashed, "w");
    CHECK(f && PEM_write_X509(f, ca) == 1 && fclose(f) == 0);
    setenv("SSL_CERT_DIR", dir, 1);
    CLEAN(ctx = hx_ctx());
    CHECK(ctx);
    accepted(ctx, 1);
    SSL_CTX_free(ctx);
    remove(hashed);
    remove(dir);
    X509_free(ca);
    X509_free(ca2);
    X509_free(mid);
    EVP_PKEY_free(mid_key);
    EVP_PKEY_free(ca_key);
    EVP_PKEY_free(ca2_key);
}

// Signs with a new key and checks the DNSKEY and RRSIG forms of key and signature, then damaged ones.
static void verify_one(int alg, EVP_PKEY *pk, const EVP_MD *md, size_t w, int long_exponent_form) {
    unsigned char data[300], sig[600], key[600], raw[600];
    size_t sig_len = sizeof sig, key_len = 0, raw_len = 0;
    for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)i;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    CHECK(pk && m && EVP_DigestSignInit(m, NULL, md, NULL, pk) == 1 && EVP_DigestSign(m, sig, &sig_len, data, sizeof data) == 1);
    EVP_MD_CTX_free(m);
    if (alg == 8) {
        const BIGNUM *n = NULL, *e = NULL;
        RSA_get0_key(EVP_PKEY_get0_RSA(pk), &n, &e, NULL);
        size_t en = (size_t)BN_num_bytes(e);
        if (long_exponent_form) {
            key[0] = 0, key[1] = 0, key[2] = (unsigned char)en;
            key_len = 3;
        } else {
            key[0] = (unsigned char)en;
            key_len = 1;
        }
        key_len += (size_t)BN_bn2bin(e, key + key_len);
        key_len += (size_t)BN_bn2bin(n, key + key_len);
        memcpy(raw, sig, raw_len = sig_len);
    } else if (alg == 15) {
        key_len = sizeof key;
        CHECK(EVP_PKEY_get_raw_public_key(pk, key, &key_len) == 1);
        memcpy(raw, sig, raw_len = sig_len);
    } else {
        unsigned char point[100];
        const EC_KEY *ec = EVP_PKEY_get0_EC_KEY(pk);
        size_t n = EC_POINT_point2oct(EC_KEY_get0_group(ec), EC_KEY_get0_public_key(ec), POINT_CONVERSION_UNCOMPRESSED, point, sizeof point, NULL);
        CHECK(n == 1 + 2 * w);
        memcpy(key, point + 1, key_len = 2 * w);
        const unsigned char *d = sig;
        ECDSA_SIG *s = d2i_ECDSA_SIG(NULL, &d, (long)sig_len);
        CHECK(s && BN_bn2binpad(ECDSA_SIG_get0_r(s), raw, (int)w) > 0 && BN_bn2binpad(ECDSA_SIG_get0_s(s), raw + w, (int)w) > 0);
        ECDSA_SIG_free(s);
        raw_len = 2 * w;
    }
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data, raw, raw_len) == 1));
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data - 1, raw, raw_len) == 0));
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, 0, raw, raw_len) == 0));
    for (size_t cut = 0; cut < key_len; cut += 1 + key_len / 40) CLEAN(CHECK(hx_verify(alg, key, cut, data, sizeof data, raw, raw_len) == 0));
    for (size_t cut = 0; cut < raw_len; cut += 1 + raw_len / 40) CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data, raw, cut) == 0));
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data, raw, raw_len + 1) == 0));
    raw[raw_len - 1] ^= 1;
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data, raw, raw_len) == 0));
    raw[raw_len - 1] ^= 1;
    key[key_len - 1] ^= 1;
    CLEAN(CHECK(hx_verify(alg, key, key_len, data, sizeof data, raw, raw_len) == 0));
    memset(key, 0xff, sizeof key);
    for (size_t n = 0; n <= sizeof key; n += 29) CLEAN(CHECK(hx_verify(alg, key, n, data, sizeof data, raw, raw_len) == 0));
    memset(key, 0, sizeof key);
    for (size_t n = 0; n <= sizeof key; n += 29) CLEAN(CHECK(hx_verify(alg, key, n, data, sizeof data, raw, raw_len) == 0));
    EVP_PKEY_free(pk);
}

// What hx_hpke_seal makes must open with the library's receiver side and export the same secret.
static void test_hpke(void) {
    unsigned char pk[64], pt[100], out[32 + sizeof pt + 16], back[sizeof pt], secret[16], theirs[16];
    size_t pk_len = 0, back_len = 0;
    EVP_HPKE_KEY *key = EVP_HPKE_KEY_new();
    int n = 0;
    memset(pt, 7, sizeof pt);
    CHECK(key && EVP_HPKE_KEY_generate(key, EVP_hpke_x25519_hkdf_sha256()) == 1);
    CHECK(EVP_HPKE_KEY_public_key(key, pk, &pk_len, sizeof pk) == 1 && pk_len == 32);
#define SEAL(pk_len, pt_len, cap) hx_hpke_seal(pk, pk_len, U("info"), 4, U("aad"), 3, pt, pt_len, U("label"), 5, secret, sizeof secret, out, cap)
    CLEAN(n = SEAL(32, sizeof pt, sizeof out));
    CHECK(n == sizeof out);
    EVP_HPKE_CTX *c = EVP_HPKE_CTX_new();
    CHECK(c && EVP_HPKE_CTX_setup_recipient(c, key, EVP_hpke_hkdf_sha256(), EVP_hpke_aes_128_gcm(), out, 32, U("info"), 4) == 1);
    CHECK(EVP_HPKE_CTX_open(c, back, &back_len, sizeof back, out + 32, sizeof out - 32, U("aad"), 3) == 1);
    CHECK(back_len == sizeof pt && memcmp(back, pt, sizeof pt) == 0);
    CHECK(EVP_HPKE_CTX_export(c, theirs, sizeof theirs, U("label"), 5) == 1 && memcmp(secret, theirs, sizeof secret) == 0);
    EVP_HPKE_CTX_free(c);
    EVP_HPKE_KEY_free(key);
    CLEAN(CHECK(SEAL(32, 0, sizeof out) == 48));
    // No room for the result, and keys of every wrong length.
    CLEAN(CHECK(SEAL(32, sizeof pt, sizeof out - 1) == 0));
    for (size_t cap = 0; cap < 48; cap++) CLEAN(CHECK(SEAL(32, 0, cap) == 0));
    for (size_t len = 0; len <= sizeof pk; len++)
        if (len != 32) CLEAN(CHECK(SEAL(len, sizeof pt, sizeof out) == 0));
    // The key of all zeros has no shared secret.
    memset(pk, 0, sizeof pk);
    CLEAN(CHECK(SEAL(32, sizeof pt, sizeof out) == 0));
    CHECK(ERR_peek_error() == 0);
}

int main(void) {
    test_tls();
    test_hpke();
    verify_one(8, gen(EVP_PKEY_RSA, 0, 2048), EVP_sha256(), 0, 0);
    verify_one(8, gen(EVP_PKEY_RSA, 0, 1024), EVP_sha256(), 0, 1);
    // A public exponent of 40 bits (0x8000000001), as a DNSKEY may have: key and signature made with OpenSSL 3.5.
    static const unsigned char large_e[] = "\x05\x80\x00\x00\x00\x01"
        "\xad\xc0\xce\xff\xba\xed\xc8\xcd\xa0\xeb\xab\xf2\x47\x67\xe9\x5e\x59\xa2\x54\x4a\x27\x52\xd7\x4b"
        "\x1f\x4c\xa9\xdf\x01\xe4\x0d\xc5\x20\x77\x86\xda\xf3\xb8\xfb\xc9\x1b\x84\xa3\x5b\xbe\x7e\xbf\xd3"
        "\xa3\x6c\x23\x5c\x36\xad\x46\x0a\x46\x41\x8c\x90\xb9\xd3\x09\xf2\xea\x25\xd8\x35\x6b\x0d\x12\xbb"
        "\x6a\xbd\x4d\x20\x3f\xb2\x8a\xbc\x6c\xca\x05\x92\x35\x3d\x6c\x63\x17\x2a\xb4\x1d\xfb\x70\xb6\x07"
        "\xc6\x26\x82\x49\xed\x87\x05\x8a\xf9\xc6\xbc\xb7\x53\x9e\xdb\x06\xe5\xad\xc5\x5a\x52\x4e\xa9\xed"
        "\x01\xea\x5c\x1f\xb9\x40\xa8\x09";
    static const unsigned char large_e_sig[] =
        "\x68\xdd\x27\x45\x51\xbb\x08\xce\x26\x94\x0d\xe8\x6d\x45\x2b\xe0\x67\xe9\x91\x3b\xdb\xcf\x10\xe2"
        "\xe0\xdb\x32\x5f\xd0\xdb\x6b\x34\x09\x84\x6a\xb8\x98\xf3\xf9\x5f\x4b\x23\xea\x8f\x83\x63\xa4\xcd"
        "\x56\xd7\x48\x88\x20\xa0\xa5\x88\xe0\xe9\x66\x77\x90\xfc\xb7\x21\x15\x6a\xeb\x1e\x77\x08\xf3\xf4"
        "\x37\x45\xce\xc7\xdd\x71\xd8\xf8\xab\x43\xe0\x99\x0c\xb8\xcc\x81\xee\xfe\xaf\xf2\xbd\xbc\xc2\x83"
        "\x6c\x82\xe6\xa7\x19\xa3\xdd\x11\x3e\x7f\x77\x0b\x8a\x0d\x34\x54\xb5\xb8\xd8\xa3\xf7\x61\x7f\x22"
        "\xb1\x2f\xef\xf8\x7e\x80\x56\x8b";
    CLEAN(CHECK(hx_verify(8, large_e, sizeof large_e - 1, U("large exponent"), 14, large_e_sig, sizeof large_e_sig - 1) == 1));
    CLEAN(CHECK(hx_verify(8, large_e, sizeof large_e - 1, U("large exponenT"), 14, large_e_sig, sizeof large_e_sig - 1) == 0));
    verify_one(8, gen(EVP_PKEY_RSA, 0, 4096), EVP_sha256(), 0, 0);
    verify_one(13, P256, EVP_sha256(), 32, 0);
    verify_one(14, gen(EVP_PKEY_EC, NID_secp384r1, 0), EVP_sha384(), 48, 0);
    verify_one(15, gen(EVP_PKEY_ED25519, 0, 0), NULL, 0, 0);
    CLEAN(CHECK(hx_verify(5, U("k"), 1, U("d"), 1, U("s"), 1) == -1));
    CHECK(ERR_peek_error() == 0);
    puts("ok");
    return 0;
}
