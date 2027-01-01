// TLS client streams over AWS-LC memory BIOs; the caller moves the bytes. Also the DNSSEC signature check and HPKE.
// Every function leaves the error queue empty.
#define _GNU_SOURCE
// Windows: the POSIX names of stat and its types.
#define _CRT_DECLARE_NONSTDC_NAMES 1
#define _CRT_SECURE_NO_WARNINGS
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <openssl/ec_key.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
// wincrypt.h names these as macros.
#undef X509_NAME
#undef X509_EXTENSIONS
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#define secure_getenv getenv
#define MTIME_NS(st) 0
#elif defined(__APPLE__)
#define secure_getenv getenv
#define MTIME_NS(st) (st).st_mtimespec.tv_nsec
#else
#define MTIME_NS(st) (st).st_mtim.tv_nsec
#endif

struct hx {
    SSL *ssl;
    BIO *in, *out; // owned by ssl
};

// The CA bundle file is not loaded into the store (118 certificates are 736 KB of heap): it is read when a chain
// names an issuer the store does not have, and only the certificates with that subject are kept.
struct bundle {
    char *path;
    // The file the names are from; all zero when there was none.
    dev_t dev;
    ino_t ino;
    off_t size;
    time_t changed;
    long changed_ns;
    // Subject hashes of its certificates: a name that is not among them costs no read.
    uint32_t *names;
    size_t count;
};

static void bundle_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int index, long argl, void *argp) {
    (void)parent, (void)ad, (void)index, (void)argl, (void)argp;
    struct bundle *b = ptr;
    if (!b) return;
    OPENSSL_free(b->path);
    OPENSSL_free(b->names);
    OPENSSL_free(b);
}

// Puts the bundle's certificates with this subject into the store, and the issuers of those that are not roots.
// Certificates already in the store stay trusted after the file changed, as with a directory lookup.
static void bundle_load(struct bundle *b, X509_STORE_CTX *ctx, X509_NAME *name, int depth) {
    X509_STORE *store = X509_STORE_CTX_get0_store(ctx);
    X509_OBJECT *have = X509_OBJECT_new();
    STACK_OF(X509) *added = sk_X509_new_null();
    struct stat st;
    int read = 0;
    if (have && added && depth < 4 && X509_STORE_CTX_get_by_subject(ctx, X509_LU_X509, name, have) != 1) {
        uint32_t want = X509_NAME_hash(name);
        if (stat(b->path, &st) != 0) memset(&st, 0, sizeof st);
        if (st.st_dev != b->dev || st.st_ino != b->ino || st.st_size != b->size || st.st_mtime != b->changed ||
            MTIME_NS(st) != b->changed_ns)
            read = 1;
        for (size_t i = 0; i < b->count && !read; i++) read = b->names[i] == want;
    }
    if (read) {
        b->dev = st.st_dev, b->ino = st.st_ino, b->size = st.st_size, b->changed = st.st_mtime, b->changed_ns = MTIME_NS(st);
        b->count = 0;
        BIO *in = BIO_new_file(b->path, "r");
        X509 *x;
        while (in && (x = PEM_read_bio_X509_AUX(in, NULL, NULL, ""))) {
            uint32_t *grown = b->count % 64 ? b->names : OPENSSL_realloc(b->names, (b->count + 64) * sizeof *grown);
            if (grown) {
                b->names = grown;
                b->names[b->count++] = X509_NAME_hash(X509_get_subject_name(x));
                // Every certificate of that subject: the verifier tries each of them.
                if (X509_NAME_cmp(X509_get_subject_name(x), name) == 0 && X509_STORE_add_cert(store, x) == 1 &&
                    X509_NAME_cmp(X509_get_issuer_name(x), name) != 0 && sk_X509_push(added, x))
                    X509_up_ref(x);
            }
            X509_free(x);
            if (!grown) break;
        }
        // Only a file read to its end is remembered.
        if (!in || ERR_GET_REASON(ERR_peek_last_error()) != PEM_R_NO_START_LINE) b->size = -1;
        BIO_free(in);
    }
    for (size_t i = 0; added && i < sk_X509_num(added); i++)
        bundle_load(b, ctx, X509_get_issuer_name(sk_X509_value(added, i)), depth + 1);
    sk_X509_pop_free(added, X509_free);
    X509_OBJECT_free(have);
}

// In place of the library's own verification call: first the issuers this chain names, then that call.
static int verify(X509_STORE_CTX *ctx, void *arg) {
    STACK_OF(X509) *sent = X509_STORE_CTX_get0_untrusted(ctx);
    // The handshake must not see the errors of the reading.
    ERR_set_mark();
    bundle_load(arg, ctx, X509_get_issuer_name(X509_STORE_CTX_get0_cert(ctx)), 0);
    for (size_t i = 0; i < sk_X509_num(sent); i++) bundle_load(arg, ctx, X509_get_issuer_name(sk_X509_value(sent, i)), 0);
    ERR_pop_to_mark();
    return X509_verify_cert(ctx);
}

#if defined(_WIN32)
// The store can limit a root to other uses, such as code signing: whether this one may vouch for servers.
static int for_servers(PCCERT_CONTEXT root) {
    DWORD size = 0;
    if (!CertGetEnhancedKeyUsage(root, 0, NULL, &size)) return 0;
    CERT_ENHKEY_USAGE *use = malloc(size);
    int ok = 0;
    if (use && CertGetEnhancedKeyUsage(root, 0, use, &size)) {
        // An empty list means every use with this error, and no use without it.
        ok = use->cUsageIdentifier == 0 && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
        for (DWORD i = 0; i < use->cUsageIdentifier; i++) ok |= strcmp(use->rgpszUsageIdentifier[i], szOID_PKIX_KP_SERVER_AUTH) == 0;
    }
    free(use);
    return ok;
}

// Windows has no bundle file: without SSL_CERT_FILE the roots come from the system's store. 0 when it gives none.
// shortcut: Windows fetches some roots only when its own programs first need them, so a root can be missing here
// on a new system; point SSL_CERT_FILE to a bundle then.
static int system_roots(SSL_CTX *c) {
    HCERTSTORE sys = CertOpenSystemStoreA(0, "ROOT"), bad = CertOpenSystemStoreA(0, "Disallowed");
    int n = 0;
    for (PCCERT_CONTEXT at = NULL; sys && bad && (at = CertEnumCertificatesInStore(sys, at));) {
        PCCERT_CONTEXT banned = CertFindCertificateInStore(bad, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, at, NULL);
        // Only "not found" clears it, not a lookup that failed.
        int clear = !banned && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND;
        if (banned) CertFreeCertificateContext(banned);
        if (!clear || !for_servers(at)) continue;
        const unsigned char *der = at->pbCertEncoded;
        X509 *x = d2i_X509(NULL, &der, (long)at->cbCertEncoded);
        if (x && X509_STORE_add_cert(SSL_CTX_get_cert_store(c), x) == 1) n++;
        X509_free(x);
    }
    if (sys) CertCloseStore(sys, 0);
    if (bad) CertCloseStore(bad, 0);
    static int said;
    if (n == 0 && !said++) fputs("hemux: the system's store has no CA certificates for servers: set SSL_CERT_FILE to a bundle file\n", stderr);
    return n > 0;
}
#endif

// What SSL_CTX_set_default_verify_paths does, with the reading above in place of the loaded file.
static int bundle_slot = -1;
static int default_paths(SSL_CTX *c) {
    if (bundle_slot < 0) bundle_slot = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, bundle_free);
    const char *file = secure_getenv(X509_get_default_cert_file_env());
    int use_dir = 1;
#if defined(_WIN32)
    // The library's own paths are \etc\ssl on the current drive, where any user may put files: they are never read.
    // No file name means no bundle.
    use_dir = getenv(X509_get_default_cert_dir_env()) != NULL;
    if (!file) {
        if (!system_roots(c)) return 0;
        file = "";
    }
#else
    if (!file) file = X509_get_default_cert_file();
#endif
    X509_LOOKUP *dir = use_dir ? X509_STORE_add_lookup(SSL_CTX_get_cert_store(c), X509_LOOKUP_hash_dir()) : NULL;
    struct bundle *b = OPENSSL_zalloc(sizeof *b);
    if (bundle_slot < 0 || (use_dir && (!dir || X509_LOOKUP_add_dir(dir, NULL, X509_FILETYPE_DEFAULT) != 1)) || !b ||
        !(b->path = OPENSSL_strdup(file)) || SSL_CTX_set_ex_data(c, bundle_slot, b) != 1) {
        bundle_free(NULL, b, NULL, 0, 0, NULL);
        return 0;
    }
    SSL_CTX_set_cert_verify_callback(c, verify, b);
    return 1;
}

// The same for the context of a QUIC connection, which another library made; called for every connection.
// The store that library filled is dropped whole, so nothing in it is ever trusted. 1 or 0.
int hx_lazy_ca(SSL_CTX *c) {
    if (bundle_slot >= 0 && SSL_CTX_get_ex_data(c, bundle_slot)) return 1;
    X509_STORE *empty = X509_STORE_new();
    if (empty) SSL_CTX_set_cert_store(c, empty);
    int ok = empty && default_paths(c);
    ERR_clear_error();
    return ok;
}

SSL_CTX *hx_ctx(void) {
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    if (c) {
        SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
        SSL_CTX_set_mode(c, SSL_MODE_RELEASE_BUFFERS);
        if (SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) != 1 || !default_paths(c)) {
            SSL_CTX_free(c);
            c = NULL;
        }
    }
    ERR_clear_error();
    return c;
}

void hx_free(struct hx *x) {
    if (!x) return;
    SSL_free(x->ssl);
    OPENSSL_free(x);
}

// alpn is the wire form: each protocol with its length in front.
struct hx *hx_new(SSL_CTX *c, const unsigned char *name, size_t n, int is_ip, const unsigned char *alpn, size_t alpn_len) {
    char host[256];
    if (!c || n == 0 || n >= sizeof host || memchr(name, 0, n) || alpn_len > 255) return NULL;
    memcpy(host, name, n);
    host[n] = 0;
    struct hx *x = OPENSSL_zalloc(sizeof *x);
    if (!x) return NULL;
    x->ssl = SSL_new(c);
    x->in = BIO_new(BIO_s_mem());
    x->out = BIO_new(BIO_s_mem());
    if (!x->ssl || !x->in || !x->out) {
        BIO_free(x->in);
        BIO_free(x->out);
        hx_free(x);
        ERR_clear_error();
        return NULL;
    }
    SSL_set_bio(x->ssl, x->in, x->out);
    SSL_set_connect_state(x->ssl);
    int ok = is_ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(x->ssl), host) == 1
                   : SSL_set1_host(x->ssl, host) == 1 && SSL_set_tlsext_host_name(x->ssl, host) == 1;
    if (ok && alpn_len) ok = SSL_set_alpn_protos(x->ssl, alpn, (unsigned)alpn_len) == 0;
    if (!ok) {
        hx_free(x);
        x = NULL;
    }
    ERR_clear_error();
    return x;
}

// 0: needs more bytes from the peer, -1: closed by the peer, -2: failed.
static int outcome(struct hx *x, int r) {
    int e = SSL_get_error(x->ssl, r);
    ERR_clear_error();
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : e == SSL_ERROR_ZERO_RETURN ? -1 : -2;
}

// Bytes from the socket. 0 or -2.
int hx_feed(struct hx *x, const unsigned char *p, size_t n) {
    if (n == 0) return 0;
    if (n > INT_MAX || BIO_write(x->in, p, (int)n) != (int)n) {
        ERR_clear_error();
        return -2;
    }
    return 0;
}

// Bytes for the socket: how many were put in p.
int hx_drain(struct hx *x, unsigned char *p, size_t n) {
    if (n == 0) return 0;
    int r = BIO_read(x->out, p, n > INT_MAX ? INT_MAX : (int)n);
    return r > 0 ? r : 0;
}

// 1: done, else as outcome().
int hx_handshake(struct hx *x) {
    ERR_clear_error();
    int r = SSL_do_handshake(x->ssl);
    return r == 1 ? 1 : outcome(x, r);
}

// Decrypted bytes put in p, else as outcome().
int hx_read(struct hx *x, unsigned char *p, size_t n) {
    if (n == 0) return 0;
    ERR_clear_error();
    int r = SSL_read(x->ssl, p, n > INT_MAX ? INT_MAX : (int)n);
    return r > 0 ? r : outcome(x, r);
}

// n when all of p was taken, else as outcome().
int hx_write(struct hx *x, const unsigned char *p, size_t n) {
    if (n == 0) return 0;
    if (n > INT_MAX) return -2;
    ERR_clear_error();
    int r = SSL_write(x->ssl, p, (int)n);
    return r > 0 ? r : outcome(x, r);
}

// The protocol the server chose: its length, 0 when none or when p is too small.
int hx_alpn(struct hx *x, unsigned char *p, size_t n) {
    const unsigned char *d = NULL;
    unsigned len = 0;
    SSL_get0_alpn_selected(x->ssl, &d, &len);
    if (!d || len > n) return 0;
    memcpy(p, d, len);
    return (int)len;
}

// Why the certificate was refused. 0: it was not, 1: not valid yet, 2: expired, 3: for another name, 4: not trusted.
int hx_reason(struct hx *x) {
    switch (SSL_get_verify_result(x->ssl)) {
    case X509_V_OK:
    // What AWS-LC says while no certificate has been looked at.
    case X509_V_ERR_INVALID_CALL: return 0;
    case X509_V_ERR_CERT_NOT_YET_VALID: return 1;
    case X509_V_ERR_CERT_HAS_EXPIRED: return 2;
    case X509_V_ERR_HOSTNAME_MISMATCH:
    case X509_V_ERR_IP_ADDRESS_MISMATCH: return 3;
    default: return 4;
    }
}

// RFC 3110: the exponent length in one byte, or in two after a zero byte, then exponent and modulus.
static EVP_PKEY *rsa_key(const unsigned char *key, size_t n) {
    if (n < 3) return NULL;
    size_t at = key[0] ? 1 : 3, en = key[0] ? key[0] : (size_t)key[1] << 8 | key[2];
    if (en == 0 || en > 8 || n - at <= en) return NULL;
    size_t mn = n - at - en;
    if (mn < 128 || mn > 512) return NULL;
    BIGNUM *e = BN_bin2bn(key + at, en, NULL), *m = BN_bin2bn(key + at + en, mn, NULL);
    // The plain constructor refuses exponents above 33 bits; the length check above is the limit here.
    RSA *rsa = e && m ? RSA_new_public_key_large_e(m, e) : NULL;
    EVP_PKEY *pk = EVP_PKEY_new();
    BN_free(e);
    BN_free(m);
    if (rsa && pk && EVP_PKEY_assign_RSA(pk, rsa) == 1) return pk;
    RSA_free(rsa);
    EVP_PKEY_free(pk);
    return NULL;
}

// The raw point x||y; *der gets the signature r||s in the form the library reads.
static EVP_PKEY *ec_key(int group, size_t w, const unsigned char *key, size_t n, const unsigned char *sig, size_t sn,
                        unsigned char **der, int *der_len) {
    unsigned char point[1 + 2 * 48];
    if (n != 2 * w || sn != 2 * w) return NULL;
    ECDSA_SIG *s = ECDSA_SIG_new();
    BIGNUM *r = BN_bin2bn(sig, w, NULL), *t = BN_bin2bn(sig + w, w, NULL);
    if (!s || !r || !t || ECDSA_SIG_set0(s, r, t) != 1) {
        BN_free(r);
        BN_free(t);
        ECDSA_SIG_free(s);
        return NULL;
    }
    *der_len = i2d_ECDSA_SIG(s, der);
    ECDSA_SIG_free(s);
    if (*der_len <= 0) return NULL;
    point[0] = 4;
    memcpy(point + 1, key, n);
    EC_KEY *ec = EC_KEY_new_by_curve_name(group);
    const unsigned char *from = point;
    EVP_PKEY *pk = EVP_PKEY_new();
    // A point that is not on the curve is refused here.
    if (ec && pk && o2i_ECPublicKey(&ec, &from, 1 + (long)n) && EVP_PKEY_assign_EC_KEY(pk, ec) == 1) return pk;
    EC_KEY_free(ec);
    EVP_PKEY_free(pk);
    return NULL;
}

// DNSSEC signature check with the key as in DNSKEY and the signature as in RRSIG, for algorithms 8, 13, 14 and 15.
// 1: valid, 0: not valid (also a malformed key or signature), -1: another algorithm.
int hx_verify(int alg, const unsigned char *key, size_t key_len, const unsigned char *data, size_t data_len,
              const unsigned char *sig, size_t sig_len) {
    const EVP_MD *md = alg == 15 ? NULL : alg == 14 ? EVP_sha384() : EVP_sha256();
    unsigned char *der = NULL;
    int der_len = 0, valid = 0;
    EVP_PKEY *pk = NULL;
    if (alg == 8) pk = rsa_key(key, key_len);
    else if (alg == 13) pk = ec_key(NID_X9_62_prime256v1, 32, key, key_len, sig, sig_len, &der, &der_len);
    else if (alg == 14) pk = ec_key(NID_secp384r1, 48, key, key_len, sig, sig_len, &der, &der_len);
    else if (alg == 15) pk = key_len == 32 && sig_len == 64 ? EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, key, 32) : NULL;
    else return -1;
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    if (pk && m && EVP_DigestVerifyInit(m, NULL, md, NULL, pk) == 1)
        valid = EVP_DigestVerify(m, der ? der : sig, der ? (size_t)der_len : sig_len, data, data_len) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(pk);
    OPENSSL_free(der);
    ERR_clear_error();
    return valid;
}

// HPKE (RFC 9180) in base mode with X25519, HKDF-SHA256 and AES-128-GCM: seals pt for the public key pk.
// out gets the encapsulated key (32 bytes) and then the ciphertext, secret the value exported for label.
// The length of what is in out, 0 when it failed.
int hx_hpke_seal(const unsigned char *pk, size_t pk_len, const unsigned char *info, size_t info_len, const unsigned char *aad,
                 size_t aad_len, const unsigned char *pt, size_t pt_len, const unsigned char *label, size_t label_len,
                 unsigned char *secret, size_t secret_len, unsigned char *out, size_t cap) {
    size_t enc = 0, ct = 0;
    int ok = 0;
    if (cap > INT_MAX) return 0;
    EVP_HPKE_CTX *c = EVP_HPKE_CTX_new();
    if (c && EVP_HPKE_CTX_setup_sender(c, out, &enc, cap, EVP_hpke_x25519_hkdf_sha256(), EVP_hpke_hkdf_sha256(),
                                       EVP_hpke_aes_128_gcm(), pk, pk_len, info, info_len) == 1)
        ok = EVP_HPKE_CTX_seal(c, out + enc, &ct, cap - enc, pt, pt_len, aad, aad_len) == 1 &&
             EVP_HPKE_CTX_export(c, secret, secret_len, label, label_len) == 1;
    EVP_HPKE_CTX_free(c);
    ERR_clear_error();
    return ok ? (int)(enc + ct) : 0;
}
