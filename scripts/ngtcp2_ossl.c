// Appended by toolchain.sh to ngtcp2's crypto/boringssl/boringssl.c, which then becomes libngtcp2_crypto_ossl.a:
// Blood's quic package is written for ngtcp2's OpenSSL backend, and these are the five functions it calls,
// answered by the BoringSSL backend over AWS-LC. That backend's native handle is the SSL itself.
#include <ngtcp2/ngtcp2_crypto_ossl.h>

int ngtcp2_crypto_ossl_init(void) { return 0; }

int ngtcp2_crypto_ossl_ctx_new(ngtcp2_crypto_ossl_ctx **pctx, SSL *ssl) {
  *pctx = (ngtcp2_crypto_ossl_ctx *)ssl;
  return 0;
}

// The caller frees the SSL itself.
void ngtcp2_crypto_ossl_ctx_del(ngtcp2_crypto_ossl_ctx *ctx) { (void)ctx; }

// CA certificates are read when a chain needs them: hx_lazy_ca is in src/net/tls.c, and a link without it fails.
int hx_lazy_ca(SSL_CTX *c);

int ngtcp2_crypto_ossl_configure_client_session(SSL *ssl) {
  return hx_lazy_ca(SSL_get_SSL_CTX(ssl)) == 1 && SSL_set_quic_method(ssl, &quic_method) == 1 ? 0 : -1;
}

int ngtcp2_crypto_ossl_configure_server_session(SSL *ssl) { return SSL_set_quic_method(ssl, &quic_method) == 1 ? 0 : -1; }
