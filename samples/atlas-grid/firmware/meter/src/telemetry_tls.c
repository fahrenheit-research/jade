/* Telemetry uplink (demo). */
#include <openssl/ssl.h>

SSL_CTX *telemetry_ctx(void) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
    SSL_CTX_set1_groups_list(ctx, "P-256:X25519");
    return ctx;
}
