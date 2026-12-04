/* Firmware image verification (demo). */
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/sha.h>
#include "mbedtls/ecdsa.h"

int verify_image(const unsigned char *img, size_t len, const unsigned char *sig, size_t sig_len) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    unsigned char digest[20];
    SHA_CTX ctx;
    SHA1_Init(&ctx);
    SHA1_Update(&ctx, img, len);
    SHA1_Final(digest, &ctx);
    /* mbedtls_ecdsa_read_signature with MBEDTLS_ECP_DP_SECP256R1 on the device build */
    return ECDSA_verify(0, digest, sizeof digest, sig, (int)sig_len, key);
}
