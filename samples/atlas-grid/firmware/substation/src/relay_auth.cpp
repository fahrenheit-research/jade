// Protection relay command signing (demo).
#include <openssl/evp.h>

EVP_PKEY_CTX *relaySigner() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
}

EVP_PKEY_CTX *relayKeyAgreement() {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
}
