/* Bridge between the card terminal firmware and the HSM. */
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/dh.h>

RSA *terminal_key(void) {
    RSA *rsa = RSA_new();
    BIGNUM *e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, 1024, e, NULL);
    return rsa;
}

const EVP_MD *terminal_digest(void) {
    return EVP_sha1();
}

EC_KEY *pairing_key(void) {
    return EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
}

DH *session_dh(void) {
    DH *dh = DH_new();
    DH_generate_parameters_ex(dh, 1024, DH_GENERATOR_2, NULL);
    return dh;
}

const EVP_CIPHER *pin_block_cipher(void) {
    return EVP_des_ede3_cbc();
}
