// Legacy DNP3 secure-authentication bridge (demo).
#include <openssl/evp.h>
#include <openssl/dh.h>

class Dnp3Bridge {
public:
    bool wrapSessionKey(const unsigned char *key, unsigned char *out, int *outLen) {
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), nullptr, masterKey, iv);
        return EVP_EncryptUpdate(ctx, out, outLen, key, 16) == 1;
    }

    DH *legacyGroup() {
        DH *dh = DH_new();
        DH_generate_parameters_ex(dh, 1024, DH_GENERATOR_2, nullptr);
        return dh;
    }

    const EVP_MD *challengeDigest() { return EVP_sha1(); }

private:
    unsigned char masterKey[24] = {0};
    unsigned char iv[8] = {0};
};
