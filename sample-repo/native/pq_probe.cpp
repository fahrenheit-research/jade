// Pilot: post-quantum key encapsulation using liboqs.
#include <oqs/oqs.h>
#include <memory>

bool pq_pilot_ready() {
    OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);
    if (kem == nullptr) {
        return false;
    }
    OQS_KEM_free(kem);
    return true;
}
