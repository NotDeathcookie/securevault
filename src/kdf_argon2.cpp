// Argon2id key derivation (shared by all platforms) and secure memory wiping.
#include "vault_crypto.hpp"

#include "argon2.h"

#include <stdexcept>
#include <string>

namespace vault {

bool ValidArgon2Params(const Argon2Params& p) {
    return p.memory_kib >= kArgonMinMemoryKib && p.memory_kib <= kArgonMaxMemoryKib &&
           p.iterations >= 1 && p.iterations <= kArgonMaxIterations &&
           p.lanes >= 1 && p.lanes <= kArgonMaxLanes &&
           p.memory_kib >= 8u * p.lanes;  // Argon2 needs at least 8 KiB per lane
}

std::array<uint8_t, kKeyLen> DeriveKeyArgon2id(const std::vector<uint8_t>& secret, const uint8_t* salt,
                                               size_t salt_len, const Argon2Params& params) {
    if (!ValidArgon2Params(params)) throw std::runtime_error("Invalid Argon2 settings.");
    std::array<uint8_t, kKeyLen> key{};
    int rc = argon2id_hash_raw(params.iterations, params.memory_kib, params.lanes,
                               secret.data(), secret.size(), salt, salt_len, key.data(), key.size());
    if (rc != ARGON2_OK) {
        SecureZero(key.data(), key.size());
        if (rc == ARGON2_MEMORY_ALLOCATION_ERROR)
            throw std::runtime_error("Not enough memory for key derivation (" +
                                     std::to_string(params.memory_kib / 1024) + " MiB needed).");
        throw std::runtime_error(std::string("Key derivation failed: ") + argon2_error_message(rc));
    }
    return key;
}

void SecureZero(void* p, size_t n) {
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

}  // namespace vault
