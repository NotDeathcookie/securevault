// Shared helpers for the fuzz harnesses. Each harness defines LLVMFuzzerTestOneInput; with Clang
// it links against libFuzzer, otherwise against fuzz_driver.cpp (a small mutation loop).
#pragma once
#include "vault.hpp"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <random>
#include <string>
#include <vector>

namespace fuzz {

using Bytes = std::vector<uint8_t>;
namespace fs = std::filesystem;

// A private scratch folder, created once per process and removed at exit.
inline const fs::path& Scratch() {
    static fs::path dir = [] {
        std::random_device rd;
        fs::path p = fs::temp_directory_path() / ("svfuzz_" + std::to_string(rd()) + std::to_string(rd()));
        fs::create_directories(p);
        return p;
    }();
    static struct Cleaner { ~Cleaner() { std::error_code ec; fs::remove_all(dir_(), ec); } static fs::path dir_() { return Scratch(); } } c;
    return dir;
}

inline void WriteAll(const fs::path& p, const uint8_t* d, size_t n) {
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(d), (std::streamsize)n);
}
inline Bytes ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

// Turns fuzz input into edits of a valid file: groups of 4 bytes = (op, a, b, c).
//   op%4==0: set byte at offset (a<<8|b) to c      op%4==1: cut the file to (a<<8|b) bytes
//   op%4==2: append byte c                         op%4==3: flip bit (c%8) of the byte at offset (a<<8|b)
inline Bytes ApplyEdits(Bytes base, const uint8_t* d, size_t n) {
    for (size_t i = 0; i + 4 <= n; i += 4) {
        size_t off = ((size_t)d[i + 1] << 8) | d[i + 2];
        switch (d[i] % 4) {
            case 0: if (off < base.size()) base[off] = d[i + 3]; break;
            case 1: if (off < base.size()) base.resize(off); break;
            case 2: base.push_back(d[i + 3]); break;
            case 3: if (off < base.size()) base[off] ^= (uint8_t)(1u << (d[i + 3] % 8)); break;
        }
    }
    return base;
}

inline uint32_t BE32(const uint8_t* p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }

// A v3 file lets its key slots ask for expensive Argon2 settings. Real files never do, and the
// engine caps them, but a fuzzer should not spend its time (or memory) on 1 GiB derivations.
// Returns true if every slot of this file asks for something cheap.
inline bool SlotsAreCheap(const Bytes& f) {
    const size_t s0 = 26, slot = 86;
    if (f.size() < s0 + 4 * slot) return false;
    for (int i = 0; i < 4; i++) {
        const uint8_t* p = f.data() + s0 + i * slot;
        if (p[0] != 1) continue;  // only slots marked Argon2id are ever derived; unused ones hold filler
        if (BE32(p + 1) > 8192 || BE32(p + 5) > 4) return false;
    }
    return true;
}

}  // namespace fuzz
