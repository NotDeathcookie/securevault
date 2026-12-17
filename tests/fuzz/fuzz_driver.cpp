// A small stand-in for libFuzzer, used where libFuzzer is not available (GCC, MSVC, quick local runs).
// Runs every seed file, then mutates the seeds for a fixed number of rounds with a fixed random seed,
// so a failure is reproducible. Usage: driver [rounds] [random-seed] [corpus-dir-or-file ...]
// Exit code 0 if nothing crashed. Build with the sanitizers to make crashes visible.
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size);

using Bytes = std::vector<uint8_t>;

static Bytes Mutate(const Bytes& in, const std::vector<Bytes>& seeds, std::mt19937_64& rng) {
    Bytes b = in;
    int rounds = 1 + (int)(rng() % 4);
    for (int r = 0; r < rounds; r++) {
        switch (rng() % 7) {
            case 0: if (!b.empty()) b[rng() % b.size()] ^= (uint8_t)(1u << (rng() % 8)); break;
            case 1: if (!b.empty()) b[rng() % b.size()] = (uint8_t)rng(); break;
            case 2: b.insert(b.begin() + (long)(b.empty() ? 0 : rng() % (b.size() + 1)), (uint8_t)rng()); break;
            case 3: if (!b.empty()) b.erase(b.begin() + (long)(rng() % b.size())); break;
            case 4: if (!b.empty()) b.resize(rng() % (b.size() + 1)); break;
            case 5: {  // splice a piece of another seed in
                const Bytes& o = seeds[rng() % seeds.size()];
                if (!o.empty()) {
                    size_t from = rng() % o.size(), len = 1 + rng() % std::min<size_t>(o.size() - from, 64);
                    size_t at = b.empty() ? 0 : rng() % (b.size() + 1);
                    b.insert(b.begin() + (long)at, o.begin() + (long)from, o.begin() + (long)(from + len));
                }
                break;
            }
            case 6: {  // an interesting number somewhere
                static const uint8_t vals[] = {0x00, 0x01, 0x7f, 0x80, 0xff};
                if (!b.empty()) b[rng() % b.size()] = vals[rng() % sizeof(vals)];
                break;
            }
        }
    }
    return b;
}

int main(int argc, char** argv) {
    long rounds = argc > 1 ? std::atol(argv[1]) : 20000;
    unsigned long long seed = argc > 2 ? std::strtoull(argv[2], nullptr, 10) : 1;
    std::vector<Bytes> seeds;
    for (int i = 3; i < argc; i++) {
        std::filesystem::path p(argv[i]);
        std::error_code ec;
        auto load = [&](const std::filesystem::path& f) {
            std::ifstream in(f, std::ios::binary);
            seeds.emplace_back((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        };
        if (std::filesystem::is_directory(p, ec)) {
            for (auto& e : std::filesystem::directory_iterator(p)) if (e.is_regular_file()) load(e.path());
        } else {
            load(p);
        }
    }
    if (seeds.empty()) seeds.push_back(Bytes{0});
    for (auto& s : seeds) LLVMFuzzerTestOneInput(s.data(), s.size());

    std::mt19937_64 rng(seed);
    for (long i = 0; i < rounds; i++) {
        Bytes in;
        if (rng() % 16 == 0) {                 // sometimes pure noise
            in.resize(rng() % 300);
            for (auto& x : in) x = (uint8_t)rng();
        } else {
            in = Mutate(seeds[rng() % seeds.size()], seeds, rng);
        }
        LLVMFuzzerTestOneInput(in.data(), in.size());
    }
    std::printf("fuzz driver: %zu seeds + %ld mutated inputs, no crash\n", seeds.size(), rounds);
    return 0;
}
