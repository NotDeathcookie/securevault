// Mangle test: the file parser reads untrusted input, so damage a valid encrypted file in many
// ways and require that nothing crashes, nothing throws out, and anything that matters is detected.
// Deterministic (fixed seeds). Run it under the sanitizers in CI. Exits non-zero on failure.
//
// Header layout (v3): fixed header 26 bytes ("SVLT", version, flags, chunk size u32 at 6, 16-byte
// file id at 10), then 4 slots x 86 bytes from offset 26, header total 370, then chunks. Each
// chunk starts with a big-endian u32 word: bit 31 = final chunk, low 31 bits = ciphertext length.
// Slots 1-3 (bytes 112-369) are unused here and not authenticated, by design: not asserted.
#include "vault.hpp"

#include <cstdio>
#include <fstream>
#include <random>
#include <string>
#include <vector>

using namespace vault;
using Bytes = std::vector<uint8_t>;

static int g_failures = 0, g_checks = 0;
#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) { g_failures++; std::printf("FAIL: %s  (%s:%d)\n", msg, __FILE__, __LINE__); } \
    } while (0)

static fs::path g_dir;
static const Bytes kSecret = {'m', 'a', 'n', 'g', 'l', 'e', ' ', 'm', 'e'};
static const size_t kHeader = 370;

static Bytes ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void WriteAll(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()), (std::streamsize)b.size());
}
static void PutBE32(Bytes& b, size_t off, uint32_t v) {
    if (off + 4 > b.size()) return;
    b[off] = uint8_t(v >> 24); b[off + 1] = uint8_t(v >> 16); b[off + 2] = uint8_t(v >> 8); b[off + 3] = uint8_t(v);
}

struct Outcome { bool threw = false; bool verified = false; };

// Runs both parsers on a damaged copy. Any escaping exception is a failure of the program.
static Outcome Try(const Bytes& data, const char* what) {
    static int n = 0;
    fs::path p = g_dir / ("m" + std::to_string(n++ % 4) + ".svlt");
    WriteAll(p, data);
    Outcome o;
    try {
        FileInfo info = InspectFile(p);
        (void)info;
        VaultJob j;
        VerifyFile(kSecret, p, j);
        o.verified = j.ok.load();
        CHECK(j.done.load(), what);  // a finished job must always report back
    } catch (...) {
        o.threw = true;
        CHECK(false, what);
    }
    return o;
}

int main() {
    SetDefaultKdfParams(Argon2Params{1024, 1, 1});
    std::random_device rd;
    g_dir = fs::temp_directory_path() / ("svmangle_" + std::to_string(rd()));
    fs::create_directories(g_dir);

    // A valid file of three chunks.
    std::mt19937 rng(12345);
    Bytes plain(150000);
    for (auto& x : plain) x = (uint8_t)rng();
    fs::path src = g_dir / "src.bin", enc = g_dir / "good.svlt";
    WriteAll(src, plain);
    { VaultJob j; EncryptFile(kSecret, src, enc, j); CHECK(j.ok.load(), "setup: encrypt"); }
    const Bytes good = ReadAll(enc);
    CHECK(good.size() > kHeader + 3 * 4, "setup: file has several chunks");
    CHECK(Try(good, "pristine file").verified, "the pristine file verifies");

    // Find chunk boundaries of the good file.
    std::vector<size_t> chunkStarts;
    for (size_t pos = kHeader; pos + 4 <= good.size();) {
        chunkStarts.push_back(pos);
        uint32_t w = (uint32_t(good[pos]) << 24) | (uint32_t(good[pos + 1]) << 16) | (uint32_t(good[pos + 2]) << 8) | good[pos + 3];
        pos += 4 + (w & 0x7FFFFFFFu);
    }
    CHECK(chunkStarts.size() == 3, "setup: three chunks");

    // 1. Every single-byte flip must be caught in the fixed header (0-25) and slot 0 (26-111).
    int missedHeader = 0;
    for (size_t i = 0; i < 112; i++) {
        Bytes b = good; b[i] ^= 0x01;
        if (Try(b, "flip in header/slot 0").verified) missedHeader++;
    }
    CHECK(missedHeader == 0, "no flip in the fixed header or slot 0 goes unnoticed");

    // 2. Flips in unused slots must not crash (no verdict asserted: not authenticated by design).
    for (size_t i = 112; i < kHeader; i += 3) {
        Bytes b = good; b[i] ^= 0xFF;
        Try(b, "flip in an unused slot");
    }

    // 3. Flips in chunk words and sampled bytes of the bodies must be caught.
    int missedBody = 0;
    for (size_t s : chunkStarts)
        for (size_t k = 0; k < 4; k++) {
            Bytes b = good; b[s + k] ^= 0x80;
            if (Try(b, "flip in a chunk word").verified) missedBody++;
        }
    std::mt19937 r2(777);
    for (int i = 0; i < 150; i++) {
        size_t at = kHeader + 4 + r2() % (good.size() - kHeader - 4);
        Bytes b = good; b[at] ^= uint8_t(1u << (r2() % 8));
        if (Try(b, "flip in a chunk body").verified) {
            // A flip that lands on a chunk word of a later chunk is also covered by the check above.
            missedBody++;
        }
    }
    CHECK(missedBody == 0, "no flip in the chunk data goes unnoticed");

    // 4. Truncation at every interesting length, and a sample of the rest.
    int missedCut = 0;
    for (size_t len = 0; len < good.size(); len += (len < 400 ? 1 : 997))
        if (Try(Bytes(good.begin(), good.begin() + len), "truncation").verified) missedCut++;
    for (size_t s : chunkStarts)
        for (long d = -2; d <= 2; d++) {
            size_t len = (size_t)((long)s + d);
            if (len < good.size() && Try(Bytes(good.begin(), good.begin() + len), "cut at a chunk edge").verified) missedCut++;
        }
    CHECK(missedCut == 0, "no truncated file verifies");

    // 5. Appended junk.
    int missedAppend = 0;
    for (size_t n : {1u, 3u, 4u, 5u, 100u, 70000u}) {
        Bytes b = good; for (size_t i = 0; i < n; i++) b.push_back(uint8_t(i * 31));
        if (Try(b, "appended junk").verified) missedAppend++;
    }
    CHECK(missedAppend == 0, "appended bytes are never accepted");

    // 6. Extreme values in the header fields.
    const uint32_t big[] = {0u, 1u, 2u, 0x7FFFFFFFu, 0x80000000u, 0x80010010u, 0xFFFFFFFFu, 0x00010000u, 0x00010001u};
    for (uint32_t v : big) {
        Bytes b = good; PutBE32(b, 6, v);  Try(b, "chunk size");
        b = good;       PutBE32(b, kHeader, v); Try(b, "first chunk word");
    }
    for (uint32_t v : {0u, 1u, 0xFFFFFFFFu, (1u << 20) + 1u, 0x7FFFFFFFu}) {
        Bytes b = good; PutBE32(b, 27, v); Try(b, "slot memory");
        b = good;       PutBE32(b, 31, v); Try(b, "slot iterations");
    }
    for (int v : {0, 1, 2, 3, 255}) {
        Bytes b = good; b[35] = (uint8_t)v; Try(b, "slot lanes");
    }
    for (int v : {0, 1, 2, 3, 255}) {
        Bytes b = good; b[26] = (uint8_t)v; Try(b, "slot kdf id");
    }
    for (int v : {0, 1, 2, 4, 255}) {
        Bytes b = good; b[4] = (uint8_t)v; Try(b, "version byte");
    }
    for (int v : {1, 2, 255}) {
        Bytes b = good; b[5] = (uint8_t)v; Try(b, "flags byte");
    }

    // 7. Random garbage, random splices, and tiny files.
    std::mt19937 r3(2024);
    for (int i = 0; i < 40; i++) {
        size_t n = r3() % 2000;
        Bytes b(n);
        for (auto& x : b) x = (uint8_t)r3();
        if (n >= 4 && i % 2 == 0) { b[0] = 'S'; b[1] = 'V'; b[2] = 'L'; b[3] = 'T'; }
        if (n >= 5 && i % 4 == 0) b[4] = 3;
        CHECK(!Try(b, "random garbage").verified, "random garbage never verifies");
    }
    for (int i = 0; i < 30; i++) {
        Bytes b = good;
        size_t a = r3() % b.size(), len = r3() % 300;
        for (size_t k = 0; k < len && a + k < b.size(); k++) b[a + k] = (uint8_t)r3();
        if (b != good) {
            // Damage confined to unused slots 1-3 is allowed to verify; anything else must not.
            bool onlyUnused = (a >= 112 && a + len <= kHeader);
            bool v = Try(b, "random splice").verified;
            CHECK(!v || onlyUnused, "a random splice is detected unless confined to unused slots");
        }
    }
    for (size_t n = 0; n < 8; n++) Try(Bytes(n, 'S'), "tiny file");
    {
        fs::path none = g_dir / "does-not-exist.svlt";
        VaultJob j; VerifyFile(kSecret, none, j);
        CHECK(!j.ok.load() && j.done.load(), "a missing file fails cleanly");
        FileInfo fi = InspectFile(none);
        CHECK(!fi.readable, "a missing file is not readable");
    }

    std::error_code ec;
    fs::remove_all(g_dir, ec);
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
