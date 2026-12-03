// Tests for the SecureVault crypto and container format.
// Build with -DSECUREVAULT_BUILD_TESTS=ON, run the vault_tests binary.
// Exits non-zero on any failure.
#include "generator.hpp"
#include "launchargs.hpp"
#include "shellintegration.hpp"
#include "pathutil.hpp"
#include "settings.hpp"
#include "wordlist.hpp"
#include "vault.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <algorithm>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <vector>

using namespace vault;

static int g_failures = 0, g_checks = 0;
#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) { g_failures++; std::printf("FAIL: %s  (%s:%d)\n", msg, __FILE__, __LINE__); } \
    } while (0)

using Bytes = std::vector<uint8_t>;

static fs::path g_dir;

static Bytes ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void WriteAll(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()), (std::streamsize)b.size());
}
static Bytes RandomData(size_t n, unsigned seed) {
    std::mt19937 rng(seed);
    Bytes b(n);
    for (auto& x : b) x = (uint8_t)rng();
    return b;
}

static const Bytes kSecret = {'c', 'o', 'r', 'r', 'e', 'c', 't', ' ', 'h', 'o', 'r', 's', 'e'};
static const Bytes kWrong  = {'w', 'r', 'o', 'n', 'g'};

static bool Enc(const Bytes& secret, const fs::path& in, const fs::path& out) {
    VaultJob j; EncryptFile(secret, in, out, j); return j.ok.load();
}
static bool Dec(const Bytes& secret, const fs::path& in, const fs::path& out) {
    VaultJob j; DecryptFile(secret, in, out, j); return j.ok.load();
}

static size_t HeaderLen(const Bytes& file) { return file.size() > 4 && file[4] == 3 ? 370 : 25; }

// Offsets/sizes of each chunk (word + ciphertext) in a v2 or v3 file.
struct Span { size_t off, len; };
static std::vector<Span> Chunks(const Bytes& file) {
    std::vector<Span> v;
    size_t pos = HeaderLen(file);
    while (pos + 4 <= file.size()) {
        uint32_t w = (uint32_t(file[pos]) << 24) | (uint32_t(file[pos + 1]) << 16) |
                     (uint32_t(file[pos + 2]) << 8) | uint32_t(file[pos + 3]);
        size_t ct = w & 0x7FFFFFFFu;
        v.push_back({pos, 4 + ct});
        pos += 4 + ct;
    }
    return v;
}

static void TestTextAndWrongPassword() {
    std::string enc = EncryptText(kSecret, "hello vault");
    CHECK(DecryptText(kSecret, enc) == "hello vault", "text round trip");
    bool threw = false;
    try { DecryptText(kWrong, enc); } catch (...) { threw = true; }
    CHECK(threw, "text: wrong password rejected");
}

static void TestRoundTripSizes() {
    const size_t sizes[] = {0, 1, 100, 65535, 65536, 65537, 131072, 200000};
    for (size_t n : sizes) {
        Bytes data = RandomData(n, (unsigned)n + 1);
        fs::path in = g_dir / "rt.bin", enc = g_dir / "rt.enc", dec = g_dir / "rt.dec";
        WriteAll(in, data);
        bool e = Enc(kSecret, in, enc);
        bool d = e && Dec(kSecret, enc, dec);
        CHECK(e && d, ("round trip ok, size " + std::to_string(n)).c_str());
        CHECK(d && ReadAll(dec) == data, ("round trip data matches, size " + std::to_string(n)).c_str());
    }
}

static void TestWrongPasswordFile() {
    fs::path in = g_dir / "wp.bin", enc = g_dir / "wp.enc", dec = g_dir / "wp.dec";
    WriteAll(in, RandomData(100000, 7));
    CHECK(Enc(kSecret, in, enc), "encrypt for wrong-password test");
    CHECK(!Dec(kWrong, enc, dec), "file: wrong password rejected");
    CHECK(!fs::exists(dec), "no output file left after failed decrypt");
    CHECK(!fs::exists(fs::path(dec.string() + ".part")), "no .part file left after failed decrypt");
}

static void TestTamperingAndTruncation() {
    fs::path in = g_dir / "t.bin", enc = g_dir / "t.enc", mod = g_dir / "t.mod", dec = g_dir / "t.dec";
    Bytes data = RandomData(65536 * 3 + 500, 99);  // 4 chunks (3 full + 1 partial)
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc), "encrypt for tamper tests");
    Bytes good = ReadAll(enc);
    auto spans = Chunks(good);
    CHECK(spans.size() == 4, "expected 4 chunks");

    auto expectReject = [&](const Bytes& b, const char* what) {
        WriteAll(mod, b);
        fs::remove(dec);
        CHECK(!Dec(kSecret, mod, dec), what);
        CHECK(!fs::exists(dec), (std::string(what) + " (no output left)").c_str());
    };

    // 1. Remove the last chunk (the classic truncation attack).
    { Bytes b(good.begin(), good.begin() + spans[3].off); expectReject(b, "truncate: last chunk removed"); }
    // 2. Remove the last two chunks.
    { Bytes b(good.begin(), good.begin() + spans[2].off); expectReject(b, "truncate: last two chunks removed"); }
    // 3. Remove everything after the header.
    { Bytes b(good.begin(), good.begin() + HeaderLen(good)); expectReject(b, "truncate: header only"); }
    // 4. Cut mid-chunk.
    { Bytes b(good.begin(), good.end() - 10); expectReject(b, "truncate: cut mid-chunk"); }
    // 5. Swap chunks 0 and 1.
    {
        Bytes b(good.begin(), good.begin() + HeaderLen(good));
        for (int idx : {1, 0, 2, 3})
            b.insert(b.end(), good.begin() + spans[idx].off, good.begin() + spans[idx].off + spans[idx].len);
        expectReject(b, "reorder: chunks 0 and 1 swapped");
    }
    // 6. Duplicate a chunk.
    {
        Bytes b(good.begin(), good.begin() + spans[1].off + spans[1].len);
        b.insert(b.end(), good.begin() + spans[1].off, good.begin() + spans[1].off + spans[1].len);
        b.insert(b.end(), good.begin() + spans[2].off, good.end());
        expectReject(b, "reorder: chunk duplicated");
    }
    // 7. Append trailing data.
    { Bytes b = good; for (int i = 0; i < 32; i++) b.push_back((uint8_t)i); expectReject(b, "append: trailing garbage"); }
    // 8. Flip one bit in the header (salt), version-safe area (chunk size field).
    { Bytes b = good; b[10] ^= 0x01; expectReject(b, "tamper: header bit flip"); }
    // 9. Flip one bit in a chunk body.
    { Bytes b = good; b[spans[1].off + 100] ^= 0x01; expectReject(b, "tamper: chunk body bit flip"); }
    // 10. Clear the final flag on the last chunk.
    { Bytes b = good; b[spans[3].off] &= 0x7F; expectReject(b, "tamper: final flag cleared"); }
    // 11. Set the final flag on a middle chunk.
    { Bytes b = good; b[spans[1].off] |= 0x80; expectReject(b, "tamper: final flag set early"); }
    // The unmodified file must still work.
    CHECK(Dec(kSecret, enc, dec) && ReadAll(dec) == data, "unmodified file still decrypts");
}

static Bytes MakeLegacyV1(const Bytes& data) {
    // salt | [u32 len][nonce | ct+tag]...  (the SecureVault 1.0 layout)
    Bytes salt = RandomBytes(kSaltLen);
    auto key = DeriveKey(kSecret, salt.data(), salt.size());
    Bytes file(salt.begin(), salt.end());
    for (size_t off = 0; off < data.size(); off += 65536) {
        size_t n = std::min<size_t>(65536, data.size() - off);
        Bytes nonce = RandomBytes(kNonceLen);
        Bytes ct = AesGcmEncrypt(key, nonce.data(), data.data() + off, n);
        uint32_t plen = (uint32_t)(nonce.size() + ct.size());
        uint8_t w[4] = {uint8_t(plen >> 24), uint8_t(plen >> 16), uint8_t(plen >> 8), uint8_t(plen)};
        file.insert(file.end(), w, w + 4);
        file.insert(file.end(), nonce.begin(), nonce.end());
        file.insert(file.end(), ct.begin(), ct.end());
    }
    return file;
}

static void TestLegacyV1() {
    Bytes data = RandomData(70000, 5);
    fs::path enc = g_dir / "v1.enc", dec = g_dir / "v1.dec";
    WriteAll(enc, MakeLegacyV1(data));
    CHECK(Dec(kSecret, enc, dec), "legacy v1 file decrypts");
    CHECK(ReadAll(dec) == data, "legacy v1 data matches");
}

static void TestFolder() {
    fs::path src = g_dir / "folder_src", enc = g_dir / "folder.enc", out = g_dir / "folder_out";
    fs::create_directories(src / "sub" / "deep");
    WriteAll(src / "a.txt", RandomData(1000, 1));
    WriteAll(src / "sub" / "b.bin", RandomData(150000, 2));
    WriteAll(src / "sub" / "deep" / "empty.dat", Bytes());
    VaultJob j1; EncryptFolder(kSecret, src, enc, j1);
    CHECK(j1.ok.load(), "folder encrypt");
    VaultJob j2; DecryptFolder(kSecret, enc, out, j2);
    CHECK(j2.ok.load(), "folder decrypt");
    CHECK(ReadAll(out / "a.txt") == ReadAll(src / "a.txt"), "folder file a");
    CHECK(ReadAll(out / "sub" / "b.bin") == ReadAll(src / "sub" / "b.bin"), "folder file b");
    CHECK(fs::exists(out / "sub" / "deep" / "empty.dat"), "folder empty file kept");

    VaultJob j3; DecryptFolder(kWrong, enc, g_dir / "folder_bad", j3);
    CHECK(!j3.ok.load(), "folder: wrong password rejected");
}

static void TestPathTraversal() {
    // Hand-build an archive with a "../evil.txt" entry, encrypt it, and make
    // sure DecryptFolder refuses to write outside the destination.
    Bytes arc;
    std::string rel = "../evil.txt";
    arc.push_back(0); arc.push_back((uint8_t)rel.size());
    arc.insert(arc.end(), rel.begin(), rel.end());
    for (int i = 0; i < 7; i++) arc.push_back(0);
    arc.push_back(4);  // size = 4
    for (char c : std::string("evil")) arc.push_back((uint8_t)c);
    arc.push_back(0); arc.push_back(0);  // terminator

    fs::path plain = g_dir / "evil.arc", enc = g_dir / "evil.enc";
    WriteAll(plain, arc);
    CHECK(Enc(kSecret, plain, enc), "encrypt crafted archive");

    fs::path dest = g_dir / "evil_dest";
    VaultJob j; DecryptFolder(kSecret, enc, dest, j);
    CHECK(!j.ok.load(), "path traversal archive rejected");
    CHECK(!fs::exists(g_dir / "evil.txt"), "nothing written outside destination");
}

static void TestPathCleaning() {
    using pathutil::CleanPath;
    CHECK(CleanPath("\"C:\\Users\\me\\my file.txt\"") == "C:\\Users\\me\\my file.txt", "strips Windows copy-as-path quotes");
    CHECK(CleanPath("  \"C:\\x\"  ") == "C:\\x", "trims spaces around quoted path");
    CHECK(CleanPath("'/home/me/a b'") == "/home/me/a b", "strips single quotes");
    CHECK(CleanPath("\xE2\x80\x9C" "C:\\x" "\xE2\x80\x9D") == "C:\\x", "strips curly double quotes");
    CHECK(CleanPath("C:\\no quotes here") == "C:\\no quotes here", "leaves unquoted paths alone");
    CHECK(CleanPath("\"unmatched") == "\"unmatched", "leaves an unmatched quote alone");
    CHECK(CleanPath("\"\"") == "", "empty quotes become empty");
    CHECK(CleanPath("\"\"C:\\x\"\"") == "C:\\x", "strips doubled quotes");
    CHECK(CleanPath("   ") == "", "whitespace only becomes empty");

    char buf[64] = "\"C:\\a b\"";
    pathutil::StripQuotesInPlace(buf, sizeof(buf));
    CHECK(std::string(buf) == "C:\\a b", "in-place strip while editing");
    char typing[64] = "C:\\a ";
    pathutil::StripQuotesInPlace(typing, sizeof(typing));
    CHECK(std::string(typing) == "C:\\a ", "in-place strip keeps trailing space while typing");
}

static void TestOutputNames() {
    using pathutil::FileOutputPath; using pathutil::FolderOutputPath;
    CHECK(FileOutputPath("a.txt", true) == "a.txt.enc", "file encrypt name");
    CHECK(FileOutputPath("a.txt.enc", false) == "a.txt", "file decrypt name strips .enc");
    CHECK(FileOutputPath("a.bin", false) == "a.bin.decrypted", "file decrypt name without .enc");
    CHECK(FolderOutputPath("C:\\x\\dir\\", true) == "C:\\x\\dir_folder.enc", "folder encrypt name");
    CHECK(FolderOutputPath("dir_folder.enc", false) == "dir_restored", "folder decrypt name");
    CHECK(FolderOutputPath("x.enc", false) == "x_restored", "folder decrypt name from plain .enc");
    CHECK(FolderOutputPath("foo", false) == "foo_restored", "folder decrypt name without .enc");
}

static void TestGenerators() {
    using namespace generator;
    PasswordOptions o;
    bool allGood = true;
    for (int i = 0; i < 60; i++) {
        std::string pw = GeneratePassword(o);
        bool lo = false, up = false, di = false, sy = false;
        for (char c : pw) {
            if (c >= 'a' && c <= 'z') lo = true;
            else if (c >= 'A' && c <= 'Z') up = true;
            else if (c >= '0' && c <= '9') di = true;
            else sy = true;
        }
        if (pw.size() != 20 || !lo || !up || !di || !sy) allGood = false;
    }
    CHECK(allGood, "passwords: right length and contain every selected class");

    PasswordOptions digitsOnly; digitsOnly.lower = digitsOnly.upper = digitsOnly.symbols = false;
    digitsOnly.length = 12;
    std::string d = GeneratePassword(digitsOnly);
    CHECK(d.size() == 12 && d.find_first_not_of("0123456789") == std::string::npos, "digits-only password");

    PasswordOptions none; none.lower = none.upper = none.digits = none.symbols = false;
    bool threw = false;
    try { GeneratePassword(none); } catch (...) { threw = true; }
    CHECK(threw, "password with no character types is rejected");

    PasswordOptions tiny; tiny.length = 1;
    CHECK(GeneratePassword(tiny).size() == (size_t)kMinPasswordLength, "password length is clamped up");
    CHECK(GeneratePassword(o) != GeneratePassword(o), "two passwords differ");

    std::set<std::string> list(kWords, kWords + kWordCount);
    CHECK(list.size() == 2048, "word list has 2048 distinct words");
    std::string phrase = GeneratePassphrase(6);
    size_t seps = (size_t)std::count(phrase.begin(), phrase.end(), '-');
    CHECK(seps == 5, "passphrase has six words");
    bool inList = true;
    size_t start = 0;
    while (start <= phrase.size()) {
        size_t end = phrase.find('-', start);
        if (end == std::string::npos) end = phrase.size();
        if (!list.count(phrase.substr(start, end - start))) inList = false;
        start = end + 1;
    }
    CHECK(inList, "every passphrase word comes from the list");
    CHECK(PassphraseBits(6) > 65.9 && PassphraseBits(6) < 66.1, "6 words is 66 bits");

    int counts[7] = {0};
    for (int i = 0; i < 7000; i++) counts[RandomBelow(7)]++;
    bool even = true;
    for (int c : counts) if (c < 750 || c > 1250) even = false;
    CHECK(even, "RandomBelow is roughly uniform");

    fs::path k1 = g_dir / "a.key", k2 = g_dir / "b.key";
    std::string err;
    CHECK(WriteKeyFile(k1, kKeyFileBytes, err), "key file written");
    CHECK(WriteKeyFile(k2, kKeyFileBytes, err), "second key file written");
    Bytes b1 = ReadAll(k1), b2 = ReadAll(k2);
    CHECK(b1.size() == kKeyFileBytes && b1 != b2, "key files are 64 bytes and differ");
    std::string enc = EncryptText(b1, "secret via key file");
    CHECK(DecryptText(b1, enc) == "secret via key file", "key file works as a secret");
    bool wrongKey = false;
    try { DecryptText(b2, enc); } catch (...) { wrongKey = true; }
    CHECK(wrongKey, "a different key file does not decrypt");
    CHECK(!WriteKeyFile(g_dir / "no_such_dir" / "x.key", kKeyFileBytes, err) && !err.empty(),
          "key file in a missing folder fails with a message");
}

static void TestInspectAndVerify() {
    fs::path in = g_dir / "iv.bin", enc = g_dir / "iv.enc", mod = g_dir / "iv.mod";
    Bytes data = RandomData(200000, 3);  // 4 chunks
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc), "encrypt for inspect tests");

    FileInfo info = InspectFile(enc);
    CHECK(info.version == 3 && info.chunks == 4 && info.structure_ok && info.chunk_size == 65536 && info.key_slots == 1,
          "inspect: v3, 4 chunks, 1 key slot, structure ok");

    Bytes good = ReadAll(enc);
    auto spans = Chunks(good);
    { Bytes b(good.begin(), good.begin() + spans[3].off); WriteAll(mod, b);
      FileInfo t = InspectFile(mod);
      CHECK(t.version == 3 && !t.structure_ok, "inspect: truncated file is flagged"); }
    { Bytes b = good; b.push_back(0); WriteAll(mod, b);
      CHECK(!InspectFile(mod).structure_ok, "inspect: trailing byte is flagged"); }

    WriteAll(mod, MakeLegacyV1(RandomData(70000, 8)));
    FileInfo legacy = InspectFile(mod);
    CHECK(legacy.version == 1 && legacy.chunks == 2 && legacy.structure_ok, "inspect: legacy v1 recognised");

    WriteAll(mod, RandomData(300, 77));
    CHECK(InspectFile(mod).version == 0, "inspect: random data is not a SecureVault file");
    WriteAll(mod, Bytes());
    CHECK(InspectFile(mod).version == 0, "inspect: empty file is not a SecureVault file");
    CHECK(!InspectFile(g_dir / "missing.enc").readable, "inspect: missing file");

    VaultJob ok; VerifyFile(kSecret, enc, ok);
    CHECK(ok.ok.load(), "verify: good file passes");
    VaultJob wrong; VerifyFile(kWrong, enc, wrong);
    CHECK(!wrong.ok.load(), "verify: wrong password fails");
    { Bytes b = good; b[spans[2].off + 50] ^= 1; WriteAll(mod, b);
      VaultJob j; VerifyFile(kSecret, mod, j);
      CHECK(!j.ok.load(), "verify: tampered file fails"); }
    { Bytes b(good.begin(), good.begin() + spans[3].off); WriteAll(mod, b);
      VaultJob j; VerifyFile(kSecret, mod, j);
      CHECK(!j.ok.load(), "verify: truncated file fails"); }
    WriteAll(mod, MakeLegacyV1(RandomData(70000, 8)));
    VaultJob lj; VerifyFile(kSecret, mod, lj);
    CHECK(lj.ok.load(), "verify: legacy v1 file passes");
}

static Bytes MakeLegacyV2(const Bytes& data) {
    // The SecureVault 1.1 - 1.4 layout: 25-byte header, PBKDF2 key, no key slots.
    Bytes salt = RandomBytes(kSaltLen);
    Bytes header = {'S', 'V', 'L', 'T', 2, 0, 1, 0, 0};  // version 2, chunk size 65536
    header.insert(header.end(), salt.begin(), salt.end());
    auto key = DeriveKey(kSecret, salt.data(), salt.size());
    Bytes file = header;
    uint64_t counter = 0;
    for (size_t off = 0; off < data.size() || off == 0; off += 65536) {
        size_t n = std::min<size_t>(65536, data.size() - off);
        bool fin = off + 65536 >= data.size();
        uint8_t nonce[kNonceLen] = {0};
        for (int i = 0; i < 8; i++) nonce[4 + i] = uint8_t(counter >> (8 * (7 - i)));
        Bytes aad = header;
        aad.push_back(fin ? 1 : 0);
        Bytes ct = AesGcmEncrypt(key, nonce, data.data() + off, n, aad.data(), aad.size());
        uint32_t w = (uint32_t)ct.size() | (fin ? 0x80000000u : 0u);
        uint8_t wb[4] = {uint8_t(w >> 24), uint8_t(w >> 16), uint8_t(w >> 8), uint8_t(w)};
        file.insert(file.end(), wb, wb + 4);
        file.insert(file.end(), ct.begin(), ct.end());
        counter++;
        if (fin) break;
    }
    return file;
}

static std::string HexOf(const std::array<uint8_t, kKeyLen>& k) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (uint8_t b : k) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

static const Bytes kNew = {'n', 'e', 'w', ' ', 'p', 'a', 's', 's', 'w', 'o', 'r', 'd'};
static const Bytes kThird = {'t', 'h', 'i', 'r', 'd'};
static const Bytes kFourth = {'f', 'o', 'u', 'r', 't', 'h'};
static const Bytes kFifth = {'f', 'i', 'f', 't', 'h'};

static void TestArgon2() {
    Bytes salt(16);
    for (int i = 0; i < 16; i++) salt[i] = (uint8_t)i;
    Bytes pw2 = {'c','o','r','r','e','c','t',' ','h','o','r','s','e',' ','b','a','t','t','e','r','y',' ','s','t','a','p','l','e'};
    Bytes pw3(64);
    for (int i = 0; i < 64; i++) pw3[i] = (uint8_t)i;
    // Reference values computed independently with argon2-cffi.
    CHECK(HexOf(DeriveKeyArgon2id(Bytes{'p','a','s','s','w','o','r','d'}, salt.data(), 16, {1024, 2, 1})) ==
              "5f6267928b0fbeb0c97a7da3950f5327928d74067551ac1e82a0ad57b43f3583", "Argon2id test vector 1");
    CHECK(HexOf(DeriveKeyArgon2id(pw2, salt.data(), 16, {8192, 3, 1})) ==
              "947312f62e4ac86f63c9b622f147b0061846739f53dd00f2d2236cd03db413ac", "Argon2id test vector 2");
    CHECK(HexOf(DeriveKeyArgon2id(pw3, salt.data(), 16, {1024, 1, 2})) ==
              "492be792bcc90a73506127e66dd87a85e61c9e06a3e0da488109603ebc74f2aa", "Argon2id test vector 3 (2 lanes)");

    CHECK(!ValidArgon2Params({4, 1, 1}) && !ValidArgon2Params({1024, 0, 1}) && !ValidArgon2Params({1024, 1, 0}) &&
          !ValidArgon2Params({kArgonMaxMemoryKib + 1, 1, 1}) && !ValidArgon2Params({1024, kArgonMaxIterations + 1, 1}) &&
          !ValidArgon2Params({1024, 1, kArgonMaxLanes + 1}) && ValidArgon2Params({262144, 3, 1}),
          "Argon2 parameter limits");
    bool threw = false;
    try { DeriveKeyArgon2id(pw2, salt.data(), 16, {4, 1, 1}); } catch (...) { threw = true; }
    CHECK(threw, "Argon2 rejects invalid settings");
}

static void TestV3Format() {
    fs::path in = g_dir / "v3.bin", enc = g_dir / "v3.enc", enc2 = g_dir / "v3b.enc";
    Bytes data = RandomData(150000, 21);
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc) && Enc(kSecret, in, enc2), "encrypt the same file twice");
    Bytes a = ReadAll(enc), b = ReadAll(enc2);
    CHECK(a.size() > 370 && std::memcmp(a.data(), "SVLT", 4) == 0 && a[4] == 3, "v3 header marker and version");
    CHECK(a[26] == 1 && a[26 + 86] == 0 && a[26 + 172] == 0 && a[26 + 258] == 0, "one Argon2id slot, three unused");
    CHECK(std::memcmp(a.data() + 10, b.data() + 10, 16) != 0, "each file gets its own file id");
    CHECK(std::memcmp(a.data() + 26 + 38, b.data() + 26 + 38, 48) != 0, "each file gets its own file key");
    CHECK(std::memcmp(a.data() + 370, b.data() + 370, 100) != 0, "same data encrypts differently each time");
}

static void TestChangePassword() {
    fs::path in = g_dir / "cp.bin", enc = g_dir / "cp.enc", dec = g_dir / "cp.dec";
    Bytes data = RandomData(200000, 31);
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc), "encrypt for password change");
    Bytes before = ReadAll(enc);

    OpResult r = ChangeSecret(kSecret, kNew, enc);
    CHECK(r.ok, "change password succeeds");
    Bytes after = ReadAll(enc);
    CHECK(after.size() == before.size(), "file size is unchanged");
    CHECK(std::equal(after.begin() + 370, after.end(), before.begin() + 370), "the encrypted data is byte-for-byte untouched");
    CHECK(std::equal(after.begin(), after.begin() + 26, before.begin()), "the fixed header is untouched");
    CHECK(after != before, "the key slots changed");
    CHECK(!Dec(kSecret, enc, dec), "the old password no longer works");
    {   // switching the old slot's in-use byte back on must not revive the old password
        Bytes revived = after;
        revived[26] = 1;
        WriteAll(g_dir / "cp_revived.enc", revived);
        CHECK(!Dec(kSecret, g_dir / "cp_revived.enc", dec), "the old key material is scrubbed, not just switched off");
        CHECK(Dec(kNew, g_dir / "cp_revived.enc", dec), "the new password still works on that file");
    }
    CHECK(Dec(kNew, enc, dec) && ReadAll(dec) == data, "the new password decrypts the original data");

    Bytes snap = ReadAll(enc);
    OpResult bad = ChangeSecret(kWrong, kSecret, enc);
    CHECK(!bad.ok && ReadAll(enc) == snap, "a wrong current password changes nothing");

    // a key file works as the new secret
    Bytes keyfile = RandomBytes(64);
    CHECK(ChangeSecret(kNew, keyfile, enc).ok && Dec(keyfile, enc, dec) && !Dec(kNew, enc, dec), "switch from a password to a key file");

    // older formats are refused and left alone
    fs::path v2 = g_dir / "cp_v2.enc";
    WriteAll(v2, MakeLegacyV2(RandomData(1000, 4)));
    Bytes v2snap = ReadAll(v2);
    OpResult old = ChangeSecret(kSecret, kNew, v2);
    CHECK(!old.ok && old.message.find("older") != std::string::npos && ReadAll(v2) == v2snap, "v2 files are refused and unchanged");
    fs::path v1 = g_dir / "cp_v1.enc";
    WriteAll(v1, MakeLegacyV1(RandomData(1000, 5)));
    CHECK(!ChangeSecret(kSecret, kNew, v1).ok, "v1 files are refused");
    CHECK(!ChangeSecret(kSecret, kNew, g_dir / "no_such_file.enc").ok, "a missing file is refused");
}

static void TestKeySlots() {
    fs::path in = g_dir / "ks.bin", enc = g_dir / "ks.enc", dec = g_dir / "ks.dec";
    Bytes data = RandomData(80000, 41);
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc), "encrypt for key slot tests");

    CHECK(AddKeySlot(kSecret, kNew, enc).ok, "add a second password");
    CHECK(Dec(kSecret, enc, dec) && Dec(kNew, enc, dec) && ReadAll(dec) == data, "both passwords unlock the file");
    FileInfo two = InspectFile(enc);
    CHECK(two.key_slots == 2, "inspect reports two key slots");

    CHECK(!RemoveKeySlot(kWrong, enc).ok, "removing with a wrong secret fails");
    CHECK(RemoveKeySlot(kNew, enc).ok, "remove the second password");
    CHECK(!Dec(kNew, enc, dec) && Dec(kSecret, enc, dec), "only the first password remains");
    {   // same for a removed slot (it was the second one)
        Bytes b = ReadAll(enc);
        b[26 + 86] = 1;
        WriteAll(g_dir / "ks_revived.enc", b);
        CHECK(!Dec(kNew, g_dir / "ks_revived.enc", dec), "a removed password cannot be revived by flipping a byte");
    }
    CHECK(!RemoveKeySlot(kSecret, enc).ok && Dec(kSecret, enc, dec), "the only slot cannot be removed");

    CHECK(AddKeySlot(kSecret, kNew, enc).ok && AddKeySlot(kSecret, kThird, enc).ok && AddKeySlot(kSecret, kFourth, enc).ok,
          "fill all four slots");
    OpResult full = AddKeySlot(kSecret, kFifth, enc);
    CHECK(!full.ok && full.message.find("4") != std::string::npos, "a fifth slot is refused");
    CHECK(Dec(kFourth, enc, dec) && Dec(kThird, enc, dec) && Dec(kNew, enc, dec) && Dec(kSecret, enc, dec), "all four unlock the file");

    // all slots in use: changing a password replaces its slot in place
    CHECK(ChangeSecret(kThird, kFifth, enc).ok, "change a password when every slot is used");
    CHECK(Dec(kFifth, enc, dec) && !Dec(kThird, enc, dec) && Dec(kSecret, enc, dec) && ReadAll(dec) == data,
          "the replaced slot works and the others are intact");
}

static void TestSlotTampering() {
    fs::path in = g_dir / "st.bin", enc = g_dir / "st.enc", other = g_dir / "st_other.enc", mod = g_dir / "st.mod", dec = g_dir / "st.dec";
    Bytes data = RandomData(70000, 51);
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc) && Enc(kSecret, in, other), "encrypt for slot tamper tests");
    Bytes good = ReadAll(enc), foreign = ReadAll(other);

    auto rejects = [&](const Bytes& b, const char* what) {
        WriteAll(mod, b);
        fs::remove(dec);
        CHECK(!Dec(kSecret, mod, dec) && !fs::exists(dec), what);
    };
    { Bytes b = good; b[26 + 38 + 3] ^= 1; rejects(b, "tamper: the wrapped key"); }
    { Bytes b = good; b[26 + 4] ^= 1; rejects(b, "tamper: the memory setting of the slot"); }
    { Bytes b = good; b[26 + 9] ^= 1; rejects(b, "tamper: the lane count of the slot"); }
    { Bytes b = good; b[26 + 12] ^= 1; rejects(b, "tamper: the slot salt"); }
    { Bytes b = good; b[10] ^= 1; rejects(b, "tamper: the file id"); }
    { Bytes b = good; b[7] ^= 1; rejects(b, "tamper: the chunk size"); }
    { Bytes b = good; std::memcpy(b.data() + 26, foreign.data() + 26, 86); rejects(b, "a slot copied from another file is rejected"); }
    { Bytes b = good; std::memcpy(b.data() + 26 + 86, b.data() + 26, 86); b[26] = 0; rejects(b, "a slot moved to another position is rejected"); }

    // an absurd memory request is refused up front instead of trying to allocate it
    {
        Bytes b = good;
        b[26 + 1] = 0x7F; b[26 + 2] = 0xFF; b[26 + 3] = 0xFF; b[26 + 4] = 0xFF;
        WriteAll(mod, b);
        VaultJob j; DecryptFile(kSecret, mod, dec, j);
        CHECK(!j.ok.load() && j.result_text.find("limit") != std::string::npos, "an oversized key setting is refused with a clear message");
    }

    // damage to slots that are not the one in use must not block it
    { Bytes b = good; b[26 + 86] = 1; for (int i = 1; i < 86; i++) b[26 + 86 + i] = (uint8_t)(i * 7);
      WriteAll(mod, b);
      CHECK(Dec(kSecret, mod, dec) && ReadAll(dec) == data, "a damaged extra slot does not block the working one"); }
    { Bytes b = good; for (int i = 1; i < 86; i++) b[26 + 172 + i] = (uint8_t)(i * 11);  // unused slot, garbage body
      WriteAll(mod, b);
      CHECK(Dec(kSecret, mod, dec), "garbage in an unused slot is ignored"); }

    // simulate an interrupted password change: a half-written new slot (id byte not yet set) is harmless
    { Bytes b = good; for (int i = 1; i < 86; i++) b[26 + 86 + i] = (uint8_t)(255 - i);
      WriteAll(mod, b);
      CHECK(Dec(kSecret, mod, dec) && ReadAll(dec) == data, "a half-written new slot leaves the old password working"); }
}

static void TestLegacyV2Compat() {
    Bytes data = RandomData(150000, 61);
    fs::path enc = g_dir / "v2.enc", dec = g_dir / "v2.dec";
    WriteAll(enc, MakeLegacyV2(data));
    VaultJob j; DecryptFile(kSecret, enc, dec, j);
    CHECK(j.ok.load() && ReadAll(dec) == data, "a v2 file still decrypts");
    CHECK(j.result_text.find("v2") != std::string::npos, "the result mentions that it was an older file");
    FileInfo info = InspectFile(enc);
    CHECK(info.version == 2 && info.structure_ok && info.chunks == 3, "inspect recognises a v2 file");
    VaultJob v; VerifyFile(kSecret, enc, v);
    CHECK(v.ok.load(), "a v2 file verifies");
    Bytes bad = ReadAll(enc);
    bad[bad.size() - 5] ^= 1;
    WriteAll(g_dir / "v2bad.enc", bad);
    CHECK(!Dec(kSecret, g_dir / "v2bad.enc", dec), "a tampered v2 file is rejected");
}

static void TestTextFormats() {
    std::string enc = EncryptText(kSecret, "hello vault");
    Bytes raw = Base64Decode(enc);
    CHECK(raw.size() > 42 && std::memcmp(raw.data(), "SVTX", 4) == 0 && raw[4] == 2, "new text payloads carry a version header");
    CHECK(DecryptText(kSecret, enc) == "hello vault", "new text format round trips");
    CHECK(EncryptText(kSecret, "hello vault") != enc, "text encrypts differently each time");

    // the older salt|nonce|ciphertext format (PBKDF2) is still readable
    Bytes salt = RandomBytes(kSaltLen), nonce = RandomBytes(kNonceLen);
    auto key = DeriveKey(kSecret, salt.data(), salt.size());
    std::string msg = "an older message";
    Bytes ct = AesGcmEncrypt(key, nonce.data(), reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    Bytes legacy = salt;
    legacy.insert(legacy.end(), nonce.begin(), nonce.end());
    legacy.insert(legacy.end(), ct.begin(), ct.end());
    CHECK(DecryptText(kSecret, Base64Encode(legacy)) == msg, "the older text format still decrypts");

    auto throws = [&](const Bytes& payload, const Bytes& secret) {
        try { DecryptText(secret, Base64Encode(payload)); } catch (...) { return true; }
        return false;
    };
    { Bytes b = raw; b[8] ^= 1; CHECK(throws(b, kSecret), "tamper: the text's memory setting"); }
    { Bytes b = raw; b[20] ^= 1; CHECK(throws(b, kSecret), "tamper: the text's salt"); }
    { Bytes b = raw; b.back() ^= 1; CHECK(throws(b, kSecret), "tamper: the text's ciphertext"); }
    { Bytes b = raw; b[5] = 0x7F; b[6] = 0xFF; b[7] = 0xFF; b[8] = 0xFF; CHECK(throws(b, kSecret), "an oversized text key setting is refused"); }
    CHECK(throws(raw, kWrong), "a wrong password is rejected for text");
}

static void TestDefaultKdf() {
    Argon2Params small = DefaultKdfParams();
    SetDefaultKdfParams(Argon2Params{});  // the real defaults: 256 MiB, 3 passes
    fs::path in = g_dir / "dk.bin", enc = g_dir / "dk.enc", dec = g_dir / "dk.dec";
    Bytes data = RandomData(5000, 71);
    WriteAll(in, data);
    CHECK(Enc(kSecret, in, enc) && Dec(kSecret, enc, dec) && ReadAll(dec) == data, "round trip with the real default key settings");
    FileInfo info = InspectFile(enc);
    CHECK(info.kdf.memory_kib == 262144 && info.kdf.iterations == 3 && info.kdf.lanes == 1, "inspect reports the real default settings");
    SetDefaultKdfParams(small);
}

static void TestLaunchArgsAndShell() {
    using launchargs::Action; using launchargs::Parse;
    CHECK(Parse({"x.exe"}).action == Action::None, "no arguments means no request");
    launchargs::Request e = Parse({"x.exe", "--encrypt", "C:\\a b\\c.txt"});
    CHECK(e.action == Action::Encrypt && e.path == "C:\\a b\\c.txt", "--encrypt with a path containing spaces");
    CHECK(Parse({"x.exe", "--decrypt", "p.enc"}).action == Action::Decrypt, "--decrypt");
    launchargs::Request o = Parse({"x.exe", "C:\\file.enc"});
    CHECK(o.action == Action::Open && o.path == "C:\\file.enc", "a bare path (double-click)");
    CHECK(Parse({"x.exe", "--unknown", "--decrypt", "p"}).path == "p", "unknown options are ignored");
    CHECK(Parse({"x.exe", "--encrypt"}).action == Action::None, "an option with no path is ignored");
    CHECK(Parse({"x.exe", "--encrypt", "-weird.txt"}).path == "-weird.txt", "a path that starts with a dash is kept");
    CHECK(Parse({"x.exe", "first", "second"}).path == "first", "the first path wins");

    const std::wstring exe = L"C:\\Program Files\\Secure Vault\\securevault.exe";
    auto values = shellint::BuildValues(exe, L"SecureVault", L"Secure Vault");
    CHECK(values.size() == 11, "the expected number of registry values");
    bool commandsQuoted = true, hasEncrypt = false, hasDecrypt = false, enc = false, dirVerb = false;
    for (const auto& v : values) {
        if (v.key.size() >= 8 && v.key.compare(v.key.size() - 8, 8, L"\\command") == 0) {
            if (v.data.rfind(L"\"" + exe + L"\" ", 0) != 0 || v.data.find(L"\"%1\"") == std::wstring::npos) commandsQuoted = false;
            if (v.data.find(L"--encrypt") != std::wstring::npos) hasEncrypt = true;
            if (v.data.find(L"--decrypt") != std::wstring::npos) hasDecrypt = true;
        }
        if (v.key == L".enc" && v.name.empty() && v.data == L"SecureVault.EncryptedFile") enc = true;
        if (v.key == L"Directory\\shell\\SecureVault.Encrypt") dirVerb = true;
    }
    CHECK(commandsQuoted, "every command quotes the program path and the file argument");
    CHECK(hasEncrypt && hasDecrypt, "both encrypt and decrypt commands exist");
    CHECK(enc, ".enc is associated with the program");
    CHECK(dirVerb, "folders get a menu entry");
    CHECK(shellint::KeysToRemove(L"SecureVault").size() == 3, "three keys are removed on uninstall");
    auto slh = shellint::BuildValues(L"C:\\x\\slh.exe", L"SLH", L"SLH");
    CHECK(slh[0].key == L"*\\shell\\SLH.Encrypt", "another app id gets its own keys");
}

static void TestCommaPaths() {
    using pathutil::CleanPath;
    CHECK(CleanPath("\"C:\\Users\\me\\a,b, c.txt\"") == "C:\\Users\\me\\a,b, c.txt", "quoted path with commas keeps its commas");
    CHECK(CleanPath("C:\\a,b\\c.txt") == "C:\\a,b\\c.txt", "unquoted path with commas is untouched");

    fs::path in = g_dir / "report, final, v2.txt";
    WriteAll(in, RandomData(1500, 11));
    fs::path enc = fs::path(in.string() + ".enc"), dec = g_dir / "out, restored.txt";
    CHECK(Enc(kSecret, in, enc), "encrypt a file whose name contains commas");
    CHECK(Dec(kSecret, enc, dec), "decrypt it to a name with commas");
    CHECK(ReadAll(dec) == ReadAll(in), "comma-named file round trips");

    fs::path dir = g_dir / "my, folder, x";
    fs::create_directories(dir / "sub, dir");
    WriteAll(dir / "sub, dir" / "a, b.txt", RandomData(300, 12));
    fs::path archive = g_dir / "my, folder, x_folder.enc", out = g_dir / "my, folder, x_restored";
    VaultJob j1; EncryptFolder(kSecret, dir, archive, j1);
    VaultJob j2; DecryptFolder(kSecret, archive, out, j2);
    CHECK(j1.ok.load() && j2.ok.load(), "folder with commas in its names round trips");
    CHECK(ReadAll(out / "sub, dir" / "a, b.txt") == ReadAll(dir / "sub, dir" / "a, b.txt"),
          "comma-named file inside a comma-named folder matches");
}

static void TestSettings() {
    settings::Ui u;
    u.autoLockIdx = 3; u.privateMode = true; u.hashAlgoIdx = 2; u.shredPasses = 4; u.genMode = 1;
    u.genLength = 33; u.genLower = false; u.genUpper = true; u.genDigits = false; u.genSymbols = true; u.genWords = 9;

    fs::path p = g_dir / "cfg" / "ui.ini";
    CHECK(settings::Save(p, u), "settings save creates the folder and file");
    CHECK(settings::Load(p) == u, "settings round trip");

    CHECK(settings::Load(g_dir / "no_such" / "ui.ini") == settings::Ui(), "missing file gives defaults");

    std::istringstream bad("auto_lock_index=99\nshred_passes=-5\npassword_length=100000\npassphrase_words=0\n"
                           "hash_algorithm=abc\nunknown_key=7\nthis line has no equals sign\n=5\n");
    settings::Ui c = settings::Parse(bad);
    CHECK(c.autoLockIdx == 4 && c.shredPasses == 1 && c.genLength == 64 && c.genWords == 4,
          "out-of-range values are clamped");
    CHECK(c.hashAlgoIdx == settings::Ui().hashAlgoIdx, "a non-numeric value is ignored");

    std::istringstream none("password_lower=0\npassword_upper=0\npassword_digits=0\npassword_symbols=0\n");
    settings::Ui n = settings::Parse(none);
    CHECK(n.genLower || n.genUpper || n.genDigits || n.genSymbols, "at least one character type stays selected");

    std::istringstream partial("shred_passes=5\n");
    settings::Ui part = settings::Parse(partial);
    CHECK(part.shredPasses == 5 && part.autoLockIdx == settings::Ui().autoLockIdx,
          "a partial file keeps defaults for the rest");

    std::ostringstream out;
    settings::Write(out, u);
    CHECK(out.str().find("password") != std::string::npos && out.str().find("secret") == std::string::npos,
          "the settings file holds only preferences");
}

int main() {
    SetDefaultKdfParams(Argon2Params{1024, 1, 1});  // fast settings for the many round trips below
    std::random_device rd;
    g_dir = fs::temp_directory_path() / ("svtests_" + std::to_string(rd()));
    fs::create_directories(g_dir);

    TestPathCleaning();
    TestLaunchArgsAndShell();
    TestArgon2();
    TestV3Format();
    TestChangePassword();
    TestKeySlots();
    TestSlotTampering();
    TestLegacyV2Compat();
    TestTextFormats();
    TestDefaultKdf();
    TestSettings();
    TestCommaPaths();
    TestOutputNames();
    TestGenerators();
    TestInspectAndVerify();
    TestTextAndWrongPassword();
    TestRoundTripSizes();
    TestWrongPasswordFile();
    TestTamperingAndTruncation();
    TestLegacyV1();
    TestFolder();
    TestPathTraversal();

    std::error_code ec;
    fs::remove_all(g_dir, ec);
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
