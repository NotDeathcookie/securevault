#include "vault.hpp"

#include <chrono>
#include <thread>
#include <algorithm>
#include <cstring>
#include <fstream>
#include <functional>
#include <stdexcept>

#if defined(_WIN32)
  #ifndef NOMINMAX
  #define NOMINMAX
  #endif
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  // windows.h turns these two names into EncryptFileW / DecryptFileW (its own file-encryption API),
  // which would silently rename OUR functions in this file and break linking.
  #undef EncryptFile
  #undef DecryptFile
  #include <fcntl.h>
  #include <io.h>
  #include <share.h>
  #include <sys/stat.h>
#else
  #include <fcntl.h>
  #include <sys/stat.h>
  #include <unistd.h>
#endif

namespace vault {

// ---- safe file-system helpers ------------------------------------------------
//
// Attackers can plant links (symlinks, and on Windows junctions) and guess file names. These
// helpers make sure this program never writes through a link it did not create, and never
// uses a temporary file name somebody else could have predicted.

// True for a symlink, and on Windows also for a junction. Never follows the link.
static bool IsLinkLike(const fs::path& p) {
    std::error_code ec;
    fs::file_status st = fs::symlink_status(p, ec);
    if (!ec && st.type() == fs::file_type::symlink) return true;
#if defined(_WIN32)
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(p.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        FindClose(h);
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
            (fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT))
            return true;
    }
#endif
    return false;
}

// Thrown from inside a loop when the person pressed Cancel.
struct CancelledError : std::runtime_error {
    CancelledError() : std::runtime_error("Cancelled. Nothing was changed.") {}
};
static void ThrowIfCancelled(const VaultJob& j) { if (j.Cancelled()) throw CancelledError(); }
static std::string FailText(const char* prefix, const std::exception& e) {
    return dynamic_cast<const CancelledError*>(&e) ? std::string(e.what()) : std::string(prefix) + e.what();
}

static std::string RandomHex(size_t nbytes) {
    static const char* d = "0123456789abcdef";
    auto r = RandomBytes(nbytes);
    std::string s;
    for (uint8_t b : r) { s += d[b >> 4]; s += d[b & 15]; }
    return s;
}

// Creates a brand-new empty file that is private to the current user. Fails if the name is
// already taken, including when it is a (possibly dangling) link.
static bool CreateExclusive(const fs::path& p) {
#if defined(_WIN32)
    int fd = -1;
    if (_wsopen_s(&fd, p.c_str(), _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, _SH_DENYNO,
                  _S_IREAD | _S_IWRITE) != 0 || fd < 0)
        return false;
    _close(fd);
    return true;
#else
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    ::close(fd);
    return true;
#endif
}

// A temporary file with an unpredictable name, created exclusively, removed when this object
// goes away (on every exit path, including exceptions). If `wipe` is set the contents are
// overwritten first, for temporaries that hold plaintext.
class TempFile {
public:
    TempFile() = default;
    TempFile(const TempFile&) = delete;
    TempFile& operator=(const TempFile&) = delete;
    ~TempFile() { Cleanup(); }

    bool Reserve(const fs::path& dir, const std::string& prefix, const std::string& suffix, bool wipeContents) {
        wipe_ = wipeContents;
        fs::path d = dir.empty() ? fs::path(".") : dir;
        for (int attempt = 0; attempt < 8; attempt++) {
            fs::path p = d / (prefix + RandomHex(12) + suffix);
            if (CreateExclusive(p)) { path_ = p; active_ = true; return true; }
        }
        return false;
    }
    const fs::path& path() const { return path_; }
    void Release() { active_ = false; }  // the file was renamed to its final name
    void Cleanup() {
        if (!active_) return;
        active_ = false;
        std::error_code ec;
        if (wipe_ && !IsLinkLike(path_)) {
            try { VaultJob scratch; ShredFile(path_, 1, scratch); } catch (...) {}
        }
        fs::remove(path_, ec);
    }

private:
    fs::path path_;
    bool active_ = false, wipe_ = false;
};

// ---- base64 -----------------------------------------------------------

static const char kB64Table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string Base64Encode(const std::vector<uint8_t>& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out += kB64Table[(n >> 18) & 0x3F];
        out += kB64Table[(n >> 12) & 0x3F];
        out += kB64Table[(n >> 6) & 0x3F];
        out += kB64Table[n & 0x3F];
        i += 3;
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t n = data[i] << 16;
        out += kB64Table[(n >> 18) & 0x3F];
        out += kB64Table[(n >> 12) & 0x3F];
        out += "==";
    } else if (rem == 2) {
        uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
        out += kB64Table[(n >> 18) & 0x3F];
        out += kB64Table[(n >> 12) & 0x3F];
        out += kB64Table[(n >> 6) & 0x3F];
        out += '=';
    }
    return out;
}

static int B64Val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::vector<uint8_t> Base64Decode(const std::string& text) {
    std::vector<uint8_t> out;
    out.reserve((text.size() / 4) * 3);
    int vals[4];
    size_t vi = 0;
    for (char c : text) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ') continue;
        int v = B64Val(c);
        if (v < 0) continue;
        vals[vi++] = v;
        if (vi == 4) {
            uint32_t n = (vals[0] << 18) | (vals[1] << 12) | (vals[2] << 6) | vals[3];
            out.push_back((n >> 16) & 0xFF);
            out.push_back((n >> 8) & 0xFF);
            out.push_back(n & 0xFF);
            vi = 0;
        }
    }
    if (vi >= 2) {
        uint32_t n = (vals[0] << 18) | (vals[1] << 12);
        out.push_back((n >> 16) & 0xFF);
        if (vi == 3) {
            n |= (vals[2] << 6);
            out.push_back((n >> 8) & 0xFF);
        }
    }
    return out;
}

// ---- file encryption ------------------------------------------------------
//
// Container format v3 (written by this version)
//   fixed header (26 bytes): "SVLT" | 0x03 | 0x00 | chunk_size u32 BE | file_id (16 random bytes)
//   4 key slots of 86 bytes each, so the header is 370 bytes in total:
//     kdf_id u8 (0 = unused, 1 = Argon2id) | memory KiB u32 BE | iterations u32 BE | lanes u8
//     | salt (16) | nonce (12) | wrapped file key (32 bytes encrypted + 16-byte tag)
//   then the data chunks:  [u32 BE (final_flag << 31 | ciphertext_len)][AES-256-GCM ciphertext + tag]
//
//   file key  (FK)  random 256-bit key, unique to this file; encrypts the chunks
//   slot key  (KEK) Argon2id(password or key file bytes, the slot's salt and settings)
//   slot wrap       AES-256-GCM(KEK, slot nonce, FK, AAD = fixed header | slot index | slot bytes 0..25)
//   chunk nonce     4 zero bytes | chunk index u64 BE
//   chunk AAD       fixed header | final flag
//
// The chunk AAD covers only the fixed header and never the slots. That is what lets a
// password be changed by rewriting the slots alone, without touching the data.
// Slots are written body first and the kdf_id byte last, so an interrupted change leaves
// either the old slot or an unused one, never a half-valid slot.
//
// Format v2 (PBKDF2, no slots) and v1 (no header) files can still be decrypted.

static const uint8_t kMagic[4] = {'S', 'V', 'L', 'T'};
constexpr uint8_t  kVersion2 = 2;
constexpr uint8_t  kVersion3 = 3;
constexpr size_t   kHeaderLen2 = 4 + 1 + 4 + kSaltLen;               // 25
constexpr size_t   kFixedLen3 = 4 + 1 + 1 + 4 + 16;                  // 26
constexpr size_t   kSlotCount = 4;
constexpr size_t   kSlotSize = 1 + 4 + 4 + 1 + kSaltLen + kNonceLen + (kKeyLen + kTagLen);  // 86
constexpr size_t   kSlotParamsLen = 1 + 4 + 4 + 1 + kSaltLen;        // 26: bytes bound into the wrap AAD
constexpr size_t   kHeaderLen3 = kFixedLen3 + kSlotCount * kSlotSize;  // 370
constexpr uint32_t kMaxChunkSize = 16u * 1024 * 1024;
constexpr uint8_t  kKdfNone = 0;
constexpr uint8_t  kKdfArgon2id = 1;

static Argon2Params g_defaultKdf;
Argon2Params DefaultKdfParams() { return g_defaultKdf; }
void SetDefaultKdfParams(const Argon2Params& p) {
    if (ValidArgon2Params(p)) g_defaultKdf = p;
}

static void MakeNonce(uint64_t counter, uint8_t nonce[kNonceLen]) {
    std::memset(nonce, 0, kNonceLen);
    for (int i = 0; i < 8; i++) nonce[4 + i] = uint8_t(counter >> (8 * (7 - i)));
}

static std::vector<uint8_t> BuildAad(const uint8_t* header, size_t header_len, bool final_chunk) {
    std::vector<uint8_t> aad(header, header + header_len);
    aad.push_back(final_chunk ? 1 : 0);
    return aad;
}

static void PutU32(uint8_t* p, uint32_t v) {
    p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}
static uint32_t GetU32(const uint8_t* p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

// ---- key slots ----

static Argon2Params SlotParams(const uint8_t* slot) {
    Argon2Params p;
    p.memory_kib = GetU32(slot + 1);
    p.iterations = GetU32(slot + 5);
    p.lanes = slot[9];
    return p;
}

static std::vector<uint8_t> SlotAad(const uint8_t* fixed, size_t index, const uint8_t* slot) {
    std::vector<uint8_t> aad(fixed, fixed + kFixedLen3);
    aad.push_back((uint8_t)index);
    aad.insert(aad.end(), slot, slot + kSlotParamsLen);
    return aad;
}

// Builds one slot (kSlotSize bytes) that wraps `fk` under `secret`.
static void BuildSlot(const std::vector<uint8_t>& secret, const std::array<uint8_t, kKeyLen>& fk,
                      const uint8_t* fixed, size_t index, const Argon2Params& params, uint8_t* out) {
    auto salt = RandomBytes(kSaltLen);
    auto nonce = RandomBytes(kNonceLen);
    out[0] = kKdfArgon2id;
    PutU32(out + 1, params.memory_kib);
    PutU32(out + 5, params.iterations);
    out[9] = (uint8_t)params.lanes;
    std::memcpy(out + 10, salt.data(), kSaltLen);

    auto kek = DeriveKeyArgon2id(secret, salt.data(), salt.size(), params);
    auto aad = SlotAad(fixed, index, out);
    auto wrapped = AesGcmEncrypt(kek, nonce.data(), fk.data(), fk.size(), aad.data(), aad.size());
    SecureZero(kek.data(), kek.size());

    std::memcpy(out + kSlotParamsLen, nonce.data(), kNonceLen);
    std::memcpy(out + kSlotParamsLen + kNonceLen, wrapped.data(), kKeyLen + kTagLen);
}

static void FillUnusedSlot(uint8_t* out) {
    auto r = RandomBytes(kSlotSize);
    std::memcpy(out, r.data(), kSlotSize);
    out[0] = kKdfNone;
}

// Tries every slot with `secret`. On success returns true with the file key and the slot used.
static bool UnlockV3(const std::vector<uint8_t>& secret, const uint8_t* header,
                     std::array<uint8_t, kKeyLen>& fk, int& slot_index, std::string& err) {
    bool any_used = false, any_unsupported = false;
    // The settings come from the file, before the password can be checked. One slot at the
    // limits is allowed, but a file may not stack several of them to tie the computer up.
    uint64_t total_cost = 0;
    for (size_t i = 0; i < kSlotCount; i++) {
        const uint8_t* slot = header + kFixedLen3 + i * kSlotSize;
        if (slot[0] != kKdfArgon2id) continue;
        Argon2Params sp = SlotParams(slot);
        if (ValidArgon2Params(sp)) total_cost += (uint64_t)sp.memory_kib * sp.iterations;
    }
    if (total_cost > kArgonMaxTotalCost) {
        err = "This file asks for unusually expensive unlocking settings, so it was not opened. "
              "Files made by this program never do this; the file may have been crafted or damaged.";
        return false;
    }
    for (size_t i = 0; i < kSlotCount; i++) {
        const uint8_t* slot = header + kFixedLen3 + i * kSlotSize;
        if (slot[0] != kKdfArgon2id) continue;
        any_used = true;
        Argon2Params p = SlotParams(slot);
        if (!ValidArgon2Params(p)) { any_unsupported = true; continue; }

        auto kek = DeriveKeyArgon2id(secret, slot + 10, kSaltLen, p);  // may throw (not enough memory)
        auto aad = SlotAad(header, i, slot);
        try {
            auto key = AesGcmDecrypt(kek, slot + kSlotParamsLen, slot + kSlotParamsLen + kNonceLen,
                                     kKeyLen + kTagLen, aad.data(), aad.size());
            std::memcpy(fk.data(), key.data(), kKeyLen);
            SecureZero(key.data(), key.size());
            SecureZero(kek.data(), kek.size());
            slot_index = (int)i;
            return true;
        } catch (const std::exception&) {
            SecureZero(kek.data(), kek.size());
        }
    }
    if (!any_used) err = "This file has no usable key slot.";
    else if (any_unsupported)
        err = "This file asks for key settings outside the supported limits (or the header was modified).";
    else err = "Decryption failed: incorrect password/key file, or the data was modified.";
    return false;
}

// ---- text encryption ------------------------------------------------------
//
// Text format (current): base64 of
//   prefix (30 bytes): "SVTX" | 0x02 | memory KiB u32 | iterations u32 | lanes u8 | salt (16)
//   nonce (12) | AES-256-GCM ciphertext + tag, with the prefix as authenticated data
// The older format (salt | nonce | ciphertext, PBKDF2) is still readable.

static const uint8_t kTextMagic[4] = {'S', 'V', 'T', 'X'};
constexpr uint8_t kTextVersion = 2;
constexpr size_t kTextPrefixLen = 4 + 1 + 4 + 4 + 1 + kSaltLen;  // 30

std::string EncryptText(const std::vector<uint8_t>& secret, const std::string& plaintext) {
    if (secret.empty()) throw std::runtime_error("The password or key file is empty.");
    auto salt = RandomBytes(kSaltLen);
    auto nonce = RandomBytes(kNonceLen);
    uint8_t prefix[kTextPrefixLen];
    std::memcpy(prefix, kTextMagic, 4);
    prefix[4] = kTextVersion;
    PutU32(prefix + 5, g_defaultKdf.memory_kib);
    PutU32(prefix + 9, g_defaultKdf.iterations);
    prefix[13] = (uint8_t)g_defaultKdf.lanes;
    std::memcpy(prefix + 14, salt.data(), kSaltLen);

    auto key = DeriveKeyArgon2id(secret, salt.data(), salt.size(), g_defaultKdf);
    auto ct = AesGcmEncrypt(key, nonce.data(), reinterpret_cast<const uint8_t*>(plaintext.data()),
                            plaintext.size(), prefix, kTextPrefixLen);
    SecureZero(key.data(), key.size());

    std::vector<uint8_t> payload(prefix, prefix + kTextPrefixLen);
    payload.insert(payload.end(), nonce.begin(), nonce.end());
    payload.insert(payload.end(), ct.begin(), ct.end());
    return Base64Encode(payload);
}

std::string DecryptText(const std::vector<uint8_t>& secret, const std::string& payload_b64) {
    auto payload = Base64Decode(payload_b64);

    if (payload.size() >= 4 && std::memcmp(payload.data(), kTextMagic, 4) == 0) {
        if (payload.size() < kTextPrefixLen + kNonceLen + kTagLen)
            throw std::runtime_error("Malformed payload (too short).");
        if (payload[4] != kTextVersion)
            throw std::runtime_error("Unsupported text format version " + std::to_string((int)payload[4]) + ".");
        Argon2Params p;
        p.memory_kib = GetU32(payload.data() + 5);
        p.iterations = GetU32(payload.data() + 9);
        p.lanes = payload[13];
        if (!ValidArgon2Params(p))
            throw std::runtime_error("This text asks for key settings outside the supported limits.");
        auto key = DeriveKeyArgon2id(secret, payload.data() + 14, kSaltLen, p);
        const uint8_t* nonce = payload.data() + kTextPrefixLen;
        const uint8_t* ct = nonce + kNonceLen;
        size_t ct_len = payload.size() - kTextPrefixLen - kNonceLen;
        try {
            auto pt = AesGcmDecrypt(key, nonce, ct, ct_len, payload.data(), kTextPrefixLen);
            SecureZero(key.data(), key.size());
            return std::string(pt.begin(), pt.end());
        } catch (...) {
            SecureZero(key.data(), key.size());
            throw;
        }
    }

    // Older format: salt(16) | nonce(12) | ciphertext+tag, PBKDF2 key
    if (payload.size() < kSaltLen + kNonceLen + kTagLen)
        throw std::runtime_error("Malformed payload (too short).");
    const uint8_t* salt = payload.data();
    const uint8_t* nonce = payload.data() + kSaltLen;
    const uint8_t* ct = payload.data() + kSaltLen + kNonceLen;
    size_t ct_len = payload.size() - kSaltLen - kNonceLen;
    auto key = DeriveKey(secret, salt, kSaltLen);
    auto pt = AesGcmDecrypt(key, nonce, ct, ct_len);
    SecureZero(key.data(), key.size());
    return std::string(pt.begin(), pt.end());
}

// ---- encrypt ----

void EncryptFile(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                  VaultJob& job) {
    if (secret.empty()) { job.SetResult(false, "The password or key file is empty."); return; }
    std::error_code ec;
    uint64_t total_size = fs::file_size(in, ec);
    if (ec) { job.SetResult(false, "Could not stat input file: " + ec.message()); return; }

    // Write to a temp name and rename on success, so a failed run never leaves
    // a half-written file under the real name. The temp name is unpredictable and created
    // exclusively, so nobody can pre-plant a link there.
    TempFile part;
    if (!part.Reserve(out.parent_path(), out.filename().string() + ".", ".part", false)) {
        job.SetResult(false, "Could not open input/output file.");
        return;
    }
    const fs::path tmp = part.path();

    std::ifstream fin(in, std::ios::binary);
    std::ofstream fout(tmp, std::ios::binary);
    if (!fin || !fout) { job.SetResult(false, "Could not open input/output file."); return; }

    try {
        uint8_t header[kHeaderLen3];
        std::memcpy(header, kMagic, 4);
        header[4] = kVersion3;
        header[5] = 0;
        PutU32(header + 6, (uint32_t)kChunkSize);
        auto file_id = RandomBytes(16);
        std::memcpy(header + 10, file_id.data(), 16);

        auto fk_vec = RandomBytes(kKeyLen);
        std::array<uint8_t, kKeyLen> fk{};
        std::memcpy(fk.data(), fk_vec.data(), kKeyLen);
        SecureZero(fk_vec.data(), fk_vec.size());

        BuildSlot(secret, fk, header, 0, g_defaultKdf, header + kFixedLen3);
        for (size_t i = 1; i < kSlotCount; i++) FillUnusedSlot(header + kFixedLen3 + i * kSlotSize);
        fout.write(reinterpret_cast<const char*>(header), kHeaderLen3);

        std::vector<uint8_t> chunk(kChunkSize);
        uint64_t counter = 0, processed = 0;
        bool final_chunk = false;
        while (!final_chunk) {
            ThrowIfCancelled(job);
            fin.read(reinterpret_cast<char*>(chunk.data()), (std::streamsize)kChunkSize);
            size_t got = (size_t)fin.gcount();
            if (fin.bad()) throw std::runtime_error("Read error on input file.");
            final_chunk = (fin.peek() == std::ifstream::traits_type::eof());

            uint8_t nonce[kNonceLen];
            MakeNonce(counter, nonce);
            auto aad = BuildAad(header, kFixedLen3, final_chunk);
            auto enc = AesGcmEncrypt(fk, nonce, chunk.data(), got, aad.data(), aad.size());

            uint8_t word[4];
            PutU32(word, (uint32_t)enc.size() | (final_chunk ? 0x80000000u : 0u));
            fout.write(reinterpret_cast<const char*>(word), 4);
            fout.write(reinterpret_cast<const char*>(enc.data()), (std::streamsize)enc.size());

            counter++;
            processed += got;
            job.progress = total_size > 0 ? (float)((double)processed / (double)total_size) : 1.0f;
        }
        SecureZero(fk.data(), fk.size());
        fout.flush();
        if (!fout) throw std::runtime_error("Write failed (disk full?).");
        fout.close();
        fin.close();

        fs::remove(out, ec);
        fs::rename(tmp, out);
        part.Release();
        job.progress = 1.0f;
        job.SetResult(true, "File encrypted successfully.", out.string());
    } catch (const std::exception& e) {
        fout.close();
        std::error_code rm_ec;
        fs::remove(tmp, rm_ec);
        job.SetResult(false, FailText("Encryption failed: ", e));
    }
}

// ---- decrypt ----

using Sink = std::function<void(const uint8_t*, size_t)>;

// Reads and verifies the data chunks (shared by v2 and v3). `aad_header` is the part of the
// header every chunk is bound to.
static void DecryptChunks(const std::array<uint8_t, kKeyLen>& key, const uint8_t* aad_header,
                          size_t aad_len, uint32_t chunk_size, std::ifstream& fin,
                          uint64_t total_size, uint64_t start_pos, const Sink& sink, VaultJob& job) {
    const size_t max_ct = (size_t)chunk_size + kTagLen;
    uint64_t counter = 0, processed = start_pos;
    bool saw_final = false;
    while (true) {
        ThrowIfCancelled(job);
        uint8_t word[4];
        fin.read(reinterpret_cast<char*>(word), 4);
        std::streamsize got = fin.gcount();
        if (got == 0) break;  // clean end of file
        if (got < 4) throw std::runtime_error("Corrupted file (truncated chunk header).");
        if (saw_final)
            throw std::runtime_error("Unexpected data after the final chunk - the file was modified.");

        uint32_t w = GetU32(word);
        bool final_chunk = (w & 0x80000000u) != 0;
        size_t ct_len = (size_t)(w & 0x7FFFFFFFu);
        if (ct_len < kTagLen || ct_len > max_ct)
            throw std::runtime_error("Corrupted file (bad chunk length).");
        if (!final_chunk && ct_len != max_ct)
            throw std::runtime_error("Corrupted file (short non-final chunk).");

        std::vector<uint8_t> ct(ct_len);
        fin.read(reinterpret_cast<char*>(ct.data()), (std::streamsize)ct_len);
        if ((size_t)fin.gcount() != ct_len)
            throw std::runtime_error("Corrupted file (truncated chunk).");

        uint8_t nonce[kNonceLen];
        MakeNonce(counter, nonce);
        auto aad = BuildAad(aad_header, aad_len, final_chunk);
        auto pt = AesGcmDecrypt(key, nonce, ct.data(), ct.size(), aad.data(), aad.size());
        sink(pt.data(), pt.size());

        saw_final = final_chunk;
        counter++;
        processed += 4 + ct_len;
        job.progress = total_size > 0
                            ? std::min(1.0f, (float)((double)processed / (double)total_size))
                            : 1.0f;
    }
    if (!saw_final)
        throw std::runtime_error("File is truncated (the final chunk is missing).");
}

static void DecryptStreamV3(const std::vector<uint8_t>& secret, std::ifstream& fin,
                            const uint8_t* header, uint64_t total_size, const Sink& sink, VaultJob& job) {
    uint32_t chunk_size = GetU32(header + 6);
    if (chunk_size == 0 || chunk_size > kMaxChunkSize) throw std::runtime_error("Corrupted file header.");

    std::array<uint8_t, kKeyLen> fk{};
    int slot = -1;
    std::string err;
    if (!UnlockV3(secret, header, fk, slot, err)) throw std::runtime_error(err);
    try {
        DecryptChunks(fk, header, kFixedLen3, chunk_size, fin, total_size, kHeaderLen3, sink, job);
    } catch (...) {
        SecureZero(fk.data(), fk.size());
        throw;
    }
    SecureZero(fk.data(), fk.size());
}

static void DecryptStreamV2(const std::vector<uint8_t>& secret, std::ifstream& fin,
                            const uint8_t* header, uint64_t total_size, const Sink& sink, VaultJob& job) {
    uint32_t chunk_size = GetU32(header + 5);
    if (chunk_size == 0 || chunk_size > kMaxChunkSize) throw std::runtime_error("Corrupted file header.");
    auto key = DeriveKey(secret, header + 9, kSaltLen);  // PBKDF2 (legacy)
    DecryptChunks(key, header, kHeaderLen2, chunk_size, fin, total_size, kHeaderLen2, sink, job);
    SecureZero(key.data(), key.size());
}

// Legacy v1: salt | [u32 len][nonce | ct+tag] ... (no ordering/truncation protection).
static void DecryptStreamV1(const std::vector<uint8_t>& secret, std::ifstream& fin,
                            uint64_t total_size, const Sink& sink, VaultJob& job) {
    uint8_t salt[kSaltLen];
    fin.read(reinterpret_cast<char*>(salt), kSaltLen);
    if (fin.gcount() < (std::streamsize)kSaltLen)
        throw std::runtime_error("Corrupted file header (salt missing).");

    auto key = DeriveKey(secret, salt, kSaltLen);
    uint64_t processed = kSaltLen;
    while (fin) {
        uint8_t lenbuf[4];
        fin.read(reinterpret_cast<char*>(lenbuf), 4);
        std::streamsize got_len = fin.gcount();
        if (got_len == 0) break;
        if (got_len < 4) throw std::runtime_error("Corrupted file (truncated length).");

        uint32_t plen = GetU32(lenbuf);
        if (plen < kNonceLen + kTagLen || plen > (1u << 20))
            throw std::runtime_error("Corrupted file (bad chunk length).");
        std::vector<uint8_t> payload(plen);
        fin.read(reinterpret_cast<char*>(payload.data()), plen);
        if ((uint32_t)fin.gcount() != plen)
            throw std::runtime_error("Corrupted file (truncated chunk).");

        auto pt = AesGcmDecrypt(key, payload.data(), payload.data() + kNonceLen,
                                payload.size() - kNonceLen);
        sink(pt.data(), pt.size());

        processed += 4 + plen;
        job.progress = total_size > 0
                            ? std::min(1.0f, (float)((double)processed / (double)total_size))
                            : 1.0f;
    }
    SecureZero(key.data(), key.size());
}

// Dispatches on the file's format version. `note` is filled for legacy formats.
static void DecryptAnyFormat(const std::vector<uint8_t>& secret, std::ifstream& fin, uint64_t total_size,
                             const Sink& sink, VaultJob& job, std::string& note) {
    uint8_t header[kHeaderLen3];
    fin.read(reinterpret_cast<char*>(header), kHeaderLen3);
    size_t got = (size_t)fin.gcount();

    if (got >= 5 && std::memcmp(header, kMagic, 4) == 0) {
        if (header[4] == kVersion3) {
            if (got < kHeaderLen3) throw std::runtime_error("Corrupted file header.");
            DecryptStreamV3(secret, fin, header, total_size, sink, job);
        } else if (header[4] == kVersion2) {
            if (got < kHeaderLen2) throw std::runtime_error("Corrupted file header.");
            fin.clear();
            fin.seekg((std::streamoff)kHeaderLen2);
            DecryptStreamV2(secret, fin, header, total_size, sink, job);
            note = " (older v2 file - encrypt it again to upgrade to the stronger v3 format)";
        } else {
            throw std::runtime_error("Unsupported file format version " +
                                     std::to_string((int)header[4]) + ".");
        }
    } else {
        fin.clear();
        fin.seekg(0);
        DecryptStreamV1(secret, fin, total_size, sink, job);
        note = " (legacy v1 file - re-encrypt it to get tamper and truncation protection)";
    }
}

void DecryptFile(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                  VaultJob& job) {
    std::error_code ec;
    uint64_t total_size = fs::file_size(in, ec);
    if (ec) { job.SetResult(false, "Could not stat input file: " + ec.message()); return; }

    TempFile part;  // unpredictable name, exclusive creation (see EncryptFile)
    if (!part.Reserve(out.parent_path(), out.filename().string() + ".", ".part", false)) {
        job.SetResult(false, "Could not open input/output file.");
        return;
    }
    const fs::path tmp = part.path();

    std::ifstream fin(in, std::ios::binary);
    std::ofstream fout(tmp, std::ios::binary);
    if (!fin || !fout) { job.SetResult(false, "Could not open input/output file."); return; }

    try {
        Sink writeOut = [&fout](const uint8_t* d, size_t n) {
            fout.write(reinterpret_cast<const char*>(d), (std::streamsize)n);
        };
        std::string note;
        DecryptAnyFormat(secret, fin, total_size, writeOut, job, note);

        fout.flush();
        if (!fout) throw std::runtime_error("Write failed (disk full?).");
        fout.close();
        fin.close();

        fs::remove(out, ec);
        fs::rename(tmp, out);
        part.Release();
        job.progress = 1.0f;
        job.SetResult(true, "File decrypted successfully." + note, out.string());
    } catch (const std::exception& e) {
        fout.close();
        std::error_code rm_ec;
        fs::remove(tmp, rm_ec);
        job.SetResult(false, std::string("Decryption failed: ") + e.what());
    }
}

// ---- changing passwords (v3 files: only the header is rewritten) ----

static bool ReadHeaderV3(std::fstream& f, uint8_t* header, std::string& err) {
    f.clear();
    f.seekg(0);
    f.read(reinterpret_cast<char*>(header), kHeaderLen3);
    size_t got = (size_t)f.gcount();
    if (got >= 5 && std::memcmp(header, kMagic, 4) == 0) {
        if (header[4] == kVersion3 && got == kHeaderLen3) return true;
        if (header[4] == kVersion2) {
            err = "This file uses the older v2 format, which cannot change its password in place. "
                  "Decrypt it and encrypt it again to upgrade it to v3.";
            return false;
        }
        err = "Unsupported or damaged file header.";
        return false;
    }
    err = "This is not a v3 SecureVault file. Older (v1) files cannot change their password in place; "
          "decrypt and encrypt again to upgrade.";
    return false;
}

static void WriteSlotAt(std::fstream& f, size_t index, const uint8_t* slot) {
    const std::streamoff off = (std::streamoff)(kFixedLen3 + index * kSlotSize);
    const uint8_t zero = kKdfNone;
    f.clear();
    f.seekp(off);
    f.write(reinterpret_cast<const char*>(&zero), 1);          // invalidate first (matters when overwriting)
    f.seekp(off + 1);
    f.write(reinterpret_cast<const char*>(slot + 1), (std::streamsize)(kSlotSize - 1));
    f.flush();
    f.seekp(off);
    f.write(reinterpret_cast<const char*>(slot), 1);           // the id byte last: now the slot is live
    f.flush();
    if (!f) throw std::runtime_error("Writing the file header failed.");
}

static void ClearSlotAt(std::fstream& f, size_t index) {
    const uint8_t zero = kKdfNone;
    f.clear();
    f.seekp((std::streamoff)(kFixedLen3 + index * kSlotSize));
    f.write(reinterpret_cast<const char*>(&zero), 1);
    f.flush();
    if (!f) throw std::runtime_error("Writing the file header failed.");
}

// Retires a slot for good: switch it off first, then overwrite the whole thing with random
// bytes. Clearing only the in-use byte would leave the wrapped file key in place, and anyone
// who still knew the old password could switch the slot back on.
static void ScrubSlotAt(std::fstream& f, size_t index) {
    ClearSlotAt(f, index);
    auto junk = RandomBytes(kSlotSize - 1);
    f.clear();
    f.seekp((std::streamoff)(kFixedLen3 + index * kSlotSize + 1));
    f.write(reinterpret_cast<const char*>(junk.data()), (std::streamsize)junk.size());
    f.flush();
    if (!f) throw std::runtime_error("Writing the file header failed.");
}

static int FreeSlot(const uint8_t* header) {
    for (size_t i = 0; i < kSlotCount; i++)
        if (header[kFixedLen3 + i * kSlotSize] == kKdfNone) return (int)i;
    return -1;
}

static int UsedSlots(const uint8_t* header) {
    int n = 0;
    for (size_t i = 0; i < kSlotCount; i++)
        if (header[kFixedLen3 + i * kSlotSize] != kKdfNone) n++;
    return n;
}

// Writes a new slot for `new_secret`, proves it unlocks the same file key, and returns the index.
static size_t WriteVerifiedSlot(std::fstream& f, const uint8_t* header, const std::array<uint8_t, kKeyLen>& fk,
                                size_t target, const std::vector<uint8_t>& new_secret, bool can_rollback) {
    uint8_t slot[kSlotSize];
    BuildSlot(new_secret, fk, header, target, g_defaultKdf, slot);
    WriteSlotAt(f, target, slot);

    uint8_t check[kHeaderLen3];
    std::string err;
    std::array<uint8_t, kKeyLen> fk2{};
    int idx2 = -1;
    bool ok = ReadHeaderV3(f, check, err) && UnlockV3(new_secret, check, fk2, idx2, err) &&
              fk2 == fk && idx2 == (int)target;
    SecureZero(fk2.data(), fk2.size());
    if (!ok) {
        if (can_rollback) ClearSlotAt(f, target);
        throw std::runtime_error("Could not verify the new key after writing it; nothing was changed.");
    }
    return target;
}

OpResult ChangeSecret(const std::vector<uint8_t>& old_secret, const std::vector<uint8_t>& new_secret,
                      const fs::path& file) {
    if (new_secret.empty()) return {false, "The new password or key file is empty."};
    try {
        std::fstream f(file, std::ios::in | std::ios::out | std::ios::binary);
        if (!f) return {false, "Could not open the file for writing."};
        uint8_t header[kHeaderLen3];
        std::string err;
        if (!ReadHeaderV3(f, header, err)) return {false, err};

        std::array<uint8_t, kKeyLen> fk{};
        int old_idx = -1;
        if (!UnlockV3(old_secret, header, fk, old_idx, err)) return {false, "The current password or key file is wrong."};

        int free_idx = FreeSlot(header);
        size_t target = free_idx >= 0 ? (size_t)free_idx : (size_t)old_idx;  // all slots used: replace in place
        WriteVerifiedSlot(f, header, fk, target, new_secret, free_idx >= 0);
        if (target != (size_t)old_idx) ScrubSlotAt(f, (size_t)old_idx);
        SecureZero(fk.data(), fk.size());
        return {true, "Password changed. Only the file's header was rewritten, so the data was not touched."};
    } catch (const std::exception& e) {
        return {false, e.what()};
    }
}

OpResult AddKeySlot(const std::vector<uint8_t>& existing_secret, const std::vector<uint8_t>& added_secret,
                    const fs::path& file) {
    if (added_secret.empty()) return {false, "The password or key file to add is empty."};
    try {
        std::fstream f(file, std::ios::in | std::ios::out | std::ios::binary);
        if (!f) return {false, "Could not open the file for writing."};
        uint8_t header[kHeaderLen3];
        std::string err;
        if (!ReadHeaderV3(f, header, err)) return {false, err};

        std::array<uint8_t, kKeyLen> fk{};
        int idx = -1;
        if (!UnlockV3(existing_secret, header, fk, idx, err)) return {false, "The current password or key file is wrong."};
        int free_idx = FreeSlot(header);
        if (free_idx < 0) { SecureZero(fk.data(), fk.size()); return {false, "All 4 key slots are in use. Remove one first."}; }
        WriteVerifiedSlot(f, header, fk, (size_t)free_idx, added_secret, true);
        SecureZero(fk.data(), fk.size());
        return {true, "Added another way to unlock the file."};
    } catch (const std::exception& e) {
        return {false, e.what()};
    }
}

OpResult RemoveKeySlot(const std::vector<uint8_t>& secret, const fs::path& file) {
    try {
        std::fstream f(file, std::ios::in | std::ios::out | std::ios::binary);
        if (!f) return {false, "Could not open the file for writing."};
        uint8_t header[kHeaderLen3];
        std::string err;
        if (!ReadHeaderV3(f, header, err)) return {false, err};

        std::array<uint8_t, kKeyLen> fk{};
        int idx = -1;
        if (!UnlockV3(secret, header, fk, idx, err)) return {false, "That password or key file does not unlock this file."};
        SecureZero(fk.data(), fk.size());
        if (UsedSlots(header) <= 1) return {false, "That is the only way to unlock this file, so it cannot be removed."};
        ScrubSlotAt(f, (size_t)idx);
        return {true, "Removed that password or key file from the file."};
    } catch (const std::exception& e) {
        return {false, e.what()};
    }
}

// ---- folder archive (simple recursive path+size+bytes container) ---------
// Format per entry: [u16 path_len][path bytes, '/'-separated, utf-8]
//                    [u64 file_size][file bytes]
// Terminated by a path_len of 0.

static void WriteU16(std::ofstream& f, uint16_t v) {
    uint8_t b[2] = {uint8_t(v >> 8), uint8_t(v)};
    f.write(reinterpret_cast<const char*>(b), 2);
}
static void WriteU64(std::ofstream& f, uint64_t v) {
    uint8_t b[8];
    for (int i = 0; i < 8; i++) b[i] = uint8_t(v >> (8 * (7 - i)));
    f.write(reinterpret_cast<const char*>(b), 8);
}
// Reads exactly n bytes. False if the archive ends early.
static bool ReadExact(std::ifstream& f, void* dst, uint64_t n) {
    f.read(static_cast<char*>(dst), (std::streamsize)n);
    return (uint64_t)f.gcount() == n;
}

// Checks one entry name from an archive. Returns an empty string if it is fine.
static std::string CheckEntryName(const std::string& rel) {
    if (rel.empty()) return "an entry has no name";
    if (rel.find('\0') != std::string::npos) return "an entry name contains a null character";
    fs::path relp(rel);
    if (relp.is_absolute() || relp.has_root_name() || relp.has_root_directory())
        return "an entry name is an absolute path";
    for (const auto& part : relp) {
        if (part == "..") return "an entry name goes up a folder";
#if defined(_WIN32)
        if (part.string().find(':') != std::string::npos) return "an entry name contains a colon";
#endif
    }
    return "";
}

void EncryptFolder(const std::vector<uint8_t>& secret, const fs::path& folder,
                    const fs::path& out, VaultJob& job) {
    try {
        if (secret.empty()) throw std::runtime_error("The password or key file is empty.");
        fs::path abs_folder = fs::absolute(folder);
        if (IsLinkLike(abs_folder))
            throw std::runtime_error("The selected folder is a link. Choose the real folder instead.");

        // Links are refused rather than followed: a link inside the folder could point to a file
        // anywhere on the computer, and that file would silently end up in the archive.
        std::vector<fs::path> files;
        for (auto it = fs::recursive_directory_iterator(abs_folder); it != fs::recursive_directory_iterator(); ++it) {
            if (IsLinkLike(it->path()))
                throw std::runtime_error("The folder contains a link (" +
                                         fs::relative(it->path(), abs_folder).generic_string() +
                                         "). Links are not supported because they can point outside the folder. "
                                         "Remove it or replace it with the real file, then try again.");
            std::error_code sec;
            if (it->symlink_status(sec).type() == fs::file_type::regular) files.push_back(it->path());
        }

        TempFile temp;
        if (!temp.Reserve(fs::temp_directory_path(), "securevault_archive_", ".bin", true))
            throw std::runtime_error("Could not create a temporary file.");

        {
            std::ofstream fout(temp.path(), std::ios::binary);
            if (!fout) throw std::runtime_error("Could not create temporary archive.");
            size_t n = files.size(), i = 0;
            std::vector<char> buf(kChunkSize);
            for (auto& fp : files) {
                ThrowIfCancelled(job);
                std::string rel = fs::relative(fp, abs_folder).generic_string();
                if (rel.empty() || rel.size() > 65535)
                    throw std::runtime_error("A file name in the folder is too long to store.");
                WriteU16(fout, (uint16_t)rel.size());
                fout.write(rel.data(), (std::streamsize)rel.size());

                std::error_code fec;
                uint64_t fsize = fs::file_size(fp, fec);
                if (fec) throw std::runtime_error("Could not read the size of " + rel);
                WriteU64(fout, fsize);

                std::ifstream fin(fp, std::ios::binary);
                if (!fin) throw std::runtime_error("Could not open " + rel);
                uint64_t remaining = fsize;
                while (remaining > 0) {
                    ThrowIfCancelled(job);
                    std::streamsize to_read = (std::streamsize)std::min<uint64_t>(remaining, kChunkSize);
                    if (!ReadExact(fin, buf.data(), (uint64_t)to_read))
                        throw std::runtime_error(rel + " changed while it was being read. Try again.");
                    fout.write(buf.data(), to_read);
                    if (!fout) throw std::runtime_error("Write failed (disk full?).");
                    remaining -= (uint64_t)to_read;
                }
                i++;
                job.progress = n > 0 ? 0.3f * ((float)i / (float)n) : 0.3f;  // archiving = first 30%
            }
            WriteU16(fout, 0);  // terminator
            fout.flush();
            if (!fout) throw std::runtime_error("Write failed (disk full?).");
        }

        // Encrypt the archive; remaining 70% of progress comes from EncryptFile.
        VaultJob sub;
        sub.parent = &job;
        EncryptFile(secret, temp.path(), out, sub);
        job.progress = 0.3f + 0.7f * sub.progress.load();
        temp.Cleanup();

        if (sub.ok) {
            job.progress = 1.0f;
            job.SetResult(true, "Folder archived and encrypted successfully.", out.string());
        } else {
            job.SetResult(false, sub.result_text);
        }
    } catch (const std::exception& e) {
        job.SetResult(false, FailText("Folder encryption failed: ", e));
    }
}

void RestoreArchiveFile(const fs::path& archive, const fs::path& out_folder, VaultJob& job) {
    try {
        fs::create_directories(out_folder);
        std::error_code sec;
        const uint64_t archive_size = fs::file_size(archive, sec);
        if (sec) throw std::runtime_error("Could not reopen decrypted archive.");
        std::ifstream fin(archive, std::ios::binary);
        if (!fin) throw std::runtime_error("Could not reopen decrypted archive.");

        const char* kCorrupt = "The archive is damaged or was not made by this program.";
        uint64_t pos = 0;  // bytes consumed so far; every length is checked against what is really left
        std::vector<char> buf(kChunkSize);
        while (true) {
            uint8_t b2[2];
            if (archive_size - pos < 2 || !ReadExact(fin, b2, 2)) throw std::runtime_error(kCorrupt);
            pos += 2;
            uint16_t path_len = (uint16_t(b2[0]) << 8) | b2[1];
            if (path_len == 0) break;  // explicit terminator

            if (archive_size - pos < (uint64_t)path_len + 8) throw std::runtime_error(kCorrupt);
            std::string rel(path_len, '\0');
            uint8_t b8[8];
            if (!ReadExact(fin, rel.data(), path_len) || !ReadExact(fin, b8, 8)) throw std::runtime_error(kCorrupt);
            pos += (uint64_t)path_len + 8;
            uint64_t fsize = 0;
            for (int i = 0; i < 8; i++) fsize = (fsize << 8) | b8[i];
            // A file cannot be larger than what is left of the archive. This also stops a crafted
            // size from making the loop below write forever.
            if (fsize > archive_size - pos) throw std::runtime_error(kCorrupt);

            std::string why = CheckEntryName(rel);
            if (!why.empty()) throw std::runtime_error("Archive contains an unsafe entry (" + why + ").");
            fs::path relp(rel);

            // Walk down from the chosen folder one level at a time. Nothing on the way may be a
            // link: a link already sitting in the destination could lead anywhere.
            fs::path cur = out_folder;
            fs::path parent = relp.parent_path();
            for (const auto& part : parent) {
                cur /= part;
                std::error_code e1;
                fs::file_status st = fs::symlink_status(cur, e1);
                if (st.type() == fs::file_type::not_found) {
                    if (!fs::create_directory(cur, e1)) throw std::runtime_error("Could not create a folder for " + rel);
                } else if (IsLinkLike(cur) || st.type() != fs::file_type::directory) {
                    throw std::runtime_error("Refusing to extract " + rel + ": a link or file is in the way inside the destination folder.");
                }
            }
            fs::path dest = cur / relp.filename();
            {
                std::error_code e2;
                fs::file_status dst = fs::symlink_status(dest, e2);
                if (dst.type() != fs::file_type::not_found && (IsLinkLike(dest) || dst.type() != fs::file_type::regular))
                    throw std::runtime_error("Refusing to overwrite " + rel + ": it is a link or not a regular file.");
            }

            ThrowIfCancelled(job);
            std::ofstream fout(dest, std::ios::binary);
            if (!fout) throw std::runtime_error("Could not create " + rel);
            uint64_t remaining = fsize;
            while (remaining > 0) {
                std::streamsize to_read = (std::streamsize)std::min<uint64_t>(remaining, kChunkSize);
                if (!ReadExact(fin, buf.data(), (uint64_t)to_read)) throw std::runtime_error(kCorrupt);
                fout.write(buf.data(), to_read);
                if (!fout) throw std::runtime_error("Write failed (disk full?).");
                remaining -= (uint64_t)to_read;
            }
            fout.flush();
            fout.close();
            if (fout.fail()) throw std::runtime_error("Write failed (disk full?).");
            pos += fsize;
            job.progress = std::min(1.0f, job.progress.load() + 0.02f);
        }
        if (pos != archive_size) throw std::runtime_error(kCorrupt);  // nothing may follow the terminator

        fin.close();
        job.progress = 1.0f;
        job.SetResult(true, "Folder restored successfully.", out_folder.string());
    } catch (const CancelledError&) {
        job.SetResult(false, "Cancelled. Files already restored were left in the destination folder.");
    } catch (const std::exception& e) {
        job.SetResult(false, std::string("Folder decryption failed: ") + e.what());
    }
}

void DecryptFolder(const std::vector<uint8_t>& secret, const fs::path& archive,
                    const fs::path& out_folder, VaultJob& job) {
    try {
        TempFile temp;
        if (!temp.Reserve(fs::temp_directory_path(), "securevault_restore_", ".bin", true))
            throw std::runtime_error("Could not create a temporary file.");

        VaultJob sub;
        sub.parent = &job;
        DecryptFile(secret, archive, temp.path(), sub);
        job.progress = 0.6f * sub.progress.load();
        if (!sub.ok) {
            std::string why; { std::lock_guard<std::mutex> lk(sub.result_mutex); why = sub.result_text; }
            job.SetResult(false, why);
            return;
        }
        RestoreArchiveFile(temp.path(), out_folder, job);  // sets the final result
        temp.Cleanup();
    } catch (const std::exception& e) {
        job.SetResult(false, std::string("Folder decryption failed: ") + e.what());
    }
}

// ---- inspect / verify -----------------------------------------------------

struct WalkResult {
    uint64_t chunks = 0;
    bool saw_final = false;
    std::string problem;
};

// Walks the chunk headers from start_pos to the end of the file without decrypting anything.
static WalkResult WalkChunks(std::ifstream& fin, uint64_t start_pos, uint64_t file_size, uint32_t chunk_size) {
    WalkResult r;
    const uint64_t max_ct = (uint64_t)chunk_size + kTagLen;
    uint64_t pos = start_pos;
    while (pos < file_size) {
        if (r.saw_final) { r.problem = "extra data after the final chunk"; break; }
        if (pos + 4 > file_size) { r.problem = "a chunk header is cut short"; break; }
        fin.clear();
        fin.seekg((std::streamoff)pos);
        uint8_t word[4];
        fin.read(reinterpret_cast<char*>(word), 4);
        uint32_t w = GetU32(word);
        bool fin_flag = (w & 0x80000000u) != 0;
        uint64_t ct_len = w & 0x7FFFFFFFu;
        if (ct_len < kTagLen || ct_len > max_ct) { r.problem = "a chunk has an invalid length"; break; }
        if (!fin_flag && ct_len != max_ct) { r.problem = "a non-final chunk is the wrong size"; break; }
        if (pos + 4 + ct_len > file_size) { r.problem = "the last chunk is cut short"; break; }
        pos += 4 + ct_len;
        r.chunks++;
        r.saw_final = fin_flag;
    }
    if (r.problem.empty() && !r.saw_final) r.problem = "the final chunk is missing (file is truncated)";
    return r;
}

FileInfo InspectFile(const fs::path& path) {
    FileInfo info;
    std::error_code ec;
    info.file_size = fs::file_size(path, ec);
    if (ec) { info.summary = "Could not read the file: " + ec.message(); return info; }
    std::ifstream fin(path, std::ios::binary);
    if (!fin) { info.summary = "Could not open the file."; return info; }
    info.readable = true;

    uint8_t header[kHeaderLen3];
    fin.read(reinterpret_cast<char*>(header), kHeaderLen3);
    size_t got = (size_t)fin.gcount();

    if (got >= 5 && std::memcmp(header, kMagic, 4) == 0) {
        const uint8_t ver = header[4];
        if (ver != kVersion2 && ver != kVersion3) {
            info.summary = "SecureVault file, but format version " + std::to_string((int)ver) +
                           " is not supported by this build.";
            return info;
        }
        const size_t hlen = ver == kVersion3 ? kHeaderLen3 : kHeaderLen2;
        info.version = ver;
        if (got < hlen) { info.summary = "Format v" + std::to_string((int)ver) + ", but the header is cut short."; return info; }
        info.chunk_size = GetU32(header + (ver == kVersion3 ? 6 : 5));
        if (info.chunk_size == 0 || info.chunk_size > kMaxChunkSize) {
            info.summary = "Format v" + std::to_string((int)ver) + ", but the header is corrupted (bad chunk size).";
            return info;
        }

        std::string slots_line;
        if (ver == kVersion3) {
            info.key_slots = UsedSlots(header);
            for (size_t i = 0; i < kSlotCount; i++) {
                const uint8_t* slot = header + kFixedLen3 + i * kSlotSize;
                if (slot[0] == kKdfArgon2id) { info.kdf = SlotParams(slot); break; }
            }
            slots_line = "Key slots: " + std::to_string(info.key_slots) + " of " + std::to_string(kSlotCount) +
                         " in use (Argon2id, " + std::to_string(info.kdf.memory_kib / 1024) + " MiB, " +
                         std::to_string(info.kdf.iterations) + " passes)\n";
        }

        WalkResult w = WalkChunks(fin, hlen, info.file_size, info.chunk_size);
        info.chunks = w.chunks;
        info.structure_ok = w.problem.empty();
        info.summary = std::string("Format: SecureVault v") + std::to_string((int)ver) +
                       (ver == kVersion3 ? " (Argon2id key slots, authenticated chunks)"
                                         : " (older: PBKDF2, authenticated chunks)") + "\n" +
                       "Size: " + std::to_string(info.file_size) + " bytes\n" + slots_line +
                       "Chunks: " + std::to_string(info.chunks) + " (up to " +
                       std::to_string(info.chunk_size) + " bytes each)\n" +
                       "Structure: " + (info.structure_ok ? std::string("complete, with a final chunk")
                                                           : "PROBLEM - " + w.problem) + "\n" +
                       (info.structure_ok
                            ? "Use Verify with the password or key file to check the contents are genuine."
                            : "This file will not decrypt.");
        if (info.structure_ok && ver == kVersion2)
            info.summary += "\nThis is an older format. Decrypt and encrypt it again to upgrade to v3.";
        return info;
    }

    // Not v2/v3: see whether it parses as a legacy v1 file (salt, then length-prefixed chunks).
    info.version = 1;
    std::string problem;
    if (info.file_size < kSaltLen + 4) {
        info.version = 0;
        info.summary = "Not a SecureVault file (too short).";
        return info;
    }
    uint64_t pos = kSaltLen;
    while (pos < info.file_size) {
        if (pos + 4 > info.file_size) { problem = "a chunk header is cut short"; break; }
        fin.clear();
        fin.seekg((std::streamoff)pos);
        uint8_t lenbuf[4];
        fin.read(reinterpret_cast<char*>(lenbuf), 4);
        uint32_t plen = GetU32(lenbuf);
        if (plen < kNonceLen + kTagLen || plen > (1u << 20)) { problem = "a chunk has an invalid length"; break; }
        if (pos + 4 + plen > info.file_size) { problem = "the last chunk is cut short"; break; }
        pos += 4 + plen;
        info.chunks++;
    }
    if (!problem.empty() || info.chunks == 0) {
        info.version = 0;
        info.summary = "Not a recognisable SecureVault file" +
                       (problem.empty() ? std::string(".") : " (" + problem + ").");
        return info;
    }
    info.structure_ok = true;
    info.summary = "Format: legacy v1 (from SecureVault 1.0)\n"
                   "Size: " + std::to_string(info.file_size) + " bytes\n"
                   "Chunks: " + std::to_string(info.chunks) + "\n"
                   "Legacy files cannot detect truncation or reordering. Decrypt and re-encrypt\n"
                   "the file to upgrade it to v3.";
    return info;
}

void VerifyFile(const std::vector<uint8_t>& secret, const fs::path& path, VaultJob& job) {
    std::error_code ec;
    uint64_t total_size = fs::file_size(path, ec);
    if (ec) { job.SetResult(false, "Could not read the file: " + ec.message()); return; }
    std::ifstream fin(path, std::ios::binary);
    if (!fin) { job.SetResult(false, "Could not open the file."); return; }

    try {
        uint64_t bytes = 0;
        Sink count = [&bytes](const uint8_t*, size_t n) { bytes += n; };
        std::string note;
        DecryptAnyFormat(secret, fin, total_size, count, job, note);
        job.progress = 1.0f;
        job.SetResult(true, "Verified: every chunk authenticates" + note + ". The file holds " +
                                std::to_string(bytes) + " bytes of data.");
    } catch (const std::exception& e) {
        job.SetResult(false, FailText("Verification failed: ", e));
    }
}

// ---- hashing ---------------------------------------------------------------

std::string HashFile(const fs::path& path, HashAlgo algo, VaultJob& job) {
    std::error_code ec;
    uint64_t total_size = fs::file_size(path, ec);
    if (ec) { job.SetResult(false, "File not found."); return ""; }

    std::ifstream fin(path, std::ios::binary);
    if (!fin) { job.SetResult(false, "Could not open file."); return ""; }

    try {
        Hasher hasher(algo);
        std::vector<char> buf(kChunkSize);
        uint64_t processed = 0;
        while (fin) {
            ThrowIfCancelled(job);
            fin.read(buf.data(), kChunkSize);
            std::streamsize got = fin.gcount();
            if (got <= 0) break;
            hasher.Update(reinterpret_cast<const uint8_t*>(buf.data()), (size_t)got);
            processed += (uint64_t)got;
            job.progress = total_size > 0 ? (float)((double)processed / (double)total_size) : 1.0f;
        }
        job.progress = 1.0f;
        std::string hex = hasher.FinalizeHex();
        job.SetResult(true, hex);
        return hex;
    } catch (const std::exception& e) {
        job.SetResult(false, FailText("Hashing failed: ", e));
        return "";
    }
}

// ---- shredding ---------------------------------------------------------------

void ShredFile(const fs::path& path, int passes, VaultJob& job) {
    std::error_code ec;
    fs::file_status lst = fs::symlink_status(path, ec);
    if (ec || lst.type() == fs::file_type::not_found) return;
    // A link is removed, never followed: overwriting what it points to would destroy a file
    // the person never chose.
    if (IsLinkLike(path)) { fs::remove(path, ec); return; }
    if (lst.type() != fs::file_type::regular)
        throw std::runtime_error("Not a regular file, so it was not shredded: " + path.string());
    uint64_t size = fs::file_size(path, ec);
    uint64_t total_work = std::max<uint64_t>(size * (uint64_t)passes, 1);
    uint64_t completed = 0;

    std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
    if (!f) throw std::runtime_error("Could not open file for shredding: " + path.string());

    for (int pass = 0; pass < passes; pass++) {
        ThrowIfCancelled(job);  // between passes only: a half-overwritten file is no use to anyone
        f.seekp(0);
        uint64_t written = 0;
        while (written < size) {
            size_t chunk = (size_t)std::min<uint64_t>(kChunkSize, size - written);
            auto rnd = RandomBytes(chunk);
            f.write(reinterpret_cast<const char*>(rnd.data()), (std::streamsize)chunk);
            written += chunk;
            completed += chunk;
            job.progress = (float)((double)completed / (double)total_work);
        }
        f.flush();
    }
    f.close();
    fs::remove(path, ec);
}

void ShredPath(const fs::path& path, int passes, VaultJob& job) {
    try {
        std::error_code ec;
        fs::file_status top = fs::symlink_status(path, ec);
        if (ec || top.type() == fs::file_type::not_found) { job.SetResult(false, "Path does not exist."); return; }

        // The chosen path itself is a link: remove only the link.
        if (IsLinkLike(path)) {
            fs::remove(path, ec);
            job.progress = 1.0f;
            job.SetResult(true, "That path was a link. Only the link was removed; what it pointed to was not touched.");
            return;
        }

        size_t links_removed = 0;
        if (top.type() == fs::file_type::directory) {
            std::vector<fs::path> files, links, dirs;
            for (auto it = fs::recursive_directory_iterator(path); it != fs::recursive_directory_iterator(); ++it) {
                std::error_code sec;
                if (IsLinkLike(it->path())) { links.push_back(it->path()); continue; }
                fs::file_type t = it->symlink_status(sec).type();
                if (t == fs::file_type::regular) files.push_back(it->path());
                else if (t == fs::file_type::directory) dirs.push_back(it->path());
            }

            size_t n = files.size();
            for (size_t i = 0; i < n; i++) {
                ThrowIfCancelled(job);
                VaultJob sub;
                ShredFile(files[i], passes, sub);
                job.progress = n > 0 ? (float)i / (float)n : 1.0f;
            }
            // Links inside the folder are deleted as links. Their targets are never opened.
            for (auto& l : links) { fs::remove(l, ec); links_removed++; }
            std::sort(dirs.begin(), dirs.end(),
                      [](const fs::path& a, const fs::path& b) {
                          return a.string().size() > b.string().size();
                      });
            for (auto& d : dirs) fs::remove(d, ec);
            fs::remove(path, ec);
        } else {
            ShredFile(path, passes, job);
        }
        job.progress = 1.0f;
        std::string done = "Target permanently destroyed.";
        if (links_removed)
            done += " " + std::to_string(links_removed) + (links_removed == 1 ? " link" : " links") +
                    " inside it " + (links_removed == 1 ? "was" : "were") +
                    " removed without touching what they pointed to.";
        job.SetResult(true, done);
    } catch (const std::exception& e) {
        job.SetResult(false, FailText("Shred failed: ", e));
    }
}

namespace {

// Runs one stage of a multi-stage job on a private VaultJob, copying its progress into the
// parent job's progress range [lo, hi] while it runs. Returns the stage's success and message.
template <class Fn>
bool RunStage(VaultJob& parent, float lo, float hi, std::string& message, Fn fn, bool cancellable = true) {
    VaultJob sub;
    if (cancellable) sub.parent = &parent;
    std::atomic<bool> stop{false};
    std::thread forward([&]() {
        while (!stop.load()) {
            parent.progress = lo + (hi - lo) * sub.progress.load();
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
        }
    });
    try {
        fn(sub);
    } catch (const std::exception& e) {
        sub.SetResult(false, e.what());
    }
    stop = true;
    forward.join();
    parent.progress = hi;
    std::lock_guard<std::mutex> lk(sub.result_mutex);
    message = sub.result_text;
    return sub.ok.load();
}

bool PathIsInside(const fs::path& child, const fs::path& folder) {
    std::error_code ec;
    fs::path c = fs::weakly_canonical(child, ec);
    if (ec) return false;
    fs::path f = fs::weakly_canonical(folder, ec);
    if (ec) return false;
    auto ci = c.begin();
    for (auto fi = f.begin(); fi != f.end(); ++fi, ++ci)
        if (ci == c.end() || *ci != *fi) return false;
    return true;
}

}  // namespace

void EncryptAndShredOriginal(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                             int passes, VaultJob& job) {
    std::error_code ec;
    if (!fs::exists(in, ec)) { job.SetResult(false, "The original does not exist."); return; }
    const bool isDir = fs::is_directory(in, ec);
    if (isDir && PathIsInside(out, in)) {
        job.SetResult(false, "The output file would be inside the folder that is about to be destroyed. "
                             "Choose an output location outside it. Nothing was changed.");
        return;
    }

    std::string msg;
    bool ok = RunStage(job, 0.00f, 0.45f, msg, [&](VaultJob& j) {
        if (isDir) EncryptFolder(secret, in, out, j); else EncryptFile(secret, in, out, j);
    });
    if (!ok) { job.SetResult(false, "Not encrypted, original kept: " + msg); return; }

    ok = RunStage(job, 0.45f, 0.75f, msg, [&](VaultJob& j) { VerifyFile(secret, out, j); });
    if (!ok) {
        job.SetResult(false, "The new file did not check out, so the original was kept: " + msg);
        return;
    }

    // Once the new file is checked there is no going back, so this last stage is not cancellable.
    ok = RunStage(job, 0.75f, 1.00f, msg, [&](VaultJob& j) { ShredPath(in, passes, j); }, false);
    if (!ok) {
        job.SetResult(false, "Encrypted and checked, but the original could not be destroyed: " + msg, out.string());
        return;
    }
    job.SetResult(true, "Encrypted, checked, and permanently destroyed the original (" +
                            std::to_string(passes) + (passes == 1 ? " pass)." : " passes)."), out.string());
}

void ProcessBatch(const std::vector<uint8_t>& secret, const std::vector<BatchItem>& items, bool encrypt,
                  bool destroyOriginal, int shredPasses, VaultJob& job) {
    if (items.empty()) { job.SetResult(false, "No files were selected."); return; }
    const size_t n = items.size();
    size_t succeeded = 0;
    bool cancelled = false;
    std::vector<std::string> problems;
    for (size_t i = 0; i < n; i++) {
        if (job.Cancelled()) { cancelled = true; break; }
        const BatchItem& it = items[i];
        const std::string name = it.in.filename().string();
        std::error_code ec;
        if (fs::symlink_status(it.out, ec).type() != fs::file_type::not_found) {
            problems.push_back(name + ": " + it.out.filename().string() + " already exists, so it was skipped");
            continue;
        }
        if (IsLinkLike(it.in) || fs::symlink_status(it.in, ec).type() != fs::file_type::regular) {
            problems.push_back(name + ": not a regular file, so it was skipped");
            continue;
        }
        std::string msg;
        bool good = RunStage(job, (float)i / (float)n, (float)(i + 1) / (float)n, msg, [&](VaultJob& j) {
            if (!encrypt)             DecryptFile(secret, it.in, it.out, j);
            else if (destroyOriginal) EncryptAndShredOriginal(secret, it.in, it.out, shredPasses, j);
            else                      EncryptFile(secret, it.in, it.out, j);
        });
        if (good) succeeded++;
        else problems.push_back(name + ": " + msg);
    }
    const std::string verb = encrypt ? "encrypted" : "decrypted";
    std::string text;
    if (problems.empty() && !cancelled)
        text = std::to_string(succeeded) + (succeeded == 1 ? " file " : " files ") + verb + ".";
    else
        text = std::to_string(succeeded) + " of " + std::to_string(n) + " files " + verb + "." +
               (cancelled ? " Cancelled." : "");
    for (size_t k = 0; k < problems.size() && k < 10; k++) text += "\n" + problems[k];
    if (problems.size() > 10) text += "\n...and " + std::to_string(problems.size() - 10) + " more.";
    job.progress = 1.0f;
    job.SetResult(problems.empty() && !cancelled, text);
}

}  // namespace vault
