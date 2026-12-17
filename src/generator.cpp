#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include "generator.hpp"

#include "vault_crypto.hpp"
#include "wordlist.hpp"

#include <cmath>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <vector>

namespace generator {

static const char kLower[]   = "abcdefghijklmnopqrstuvwxyz";
static const char kUpper[]   = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
static const char kDigits[]  = "0123456789";
static const char kSymbols[] = "!@#$%^&*-_=+?.,:;";

unsigned RandomBelow(unsigned n) {
    if (n == 0) throw std::invalid_argument("RandomBelow(0)");
    // Reject values from the incomplete last "bucket" so every result is equally likely.
    const uint32_t limit = (0xFFFFFFFFu / n) * n;
    for (;;) {
        auto b = vault::RandomBytes(4);
        uint32_t v = (uint32_t(b[0]) << 24) | (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3];
        if (v < limit) return v % n;
    }
}

int CharsetSize(const PasswordOptions& o) {
    int n = 0;
    if (o.lower)   n += (int)sizeof(kLower) - 1;
    if (o.upper)   n += (int)sizeof(kUpper) - 1;
    if (o.digits)  n += (int)sizeof(kDigits) - 1;
    if (o.symbols) n += (int)sizeof(kSymbols) - 1;
    return n;
}

static bool Contains(const std::string& s, const char* set) {
    return s.find_first_of(set) != std::string::npos;
}

std::string GeneratePassword(const PasswordOptions& o) {
    std::string charset;
    int classes = 0;
    if (o.lower)   { charset += kLower;   classes++; }
    if (o.upper)   { charset += kUpper;   classes++; }
    if (o.digits)  { charset += kDigits;  classes++; }
    if (o.symbols) { charset += kSymbols; classes++; }
    if (charset.empty()) throw std::runtime_error("Select at least one character type.");

    int len = o.length;
    if (len < kMinPasswordLength) len = kMinPasswordLength;
    if (len > kMaxPasswordLength) len = kMaxPasswordLength;

    // Draw uniformly; retry until every selected class appears. (Retrying keeps
    // the result uniform among passwords that satisfy the rule.)
    for (;;) {
        std::string pw;
        pw.reserve((size_t)len);
        for (int i = 0; i < len; i++) pw += charset[RandomBelow((unsigned)charset.size())];
        if ((!o.lower   || Contains(pw, kLower))  && (!o.upper   || Contains(pw, kUpper)) &&
            (!o.digits  || Contains(pw, kDigits)) && (!o.symbols || Contains(pw, kSymbols)))
            return pw;
    }
}

double PasswordBits(const PasswordOptions& o) {
    int n = CharsetSize(o);
    if (n <= 1) return 0.0;
    return o.length * std::log2((double)n);
}

std::string GeneratePassphrase(int words, const std::string& separator) {
    if (words < kMinWords) words = kMinWords;
    if (words > kMaxWords) words = kMaxWords;
    std::string out;
    for (int i = 0; i < words; i++) {
        if (i) out += separator;
        out += kWords[RandomBelow((unsigned)kWordCount)];
    }
    return out;
}

double PassphraseBits(int words) { return words * std::log2((double)kWordCount); }

bool WriteKeyFile(const std::filesystem::path& path, size_t bytes, std::string& error) {
    try {
        auto data = vault::RandomBytes(bytes);
#if !defined(_WIN32)
        // Created private from the first moment (not made world-readable and fixed up afterwards),
        // and never through a link someone left at that name.
        int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) { error = "Could not create the file."; return false; }
        bool ok = ::fchmod(fd, 0600) == 0;  // also tightens a file that already existed
        size_t off = 0;
        while (ok && off < data.size()) {
            ssize_t w = ::write(fd, data.data() + off, data.size() - off);
            if (w <= 0) ok = false; else off += (size_t)w;
        }
        if (ok) ok = ::fsync(fd) == 0;
        if (::close(fd) != 0) ok = false;
        if (!ok) {
            std::error_code rec;
            std::filesystem::remove(path, rec);
            error = "Could not write the key file securely (disk full or no permission).";
            return false;
        }
        return true;
#endif
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (!f) { error = "Could not create the file."; return false; }
        f.write(reinterpret_cast<const char*>(data.data()), (std::streamsize)data.size());
        f.flush();
        if (!f) { error = "Write failed (disk full or no permission)."; return false; }
        f.close();
        return true;  // Windows: the file inherits the folder's permissions (normally just you and admins)
    } catch (const std::exception& e) {
        error = e.what();
        return false;
    }
}

}  // namespace generator

namespace generator {

vault::OpResult CreateRecoveryKey(const std::vector<uint8_t>& existing_secret,
                                  const std::filesystem::path& encrypted_file,
                                  const std::filesystem::path& key_path) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (fs::symlink_status(key_path, ec).type() != fs::file_type::not_found)
        return {false, "A file already exists at that name. Choose a new name so nothing is replaced."};
    std::string err;
    if (!WriteKeyFile(key_path, 64, err)) return {false, err};

    std::vector<uint8_t> key;
    {
        std::ifstream f(key_path, std::ios::binary);
        key.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    }
    vault::OpResult r = key.size() == 64 ? vault::AddKeySlot(existing_secret, key, encrypted_file)
                                         : vault::OpResult{false, "The recovery key could not be written."};
    vault::SecureZero(key.data(), key.size());
    if (!r.ok) {
        fs::remove(key_path, ec);  // no half-made recovery key left lying around
        return r;
    }
    std::string where = key_path.string();
    std::string msg = "Recovery key saved to " + where + ". Anyone who has it can open the file, so keep it "
                      "somewhere safe and separate, such as a USB drive.";
    if (fs::absolute(key_path).parent_path() == fs::absolute(encrypted_file).parent_path())
        msg += " It is in the same folder as the encrypted file right now: move it somewhere else.";
    return {true, msg};
}

}  // namespace generator
