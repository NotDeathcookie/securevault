// vault.hpp
// Core vault logic ported from secure_vault-wy-hash.py: text/file/folder
// AES-256-GCM encryption, PBKDF2-HMAC-SHA256 key derivation, chunked file
// handling, multi-algorithm hashing, and multi-pass secure shredding.
//
// The actual crypto primitives (AES-GCM, PBKDF2, hashing, RNG) come from
// vault_crypto.hpp, which has a Linux/macOS (OpenSSL) backend and a Windows
// (CNG/bcrypt) backend - see vault_crypto_openssl.cpp / vault_crypto_win.cpp.
// Everything in *this* file is platform-independent.
//
// All heavy work (file I/O, encryption, shredding) runs on a background
// std::thread so the ImGui frame loop never blocks. Progress is reported
// through std::atomic<float> fields on VaultJob that the UI polls each frame.

#pragma once

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <vector>

#include "vault_crypto.hpp"

namespace fs = std::filesystem;

namespace vault {

constexpr size_t kChunkSize = 64 * 1024;  // 64 KB, matches Python CHUNK_SIZE

// ---- Text payload: base64( salt(16) || nonce(12) || ciphertext+tag ) ------
// Same layout as Python's encrypt_data()/decrypt_data().
std::string EncryptText(const std::vector<uint8_t>& secret, const std::string& plaintext);
std::string DecryptText(const std::vector<uint8_t>& secret, const std::string& payload_b64);

std::string Base64Encode(const std::vector<uint8_t>& data);
std::vector<uint8_t> Base64Decode(const std::string& text);

// ---- Job: a single long running operation driven from a background thread -

enum class JobKind {
    None, EncryptText, DecryptText, EncryptFile, DecryptFile,
    EncryptFolder, DecryptFolder, HashFile, Shred
};

struct VaultJob {
    std::atomic<bool>  running{false};
    std::atomic<bool>  done{false};
    std::atomic<bool>  ok{false};
    std::atomic<float> progress{0.0f};     // 0..1
    std::mutex         result_mutex;
    std::string        result_text;        // human readable result / error
    std::string        output_path;        // where output landed, if any
    JobKind            kind = JobKind::None;

    // Cancelling: the window sets `cancel`; the engine checks it between chunks and stops, removing
    // any half-written output. A job that is one stage of a bigger one points at its `parent`, so
    // cancelling the parent cancels the stage too.
    std::atomic<bool>  cancel{false};
    const VaultJob*    parent = nullptr;
    bool Cancelled() const { return cancel.load() || (parent && parent->Cancelled()); }

    // Overwrites the stored result text (it may hold decrypted text) and forgets it.
    // WipeResult takes the lock itself. A caller that already holds result_mutex must use
    // WipeResultLocked instead, because locking the same mutex twice crashes or hangs.
    void WipeResultLocked() {
        volatile char* p = result_text.empty() ? nullptr : &result_text[0];
        for (size_t i = 0; p && i < result_text.size(); i++) p[i] = 0;
        result_text.clear();
    }
    void WipeResult() {
        std::lock_guard<std::mutex> lk(result_mutex);
        WipeResultLocked();
    }

    void SetResult(bool success, const std::string& text, const std::string& out_path = "") {
        std::lock_guard<std::mutex> lk(result_mutex);
        ok = success;
        result_text = text;
        output_path = out_path;
        done = true;
        running = false;
    }
};

// File encryption: salt(16) header, then repeated [u32 be length][nonce(12)+ciphertext+tag]
// chunks - identical container format to the Python version so files produced
// by either implementation can be decrypted by the other (and so the Linux
// and Windows builds of this app can decrypt each other's files too).
void EncryptFile(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                  VaultJob& job);
void DecryptFile(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                  VaultJob& job);

// Folder archive: a minimal custom container (relative path + size + bytes for
// every file, recursively) is streamed into a temp file, then run through
// EncryptFile/DecryptFile. This plays the same role as Python's zipfile step
// without requiring an external zip library.
void EncryptFolder(const std::vector<uint8_t>& secret, const fs::path& folder,
                    const fs::path& out, VaultJob& job);
void DecryptFolder(const std::vector<uint8_t>& secret, const fs::path& archive,
                    const fs::path& out_folder, VaultJob& job);

// What can be learned about an encrypted file WITHOUT the password: its format
// and whether its structure is complete. Cannot tell if the data is genuine.
struct FileInfo {
    bool readable = false;      // file could be opened and recognised
    int version = 0;            // 3 = current format, 2 and 1 = older, 0 = unknown
    int key_slots = 0;          // v3: how many of the 4 key slots are in use
    Argon2Params kdf;           // v3: the settings of the first used slot
    uint64_t file_size = 0;
    uint64_t chunks = 0;
    uint32_t chunk_size = 0;    // v2 only
    bool structure_ok = false;  // every length is sane, exactly one final chunk, no trailing bytes
    std::string summary;        // human readable report
};
FileInfo InspectFile(const fs::path& path);

// Decrypts the whole file in memory-sized pieces and checks every chunk's
// authentication tag, without writing anything. Result goes to job.SetResult().
void VerifyFile(const std::vector<uint8_t>& secret, const fs::path& path, VaultJob& job);

// The Argon2id settings used when new files and slots are created.
Argon2Params DefaultKdfParams();
void SetDefaultKdfParams(const Argon2Params& p);  // ignored if invalid; tests use small values

struct OpResult {
    bool ok;
    std::string message;
};

// Changing who can unlock a v3 file. Only the 370-byte header is rewritten, so this is
// instant for any file size and the encrypted data is never touched. Each call proves the
// new key works before it removes the old one. v1 and v2 files must be re-encrypted first.
// Restores a folder archive (the plaintext form, as found inside a .enc folder file) into out_folder.
// Every length is checked against the real size of the archive, and links are never followed. This is
// also the entry point the fuzz tests use, because it parses untrusted bytes.
void RestoreArchiveFile(const fs::path& archive, const fs::path& out_folder, VaultJob& job);

// Several files in one go, each handled on its own (own output, own result). Outputs that already
// exist are never overwritten. A problem with one file does not stop the others.
struct BatchItem { fs::path in, out; };
void ProcessBatch(const std::vector<uint8_t>& secret, const std::vector<BatchItem>& items, bool encrypt,
                  bool destroyOriginal, int shredPasses, VaultJob& job);

OpResult ChangeSecret(const std::vector<uint8_t>& old_secret, const std::vector<uint8_t>& new_secret,
                      const fs::path& file);
// Adds a second password/key file (a v3 file has 4 slots).
OpResult AddKeySlot(const std::vector<uint8_t>& existing_secret, const std::vector<uint8_t>& added_secret,
                    const fs::path& file);
// Removes the slot that `secret` unlocks (refused if it is the only one).
OpResult RemoveKeySlot(const std::vector<uint8_t>& secret, const fs::path& file);

std::string HashFile(const fs::path& path, HashAlgo algo, VaultJob& job);

// Overwrites file contents with random bytes for `passes` passes, fsyncs,
// then deletes it - matches Python's shred_file()/shred_folder().
void ShredFile(const fs::path& path, int passes, VaultJob& job);
void ShredPath(const fs::path& path, int passes, VaultJob& job);

// Encrypts `in` (a file or a folder) to `out`, then re-reads the new file and checks it with the
// same secret, and only then shreds the original. If any step before the shred fails, the original
// is left exactly as it was. Refuses if `out` is inside the folder that would be shredded.
// Shredding cannot be relied on to erase data on SSDs or copy-on-write filesystems.
void EncryptAndShredOriginal(const std::vector<uint8_t>& secret, const fs::path& in, const fs::path& out,
                             int passes, VaultJob& job);

}  // namespace vault
