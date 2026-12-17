// Fuzzes the folder-archive parser: the format inside a decrypted .enc folder file. This is the
// code that writes files to disk from untrusted bytes, so besides crashes it checks two promises:
// nothing is written outside the destination, and nothing larger than the input is produced.
#include "fuzz_common.hpp"
#include "vault.hpp"

using namespace fuzz;
using namespace vault;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
    if (n > (1u << 16)) return 0;
    const fs::path root = Scratch();
    const fs::path archive = root / "a.bin", out = root / "out";
    std::error_code ec;
    fs::remove_all(out, ec);
    WriteAll(archive, d, n);

    VaultJob j;
    RestoreArchiveFile(archive, out, j);
    if (!j.done.load()) __builtin_trap();

    // 1. Nothing appeared next to the destination.
    size_t entries = 0;
    for (auto& e : fs::directory_iterator(root)) {
        std::string name = e.path().filename().string();
        if (name != "a.bin" && name != "out") __builtin_trap();
        entries++;
    }
    (void)entries;

    // 2. The files written cannot be bigger in total than the archive they came from.
    uint64_t total = 0;
    if (fs::exists(out))
        for (auto& e : fs::recursive_directory_iterator(out, ec))
            if (e.is_regular_file(ec)) total += e.file_size(ec);
    if (total > n) __builtin_trap();
    return 0;
}
