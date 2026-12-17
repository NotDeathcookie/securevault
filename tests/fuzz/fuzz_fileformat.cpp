// Fuzzes the encrypted-file reader: the header, key slots, chunk framing, and authentication.
// Mode A (first byte odd): the rest of the input is treated as a file outright.
// Mode B (first byte even): the input is a list of edits applied to a valid file, so the fuzzer
//   gets past the header and reaches the decrypt and key-slot code.
#include "fuzz_common.hpp"
#include "vault.hpp"

using namespace fuzz;
using namespace vault;

static const Bytes kSecret = {'f', 'u', 'z', 'z', ' ', 'm', 'e'};

static const Bytes& ValidFile() {
    static Bytes valid = [] {
        SetDefaultKdfParams(Argon2Params{1024, 1, 1});
        fs::path plain = Scratch() / "plain.bin", enc = Scratch() / "valid.svlt";
        Bytes data(70000);
        for (size_t i = 0; i < data.size(); i++) data[i] = (uint8_t)(i * 31 + 7);
        WriteAll(plain, data.data(), data.size());
        VaultJob j;
        EncryptFile(kSecret, plain, enc, j);
        AddKeySlot(kSecret, Bytes{'s', 'e', 'c', 'o', 'n', 'd'}, enc);
        return ReadAll(enc);
    }();
    return valid;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
    if (n == 0 || n > 200000) return 0;
    const bool raw = (d[0] & 1) != 0;
    Bytes file = raw ? Bytes(d + 1, d + n) : ApplyEdits(ValidFile(), d + 1, n - 1);

    fs::path path = Scratch() / "f.svlt";
    WriteAll(path, file.data(), file.size());

    FileInfo info = InspectFile(path);
    (void)info;

    // Only v3 files can ask for expensive key settings, and only after the cheap check do we derive.
    if (file.size() > 5 && file[4] == 3 && SlotsAreCheap(file)) {
        VaultJob j;
        VerifyFile(kSecret, path, j);
        if (!j.done.load()) __builtin_trap();  // every run must end with a verdict

        // The in-place header editors read the same slots.
        fs::path copy = Scratch() / "g.svlt";
        WriteAll(copy, file.data(), file.size());
        (void)AddKeySlot(kSecret, Bytes{'n', 'e', 'w'}, copy);
        (void)RemoveKeySlot(kSecret, copy);
    }
    return 0;
}
