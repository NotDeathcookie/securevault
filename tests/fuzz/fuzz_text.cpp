// Fuzzes the encrypted-text reader (the base64 blocks pasted into the Home tab).
// Mode A (first byte odd): the rest is pasted as text.
// Mode B (first byte even): the input edits a valid payload, which is then re-encoded.
// In mode B a payload that still decrypts must give back exactly the original text.
#include "fuzz_common.hpp"
#include "vault.hpp"

using namespace fuzz;
using namespace vault;

static const Bytes kSecret = {'t', 'e', 'x', 't', ' ', 'f', 'u', 'z', 'z'};
static const char* kPlain = "hello fuzz";

static const Bytes& ValidPayload() {
    static Bytes payload = [] {
        SetDefaultKdfParams(Argon2Params{1024, 1, 1});
        return Base64Decode(EncryptText(kSecret, kPlain));
    }();
    return payload;
}

// A "SVTX" v2 payload names its own Argon2 cost at bytes 5..13. Skip the expensive ones.
static bool Cheap(const Bytes& p) {
    if (p.size() >= 14 && p[0] == 'S' && p[1] == 'V' && p[2] == 'T' && p[3] == 'X')
        return BE32(p.data() + 5) <= 8192 && BE32(p.data() + 9) <= 4;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
    if (n == 0 || n > 20000) return 0;
    const bool raw = (d[0] & 1) != 0;
    std::string text;
    Bytes payload;
    if (raw) {
        text.assign(reinterpret_cast<const char*>(d + 1), n - 1);
        try { payload = Base64Decode(text); } catch (...) { return 0; }  // the decoder is fuzzed too
    } else {
        payload = ApplyEdits(ValidPayload(), d + 1, n - 1);
        text = Base64Encode(payload);
    }
    if (!Cheap(payload)) return 0;
    try {
        std::string out = DecryptText(kSecret, text);
        if (!raw && out != kPlain) __builtin_trap();  // authenticated, yet different: a real bug
    } catch (const std::exception&) {
    }
    return 0;
}
