// Fuzzes the small parsers that read text from outside the program: the settings file, the
// update check's version strings and GitHub reply, base64, and the strength estimate.
// The first byte picks the target; the rest is the input.
#include "fuzz_common.hpp"
#include "settings.hpp"
#include "strength.hpp"
#include "updatecheck.hpp"
#include "vault.hpp"

#include <sstream>

using namespace fuzz;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* d, size_t n) {
    if (n == 0 || n > 20000) return 0;
    const std::string s(reinterpret_cast<const char*>(d + 1), n - 1);
    switch (d[0] % 6) {
        case 0: {  // settings file
            std::istringstream in(s);
            settings::Ui u = settings::Parse(in);
            if (u.skipVersion.size() > 24) __builtin_trap();
            if (u.skipVersion.find_first_not_of("0123456789.") != std::string::npos) __builtin_trap();
            break;
        }
        case 1: {  // strength meter
            auto r = strength::Estimate(s);
            if (r.level < 0 || r.level > 4 || r.bits < 0.0) __builtin_trap();
            break;
        }
        case 2: {  // version strings: split at the first newline into "latest" and "current"
            size_t cut = s.find('\n');
            std::string a = s.substr(0, cut), b = cut == std::string::npos ? "" : s.substr(cut + 1);
            std::vector<int> parts;
            (void)updatecheck::ParseVersion(a, parts);
            (void)updatecheck::IsNewer(a, b);
            if (updatecheck::IsNewer(a, a)) __builtin_trap();  // nothing is newer than itself
            break;
        }
        case 3: {  // the GitHub reply
            std::string tag;
            if (updatecheck::ExtractTag(s, tag)) {
                if (tag.empty() || tag.size() > 32) __builtin_trap();
                std::string url;
                if (updatecheck::ReleasePageUrl("NotDeathcookie/securevault", tag, url)) {
                    if (url.rfind("https://github.com/", 0) != 0) __builtin_trap();
                    if (url.find_first_of(" \"'<>\\\n\r\t") != std::string::npos) __builtin_trap();
                }
            }
            break;
        }
        case 4: {  // repo names
            std::string url;
            if (updatecheck::IsValidRepo(s) && updatecheck::ReleasePageUrl(s, "v1.0", url))
                if (url.rfind("https://github.com/", 0) != 0) __builtin_trap();
            break;
        }
        case 5: {  // base64
            try {
                auto bytes = vault::Base64Decode(s);
                (void)vault::Base64Encode(bytes);
            } catch (const std::exception&) {
            }
            break;
        }
    }
    return 0;
}
