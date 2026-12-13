// strength.hpp - a rough password strength estimate, shown while typing a new password.
//
// This is a hint, not a guarantee. It counts the bits a simple guessing attack would need:
// words from the bundled word list cost 11 bits each (however they are capitalised or
// "leet-spelled"), repeated or sequential characters cost almost nothing, very common passwords
// are rated at the bottom, and short passwords are capped. It cannot know your personal details
// or a password that has leaked, so a "Strong" rating is no promise. Nothing here is stored or
// sent anywhere.
#pragma once

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <string>
#include <unordered_set>

#include "wordlist.hpp"

namespace strength {

struct Result {
    int level = 0;        // 0 very weak, 1 weak, 2 fair, 3 good, 4 strong
    double bits = 0.0;    // estimated guessing difficulty in bits
    std::string label;    // "Very weak" ... "Strong"
    std::string hint;     // one short suggestion, or empty
};

namespace detail {

inline const std::unordered_set<std::string>& Words() {
    static const std::unordered_set<std::string> words = [] {
        std::unordered_set<std::string> s;
        for (size_t i = 0; i < generator::kWordCount; i++) {
            std::string w = generator::kWords[i];
            if (w.size() >= 4) s.insert(w);
        }
        return s;
    }();
    return words;
}

inline const std::unordered_set<std::string>& Common() {
    static const std::unordered_set<std::string> common = {
        "password", "passw0rd", "passwort", "123456", "1234567", "12345678", "123456789", "1234567890",
        "qwerty", "qwertyuiop", "qwerty123", "abc123", "abcdef", "abcd1234", "111111", "000000",
        "iloveyou", "monkey", "dragon", "letmein", "welcome", "admin", "administrator", "login",
        "master", "shadow", "sunshine", "princess", "football", "baseball", "basketball", "superman",
        "batman", "starwars", "trustno1", "secret", "freedom", "whatever", "hello", "hunter2",
        "mustang", "michael", "jennifer", "ashley", "charlie", "donald", "computer", "internet",
        "changeme", "default", "guest", "test", "testing", "asdfgh", "asdfghjkl", "zxcvbn",
        "zxcvbnm", "1q2w3e4r", "1qaz2wsx", "zaq12wsx", "qazwsx", "pass", "pass1234", "letmein1",
        "welcome1", "p4ssw0rd", "securevault", "encrypt", "vault", "opensesame", "ninja", "soccer",
    };
    return common;
}

// Lowercases and undoes the usual look-alike substitutions (0->o, 4->a, 3->e, ...).
inline std::string Normalize(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        switch (c) {
            case '0': out += 'o'; break;
            case '1': out += 'l'; break;
            case '3': out += 'e'; break;
            case '4': out += 'a'; break;
            case '5': out += 's'; break;
            case '7': out += 't'; break;
            case '@': out += 'a'; break;
            case '$': out += 's'; break;
            case '!': out += 'i'; break;
            default:
                out += (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
        }
    }
    return out;
}

inline bool IsLetterOrDigit(unsigned char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

inline bool IsSeparator(unsigned char c) { return c == ' ' || c == '-' || c == '_' || c == '.'; }

// Removes trailing digits and symbols, because "Password123!" is just "password" to an attacker.
inline std::string StripTail(std::string s) {
    while (!s.empty() && !(s.back() >= 'a' && s.back() <= 'z')) s.pop_back();
    return s;
}

}  // namespace detail

inline Result Estimate(const std::string& pw) {
    Result r;
    if (pw.empty()) {
        r.label = "";
        return r;
    }

    // Count characters (UTF-8 aware) and work out which kinds are in use.
    bool lower = false, upper = false, digit = false, symbol = false, other = false;
    size_t chars = 0;
    for (unsigned char c : pw) {
        if ((c & 0xC0) == 0x80) continue;  // continuation byte of a multi-byte character
        chars++;
        if (c >= 'a' && c <= 'z') lower = true;
        else if (c >= 'A' && c <= 'Z') upper = true;
        else if (c >= '0' && c <= '9') digit = true;
        else if (c >= 0x80) other = true;
        else if (!detail::IsSeparator(c)) symbol = true;  // separators are accounted for separately
    }
    double pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (symbol ? 33 : 0) + (other ? 100 : 0);
    if (pool < 10) pool = 10;
    const double perChar = std::log2(pool);

    const std::string norm = detail::Normalize(pw);
    std::string lowered;
    for (unsigned char c : pw) lowered += (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : (char)c;
    const bool common = detail::Common().count(norm) || detail::Common().count(lowered) ||
                        detail::Common().count(detail::Normalize(detail::StripTail(lowered)));

    // Keyboard walks such as "qwerty" or "asdf": mark every character inside one.
    std::string walk(pw.size(), '\0');
    {
        static const char* rows[] = {"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "poiuytrewq",
                                     "lkjhgfdsa", "mnbvcxz", "0987654321"};
        for (size_t i = 0; i + 4 <= lowered.size(); i++)
            for (const char* row : rows)
                if (std::string(row).find(lowered.substr(i, 4)) != std::string::npos)
                    for (size_t k = i; k < i + 4; k++) walk[k] = 1;
    }
    // Runs of 4 or more lowercase letters usually look like words, even ones not in our list.
    auto inLowerRun = [&](size_t i) {
        auto isLow = [&](size_t k) { return (pw[k] >= 'a' && pw[k] <= 'z') || (unsigned char)pw[k] >= 0x80; };
        size_t a = i, b = i;
        while (a > 0 && isLow(a - 1)) a--;
        while (b + 1 < pw.size() && isLow(b + 1)) b++;
        return b - a + 1 >= 4;
    };
    double bits = 0.0;
    int wordCount = 0;
    unsigned char prev = 0;
    for (size_t i = 0; i < pw.size();) {
        const unsigned char c = (unsigned char)pw[i];
        if ((c & 0xC0) == 0x80) { i++; continue; }

        // Longest dictionary word starting here (the list's words are 3 to 8 letters; we use 4+).
        size_t matched = 0;
        for (size_t len = 8; len >= 4; len--) {
            if (i + len <= norm.size() && detail::Words().count(norm.substr(i, len))) { matched = len; break; }
        }
        if (matched) {
            bits += 11.0;
            wordCount++;
            i += matched;
            prev = (unsigned char)pw[i - 1];
            continue;
        }

        if (walk[i]) {
            bits += 1.5;                       // qwerty
        } else if (detail::IsSeparator(c) && i > 0 && i + 1 < pw.size() &&
                   detail::IsLetterOrDigit((unsigned char)pw[i - 1]) &&
                   detail::IsLetterOrDigit((unsigned char)pw[i + 1])) {
            bits += 1.0;                       // a separator between words is predictable
        } else if (c == prev) {
            bits += 1.0;                       // aaaa
        } else if (detail::IsLetterOrDigit(c) && detail::IsLetterOrDigit(prev) &&
                   std::abs((int)(c | 0x20) - (int)(prev | 0x20)) == 1) {
            bits += 2.0;                       // abc, 123, cba
        } else if (((c >= 'a' && c <= 'z') || c >= 0xC0) && inLowerRun(i)) {
            bits += 2.5;                       // looks like a word that is not in our list
        } else {
            bits += perChar;
        }
        prev = c;
        i++;
    }

    if (common) bits = std::min(bits, 10.0);
    if (chars < 8) bits = std::min(bits, 35.0);
    else if (chars < 12) bits = std::min(bits, 59.0);

    r.bits = bits;
    if (bits < 28) { r.level = 0; r.label = "Very weak"; }
    else if (bits < 40) { r.level = 1; r.label = "Weak"; }
    else if (bits < 60) { r.level = 2; r.label = "Fair"; }
    else if (bits < 80) { r.level = 3; r.label = "Good"; }
    else { r.level = 4; r.label = "Strong"; }
    if (r.level == 4 && chars < 14) { r.level = 3; r.label = "Good"; }  // Strong needs some length

    if (common) r.hint = "This is a very common password.";
    else if (chars < 12) r.hint = "Use at least 12 characters.";
    else if (r.level <= 2 && wordCount > 0) r.hint = "Common words are easy to guess. Add more unrelated words, or use the Generate tab.";
    else if (r.level <= 2) r.hint = "Make it longer, or use the Generate tab.";
    return r;
}

}  // namespace strength
