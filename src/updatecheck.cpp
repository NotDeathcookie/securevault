#include "updatecheck.hpp"

#include <cctype>
#include <cstdint>
#include <thread>

#include "version.hpp"

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #ifndef NOMINMAX
  #define NOMINMAX
  #endif
  #include <windows.h>
  #include <shellapi.h>
  #include <winhttp.h>
#else
  #include <dlfcn.h>
  #include <spawn.h>
  #include <sys/wait.h>
  #include <unistd.h>
  extern char** environ;
#endif

namespace updatecheck {

namespace {

constexpr size_t kMaxReplyBytes = 1024 * 1024;
constexpr const char* kUserAgent = "SecureVault-update-check/" SV_VERSION;

bool IsTagChar(unsigned char c) {
    return std::isalnum(c) || c == '.' || c == '-' || c == '_';
}

bool IsNamePart(const std::string& s) {
    if (s.empty() || s.size() > 100 || s == "." || s == "..") return false;
    for (unsigned char c : s)
        if (!(std::isalnum(c) || c == '-' || c == '_' || c == '.')) return false;
    return true;
}

// "https://host/path" -> host and path. Printable ASCII only, so nothing odd can be smuggled in.
bool SplitUrl(const std::string& url, const std::string& scheme, std::string& host, std::string& path) {
    if (url.compare(0, scheme.size(), scheme) != 0) return false;
    for (unsigned char c : url)
        if (c <= 0x20 || c >= 0x7F) return false;
    size_t slash = url.find('/', scheme.size());
    host = url.substr(scheme.size(), slash == std::string::npos ? std::string::npos : slash - scheme.size());
    path = slash == std::string::npos ? "/" : url.substr(slash);
    return !host.empty();
}

#if defined(_WIN32)

struct WinHandle {
    HINTERNET h = nullptr;
    explicit WinHandle(HINTERNET handle = nullptr) : h(handle) {}
    ~WinHandle() { if (h) WinHttpCloseHandle(h); }
    WinHandle(const WinHandle&) = delete;
    WinHandle& operator=(const WinHandle&) = delete;
};

std::wstring Widen(const std::string& ascii) { return std::wstring(ascii.begin(), ascii.end()); }

bool GetImpl(const std::string& url, bool allowLocalHttp, std::string& body, std::string& error) {
    (void)allowLocalHttp;  // plain http is never used on Windows
    body.clear();
    std::string host, path;
    if (!SplitUrl(url, "https://", host, path)) { error = "Only https addresses are allowed."; return false; }

    WinHandle session(WinHttpOpen(Widen(kUserAgent).c_str(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                  WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session.h)
        session.h = WinHttpOpen(Widen(kUserAgent).c_str(), WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session.h) { error = "Could not start the network library."; return false; }
    WinHttpSetTimeouts(session.h, 10000, 10000, 10000, 10000);

    WinHandle connection(WinHttpConnect(session.h, Widen(host).c_str(), INTERNET_DEFAULT_HTTPS_PORT, 0));
    if (!connection.h) { error = "Could not connect."; return false; }
    WinHandle request(WinHttpOpenRequest(connection.h, L"GET", Widen(path).c_str(), nullptr, WINHTTP_NO_REFERER,
                                         WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE));
    if (!request.h) { error = "Could not create the request."; return false; }
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(request.h, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));

    if (!WinHttpSendRequest(request.h, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(request.h, nullptr)) {
        error = "Could not reach the server.";
        return false;
    }
    DWORD status = 0, size = sizeof(status);
    if (!WinHttpQueryHeaders(request.h, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX)) {
        error = "No answer from the server.";
        return false;
    }
    if (status != 200) { error = "The server answered with HTTP " + std::to_string(status) + "."; return false; }

    char buffer[8192];
    for (;;) {
        DWORD available = 0;
        if (!WinHttpQueryDataAvailable(request.h, &available)) { error = "The connection broke."; return false; }
        if (available == 0) break;
        DWORD want = available < sizeof(buffer) ? available : (DWORD)sizeof(buffer);
        DWORD got = 0;
        if (!WinHttpReadData(request.h, buffer, want, &got)) { error = "The connection broke."; return false; }
        if (got == 0) break;
        if (body.size() + got > kMaxReplyBytes) { error = "The reply was larger than expected."; return false; }
        body.append(buffer, got);
    }
    return true;
}

bool OpenImpl(const std::string& url) {
    HINSTANCE r = ShellExecuteW(nullptr, L"open", std::wstring(url.begin(), url.end()).c_str(), nullptr, nullptr,
                                SW_SHOWNORMAL);
    return (INT_PTR)r > 32;
}

#else  // ---------------------------------------------------------------- Linux and others

// libcurl is loaded the first time it is needed, so the program runs fine without it.
struct Curl {
    using GlobalInit = int (*)(long);
    using EasyInit = void* (*)();
    using EasySetopt = int (*)(void*, int, ...);
    using EasyPerform = int (*)(void*);
    using EasyGetinfo = int (*)(void*, int, ...);
    using EasyCleanup = void (*)(void*);
    EasyInit init = nullptr;
    EasySetopt setopt = nullptr;
    EasyPerform perform = nullptr;
    EasyGetinfo getinfo = nullptr;
    EasyCleanup cleanup = nullptr;
    bool ok = false;
};

const Curl& LoadCurl() {
    static const Curl curl = [] {
        Curl c;
        void* lib = dlopen("libcurl.so.4", RTLD_NOW);
        if (!lib) lib = dlopen("libcurl-gnutls.so.4", RTLD_NOW);
        if (!lib) return c;
        auto globalInit = reinterpret_cast<Curl::GlobalInit>(dlsym(lib, "curl_global_init"));
        c.init = reinterpret_cast<Curl::EasyInit>(dlsym(lib, "curl_easy_init"));
        c.setopt = reinterpret_cast<Curl::EasySetopt>(dlsym(lib, "curl_easy_setopt"));
        c.perform = reinterpret_cast<Curl::EasyPerform>(dlsym(lib, "curl_easy_perform"));
        c.getinfo = reinterpret_cast<Curl::EasyGetinfo>(dlsym(lib, "curl_easy_getinfo"));
        c.cleanup = reinterpret_cast<Curl::EasyCleanup>(dlsym(lib, "curl_easy_cleanup"));
        if (!globalInit || !c.init || !c.setopt || !c.perform || !c.getinfo || !c.cleanup) return c;
        if (globalInit(3 /* CURL_GLOBAL_DEFAULT */) != 0) return c;
        c.ok = true;
        return c;
    }();
    return curl;
}

size_t WriteBody(char* data, size_t size, size_t count, void* user) {
    auto* body = static_cast<std::string*>(user);
    const size_t n = size * count;
    if (body->size() + n > kMaxReplyBytes) return 0;  // makes curl stop with a write error
    body->append(data, n);
    return n;
}

// Option numbers from curl.h (they are part of libcurl's stable interface).
constexpr int kOptWriteData = 10001, kOptUrl = 10002, kOptUserAgent = 10018, kOptTimeout = 13,
              kOptFollowLocation = 52, kOptNoSignal = 99, kOptConnectTimeout = 78, kOptWriteFunction = 20011;
constexpr int kInfoResponseCode = 0x200000 + 2;

bool GetImpl(const std::string& url, bool allowLocalHttp, std::string& body, std::string& error) {
    body.clear();
    std::string host, path;
    const bool https = SplitUrl(url, "https://", host, path);
    const bool localHttp = allowLocalHttp && SplitUrl(url, "http://127.0.0.1", host, path);
    if (!https && !localHttp) { error = "Only https addresses are allowed."; return false; }

    const Curl& curl = LoadCurl();
    if (!curl.ok) { error = "libcurl is not installed, so update checks are unavailable."; return false; }
    void* handle = curl.init();
    if (!handle) { error = "Could not start the network library."; return false; }

    curl.setopt(handle, kOptUrl, url.c_str());
    curl.setopt(handle, kOptUserAgent, kUserAgent);
    curl.setopt(handle, kOptWriteFunction, &WriteBody);
    curl.setopt(handle, kOptWriteData, &body);
    curl.setopt(handle, kOptTimeout, 15L);
    curl.setopt(handle, kOptConnectTimeout, 10L);
    curl.setopt(handle, kOptFollowLocation, 0L);  // no redirects
    curl.setopt(handle, kOptNoSignal, 1L);        // required when called from a thread
    const int rc = curl.perform(handle);
    long status = 0;
    curl.getinfo(handle, kInfoResponseCode, &status);
    curl.cleanup(handle);

    if (rc != 0) { error = "Could not reach the server (network error " + std::to_string(rc) + ")."; return false; }
    if (status != 200) { error = "The server answered with HTTP " + std::to_string(status) + "."; return false; }
    return true;
}

bool OpenImpl(const std::string& url) {
    char* argv[] = {const_cast<char*>("xdg-open"), const_cast<char*>(url.c_str()), nullptr};
    pid_t pid = 0;
    if (posix_spawnp(&pid, "xdg-open", nullptr, nullptr, argv, environ) != 0) return false;
    std::thread([pid] { int st = 0; waitpid(pid, &st, 0); }).detach();  // reap it so no zombie is left
    return true;
}

#endif

}  // namespace

bool ParseVersion(const std::string& text, std::vector<int>& parts) {
    parts.clear();
    size_t i = 0;
    if (i < text.size() && (text[i] == 'v' || text[i] == 'V')) i++;
    if (i >= text.size()) return false;
    size_t digits = 0;
    long value = 0;
    for (; i <= text.size(); i++) {
        const char c = i < text.size() ? text[i] : '.';
        if (c >= '0' && c <= '9') {
            if (++digits > 6) { parts.clear(); return false; }
            value = value * 10 + (c - '0');
        } else if (c == '.') {
            if (digits == 0 || parts.size() >= 4) { parts.clear(); return false; }
            parts.push_back((int)value);
            digits = 0;
            value = 0;
        } else {
            parts.clear();
            return false;
        }
    }
    return !parts.empty();
}

int CompareVersions(const std::vector<int>& a, const std::vector<int>& b) {
    const size_t n = a.size() > b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        const int x = i < a.size() ? a[i] : 0;
        const int y = i < b.size() ? b[i] : 0;
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}

bool IsNewer(const std::string& latest, const std::string& current) {
    std::vector<int> a, b;
    return ParseVersion(latest, a) && ParseVersion(current, b) && CompareVersions(a, b) > 0;
}

bool ExtractTag(const std::string& json, std::string& tag) {
    tag.clear();
    static const std::string key = "\"tag_name\"";
    size_t pos = json.find(key);
    if (pos == std::string::npos) return false;
    pos += key.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) pos++;
    if (pos >= json.size() || json[pos] != ':') return false;
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) pos++;
    if (pos >= json.size() || json[pos] != '"') return false;
    pos++;
    std::string value;
    for (; pos < json.size() && json[pos] != '"'; pos++) {
        if (!IsTagChar((unsigned char)json[pos]) || value.size() >= 32) return false;
        value += json[pos];
    }
    if (pos >= json.size() || value.empty()) return false;
    tag = value;
    return true;
}

bool IsValidRepo(const std::string& repo) {
    const size_t slash = repo.find('/');
    if (slash == std::string::npos || repo.find('/', slash + 1) != std::string::npos) return false;
    return IsNamePart(repo.substr(0, slash)) && IsNamePart(repo.substr(slash + 1));
}

bool ReleasePageUrl(const std::string& repo, const std::string& tag, std::string& url) {
    url.clear();
    if (!IsValidRepo(repo) || tag.empty() || tag.size() > 32) return false;
    for (unsigned char c : tag)
        if (!IsTagChar(c)) return false;
    url = "https://github.com/" + repo + "/releases/tag/" + tag;
    return true;
}

bool DefaultHttpGet(const std::string& url, std::string& body, std::string& error) {
    return GetImpl(url, false, body, error);
}

bool LocalHttpGetForTests(const std::string& url, std::string& body, std::string& error) {
    return GetImpl(url, true, body, error);
}

Outcome Check(const std::string& repo, const std::string& currentVersion, const HttpGet& get) {
    Outcome out;
    if (!IsValidRepo(repo)) { out.error = "The update repository name is invalid."; return out; }
    std::string body, error;
    if (!get("https://api.github.com/repos/" + repo + "/releases/latest", body, error)) {
        out.error = error.empty() ? "The check failed." : error;
        return out;
    }
    std::string tag;
    if (!ExtractTag(body, tag)) { out.error = "The reply was not what was expected."; return out; }
    std::vector<int> parts;
    if (!ParseVersion(tag, parts)) { out.error = "The newest release has an unusual version number."; return out; }

    out.tag = tag;
    if (IsNewer(tag, currentVersion) && ReleasePageUrl(repo, tag, out.url)) {
        out.state = Outcome::State::Available;
    } else {
        out.state = Outcome::State::UpToDate;
    }
    return out;
}

bool OpenInBrowser(const std::string& url) {
    static const std::string prefix = "https://github.com/";
    if (url.compare(0, prefix.size(), prefix) != 0 || url.size() > 300) return false;
    for (unsigned char c : url)
        if (c <= 0x20 || c >= 0x7F || c == '"' || c == '\'' || c == '`' || c == '\\' || c == '^' || c == '<' ||
            c == '>' || c == '|')
            return false;
    return OpenImpl(url);
}

void Notifier::Start(const std::string& repo, const std::string& currentVersion, HttpGet get) {
    {
        std::lock_guard<std::mutex> lk(shared_->m);
        if (shared_->running) return;
        shared_->running = true;
        shared_->finished = false;
    }
    // The thread owns a share of the state, so it is safe even if the program exits first.
    std::thread([shared = shared_, repo, currentVersion, get = std::move(get)]() {
        Outcome out = Check(repo, currentVersion, get);
        std::lock_guard<std::mutex> lk(shared->m);
        shared->outcome = std::move(out);
        shared->finished = true;
        shared->running = false;
    }).detach();
}

bool Notifier::Busy() const {
    std::lock_guard<std::mutex> lk(shared_->m);
    return shared_->running;
}

bool Notifier::TakeResult(Outcome& out) {
    std::lock_guard<std::mutex> lk(shared_->m);
    if (!shared_->finished) return false;
    shared_->finished = false;
    out = shared_->outcome;
    return true;
}

}  // namespace updatecheck
