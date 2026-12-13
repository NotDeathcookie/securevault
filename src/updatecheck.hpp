// updatecheck.hpp - "is there a newer release?" - the only thing in this program that uses the network.
//
// What it does: one HTTPS GET to api.github.com for the repository's latest release, once at
// startup (and when you press "Check now"). It sends nothing about you or your files. GitHub sees
// the usual connection details (your IP address) and the program's name and version in the
// User-Agent. It can be switched off in the Manage tab. The command line tool never does this.
//
// What it never does: download or run anything. When a newer version exists, the program only
// offers to open the release page on github.com in your browser. The page address is built here
// from the repository name and a strictly checked tag, never taken from the server's reply.
#pragma once

#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace updatecheck {

// "v2.1" or "2.0.1" -> {2,1} / {2,0,1}. Refuses anything else (empty text, pre-release tags such
// as "2.1-beta", more than four parts, huge numbers).
bool ParseVersion(const std::string& text, std::vector<int>& parts);
// -1 if a < b, 0 if equal, 1 if a > b. Missing parts count as 0, so 2.0 == 2.0.0.
int CompareVersions(const std::vector<int>& a, const std::vector<int>& b);
// True only when both parse and `latest` is strictly newer than `current`.
bool IsNewer(const std::string& latest, const std::string& current);

// Reads "tag_name" from GitHub's latest-release JSON. Accepts only a plain tag: up to 32 letters,
// digits, '.', '-' or '_'. Anything else (quotes, slashes, escapes, spaces) is refused.
bool ExtractTag(const std::string& json, std::string& tag);
bool IsValidRepo(const std::string& repo);  // "owner/name"
// https://github.com/<repo>/releases/tag/<tag>, built from validated parts.
bool ReleasePageUrl(const std::string& repo, const std::string& tag, std::string& url);

struct Outcome {
    enum class State { UpToDate, Available, Failed };
    State state = State::Failed;
    std::string tag;    // the newest release's tag (UpToDate and Available)
    std::string url;    // its page on github.com (Available)
    std::string error;  // what went wrong (Failed)
};

// Fetches a URL and returns the body. Replaceable so the logic can be tested without a network.
using HttpGet = std::function<bool(const std::string& url, std::string& body, std::string& error)>;

// The real thing: HTTPS only, no redirects, 10 second timeouts, and at most 1 MiB of reply.
// Windows uses WinHTTP. Linux loads libcurl when it is first needed, and reports "unavailable"
// if it is not installed instead of failing to start.
bool DefaultHttpGet(const std::string& url, std::string& body, std::string& error);
// Same, but also accepts http://127.0.0.1... Used only by tests of the network layer.
bool LocalHttpGetForTests(const std::string& url, std::string& body, std::string& error);

Outcome Check(const std::string& repo, const std::string& currentVersion, const HttpGet& get);

// Opens a github.com address in the default browser. Refuses any other address.
bool OpenInBrowser(const std::string& url);

// Runs one check on a background thread and holds the answer for the UI to pick up.
class Notifier {
public:
    void Start(const std::string& repo, const std::string& currentVersion, HttpGet get = DefaultHttpGet);
    bool Busy() const;
    // True exactly once per finished check, filling `out`.
    bool TakeResult(Outcome& out);

private:
    struct Shared {
        std::mutex m;
        bool running = false;
        bool finished = false;
        Outcome outcome;
    };
    std::shared_ptr<Shared> shared_ = std::make_shared<Shared>();
};

}  // namespace updatecheck
