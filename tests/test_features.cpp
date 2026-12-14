// Tests for the 2.1 features: password strength estimate, update check logic (no network used),
// the new settings fields, and "encrypt, then destroy the original".
// Build with -DSECUREVAULT_BUILD_TESTS=ON, run the feature_tests binary. Exits non-zero on failure.
#include "settings.hpp"
#include "strength.hpp"
#include "updatecheck.hpp"
#include "vault.hpp"

#include <cstdio>
#include <fstream>
#include <random>
#include <sstream>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

using namespace vault;

static int g_failures = 0, g_checks = 0;
#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) { g_failures++; std::printf("FAIL: %s  (%s:%d)\n", msg, __FILE__, __LINE__); } \
    } while (0)

using Bytes = std::vector<uint8_t>;
static fs::path g_dir;
static const Bytes kSecret = {'c', 'o', 'r', 'r', 'e', 'c', 't', ' ', 'h', 'o', 'r', 's', 'e'};

static Bytes ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void WriteAll(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()), (std::streamsize)b.size());
}
static Bytes RandomData(size_t n, unsigned seed) {
    std::mt19937 rng(seed);
    Bytes b(n);
    for (auto& x : b) x = (uint8_t)rng();
    return b;
}

// ---------------------------------------------------------------- strength

static void TestStrength() {
    using strength::Estimate;
    CHECK(Estimate("").label.empty() && Estimate("").level == 0, "empty input: level 0, empty label");
    for (const char* weak : {"password", "Password1!", "abc123", "qwertyuiopasdf", "aaaaaaaaaaaa", "123456789012", "a"})
        CHECK(Estimate(weak).level == 0, (std::string("very weak: ") + weak).c_str());

    CHECK(Estimate("k7#Vq!2mZp@9xL4$wRtB").level == 4, "20 random characters are strong");
    CHECK(Estimate("k7#Vq!2mZp@9").level >= 3, "12 random characters are at least good");
    CHECK(Estimate("k7#Vq!2").level <= 1, "7 characters never rate well");
    CHECK(Estimate("Tr0ub4dor&3").level <= 2, "11 characters never exceed fair");
    CHECK(Estimate("correct horse battery staple").level <= 3, "a famous phrase is not rated strong");
    CHECK(Estimate("kitchen-table-purple-river-seven-lamp").level >= 3, "six random words are good");
    CHECK(Estimate("Summer2024!").level <= 2, "word + year + symbol is at most fair");
    CHECK(Estimate("mypassword2024").level <= 2, "a common base word is at most fair");

    // Longer is never worse for the same pattern, and the levels stay in range.
    CHECK(Estimate("k7#Vq!2mZp@9xL4$wRtB").bits > Estimate("k7#Vq!2mZp@9").bits, "more characters, more bits");
    for (const char* s : {"", "x", "héllo wörld ünïcode pässword", "密码密码密码密码密码密码", "\xff\xfe\xfd"}) {
        auto r = Estimate(s);
        CHECK(r.level >= 0 && r.level <= 4 && r.bits >= 0.0, "odd input stays in range");
    }
    std::string huge(10000, 'x');
    for (size_t i = 0; i < huge.size(); i += 7) huge[i] = char('a' + i % 26);
    auto r = Estimate(huge);
    CHECK(r.level >= 0 && r.level <= 4, "a 10,000 character input finishes and is in range");
    CHECK(!Estimate("password").hint.empty(), "weak passwords come with a hint");
}

// ----------------------------------------------------------- version logic

static void TestVersions() {
    using namespace updatecheck;
    std::vector<int> p;
    CHECK(ParseVersion("v2.1", p) && p == std::vector<int>({2, 1}), "v2.1 parses");
    CHECK(ParseVersion("2.0.1", p) && p == std::vector<int>({2, 0, 1}), "2.0.1 parses");
    for (const char* bad : {"", "v", "2.1-beta", "2..1", ".2", "2.", "abc", "2.1 ", "1.2.3.4.5", "99999999999.1", "-1.0", "2.1+x"})
        CHECK(!ParseVersion(bad, p), (std::string("rejected: ") + bad).c_str());

    CHECK(IsNewer("v2.1.0", "2.0"), "2.1.0 is newer than 2.0");
    CHECK(IsNewer("2.0", "1.9.9"), "2.0 is newer than 1.9.9");
    CHECK(!IsNewer("2.0.0", "2.0"), "2.0.0 equals 2.0");
    CHECK(!IsNewer("2.0", "2.0.0"), "2.0 equals 2.0.0");
    CHECK(!IsNewer("1.9", "2.0"), "older is not newer");
    CHECK(!IsNewer("2.1-beta", "2.0"), "pre-release tags are ignored");
    CHECK(!IsNewer("garbage", "2.0") && !IsNewer("3.0", "garbage"), "unparseable versions are never newer");

    CHECK(IsValidRepo("NotDeathcookie/securevault"), "repo name accepted");
    for (const char* bad : {"", "noslash", "a/b/c", "a b/c", "/x", "x/", "a/b?x=1", "a/b\"", "../etc"})
        CHECK(!IsValidRepo(bad), (std::string("repo rejected: ") + bad).c_str());

    std::string url;
    CHECK(ReleasePageUrl("NotDeathcookie/securevault", "v2.1.0", url) &&
              url == "https://github.com/NotDeathcookie/securevault/releases/tag/v2.1.0",
          "release page url is built locally");
    CHECK(!ReleasePageUrl("a/b", "v2.1\"; rm", url), "hostile tag refused in the url");
    CHECK(!ReleasePageUrl("a/b", "../../x", url), "path tag refused in the url");
    CHECK(!OpenInBrowser("https://evil.example/x"), "only github.com is ever opened");
    CHECK(!OpenInBrowser("file:///etc/passwd"), "file: addresses are refused");
}

static void TestExtractAndCheck() {
    using namespace updatecheck;
    std::string tag;
    CHECK(ExtractTag("{\"url\":\"x\",\"tag_name\":\"v2.1.0\",\"name\":\"n\"}", tag) && tag == "v2.1.0", "tag extracted");
    CHECK(ExtractTag("{ \"tag_name\" : \"v3\" }", tag) && tag == "v3", "spacing tolerated");
    CHECK(!ExtractTag("{}", tag), "no tag_name");
    CHECK(!ExtractTag("{\"tag_name\":\"v2.1\\\"; rm\"}", tag), "escaped quote refused");
    CHECK(!ExtractTag("{\"tag_name\":\"v2.1\\\"; rm -rf /\"}", tag), "hostile tag refused");
    CHECK(!ExtractTag("{\"tag_name\":\"" + std::string(40, '1') + "\"}", tag), "over-long tag refused");
    CHECK(!ExtractTag("{\"tag_name\":\"a/b\"}", tag), "slash in tag refused");
    CHECK(!ExtractTag("{\"tag_name\":\"\"}", tag), "empty tag refused");
    CHECK(!ExtractTag("{\"tag_name\":5}", tag), "non-string tag refused");

    auto fake = [](const std::string& body, bool ok = true, std::string err = "") {
        return HttpGet([=](const std::string&, std::string& b, std::string& e) { b = body; e = err; return ok; });
    };
    const std::string repo = "NotDeathcookie/securevault";
    auto o = Check(repo, "2.0", fake("{\"tag_name\":\"v2.1.0\"}"));
    CHECK(o.state == Outcome::State::Available && o.tag == "v2.1.0" &&
              o.url == "https://github.com/NotDeathcookie/securevault/releases/tag/v2.1.0",
          "newer release is offered with a locally built url");
    o = Check(repo, "2.1", fake("{\"tag_name\":\"v2.1.0\"}"));
    CHECK(o.state == Outcome::State::UpToDate, "same version is up to date");
    o = Check(repo, "2.1", fake("{\"tag_name\":\"v2.0.0\"}"));
    CHECK(o.state == Outcome::State::UpToDate, "an older latest is up to date");
    o = Check(repo, "2.0", fake("{\"tag_name\":\"v2.1-beta\"}"));
    CHECK(o.state != Outcome::State::Available, "pre-release is never offered");
    o = Check(repo, "2.0", fake("not json at all"));
    CHECK(o.state == Outcome::State::Failed && !o.error.empty(), "garbage reply fails with a message");
    o = Check(repo, "2.0", fake("", false, "no network"));
    CHECK(o.state == Outcome::State::Failed && o.error.find("no network") != std::string::npos, "network error is reported");
    o = Check("bad repo", "2.0", fake("{\"tag_name\":\"v9\"}"));
    CHECK(o.state == Outcome::State::Failed, "invalid repo name fails");
    o = Check(repo, "2.0", fake("{\"body\":\"see \\\"tag_name\\\": \\\"v9.9\\\"\",\"tag_name\":\"v2.1.0\"}"));
    CHECK(o.state == Outcome::State::Available && o.tag == "v2.1.0", "a decoy tag_name inside the notes is ignored");

    std::string asked;
    Check(repo, "2.0", HttpGet([&](const std::string& u, std::string& b, std::string&) { asked = u; b = "{}"; return true; }));
    CHECK(asked == "https://api.github.com/repos/NotDeathcookie/securevault/releases/latest", "asks the releases/latest endpoint");

    Notifier n;
    n.Start(repo, "2.0", fake("{\"tag_name\":\"v2.5\"}"));
    Outcome got;
    bool taken = false;
    for (int i = 0; i < 500 && !taken; i++) {
        taken = n.TakeResult(got);
        if (!taken) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    CHECK(taken && got.state == Outcome::State::Available && got.tag == "v2.5", "notifier delivers the result");
    CHECK(!n.TakeResult(got), "the result is delivered only once");
}

// ---------------------------------------------------------------- settings

static void TestSettingsFields() {
    settings::Ui u;
    CHECK(u.checkUpdates, "update check is on by default");
    CHECK(u.skipVersion.empty(), "no skipped version by default");
    u.checkUpdates = false;
    u.skipVersion = "2.1.0";
    std::ostringstream out;
    settings::Write(out, u);
    std::istringstream in(out.str());
    settings::Ui r = settings::Parse(in);
    CHECK(r == u && !r.checkUpdates && r.skipVersion == "2.1.0", "update settings round trip");

    std::istringstream g1("skip_version=2.1\"; rm -rf /\ncheck_updates=1\n");
    CHECK(settings::Parse(g1).skipVersion.find_first_not_of("0123456789.") == std::string::npos,
          "garbage skip_version is cleaned to digits and dots");
    std::istringstream g2("skip_version=" + std::string(500, '9') + "\n");
    CHECK(settings::Parse(g2).skipVersion.size() <= 24, "skip_version length is capped");
    std::istringstream g3("check_updates=abc\n");
    CHECK(settings::Parse(g3).checkUpdates == settings::Ui().checkUpdates, "non-numeric check_updates ignored");
    std::istringstream g4("check_updates=0\nshred_passes=3\n");
    auto p4 = settings::Parse(g4);
    CHECK(!p4.checkUpdates && p4.shredPasses == 3, "other settings unaffected");
}

// --------------------------------------------------- encrypt, then destroy

static void TestShredOriginal() {
    VaultJob j0;
    // A single file.
    fs::path f = g_dir / "doc.txt", out = g_dir / "doc.txt.svlt";
    Bytes data = RandomData(150000, 7);
    WriteAll(f, data);
    VaultJob j1;
    EncryptAndShredOriginal(kSecret, f, out, 1, j1);
    CHECK(j1.ok.load() && j1.done.load(), "encrypt and shred a file succeeds");
    CHECK(!fs::exists(f), "the original file is gone");
    CHECK(fs::exists(out), "the encrypted file exists");
    fs::path back = g_dir / "doc.back";
    VaultJob j2; DecryptFile(kSecret, out, back, j2);
    CHECK(j2.ok.load() && ReadAll(back) == data, "the encrypted file decrypts to the original bytes");
    CHECK(j1.progress.load() >= 0.99f, "progress reaches the end");

    // A folder.
    fs::path d = g_dir / "folder";
    fs::create_directories(d / "sub");
    WriteAll(d / "a.bin", RandomData(1000, 1));
    WriteAll(d / "sub" / "b.bin", RandomData(70000, 2));
    fs::path dout = g_dir / "folder.svlt";
    VaultJob j3;
    EncryptAndShredOriginal(kSecret, d, dout, 2, j3);
    CHECK(j3.ok.load() && !fs::exists(d) && fs::exists(dout), "folder: original gone, archive present");
    fs::path restored = g_dir / "restored";
    VaultJob j4; DecryptFolder(kSecret, dout, restored, j4);
    CHECK(j4.ok.load() && ReadAll(restored / "sub" / "b.bin") == RandomData(70000, 2) &&
              ReadAll(restored / "a.bin") == RandomData(1000, 1),
          "folder contents survive the round trip");

    // Output inside the folder that would be destroyed: refuse, change nothing.
    fs::path d2 = g_dir / "folder2";
    fs::create_directories(d2);
    WriteAll(d2 / "keep.bin", RandomData(500, 3));
    VaultJob j5;
    EncryptAndShredOriginal(kSecret, d2, d2 / "out.svlt", 1, j5);
    CHECK(!j5.ok.load() && j5.done.load(), "output inside the folder is refused");
    CHECK(fs::exists(d2 / "keep.bin") && !fs::exists(d2 / "out.svlt"), "nothing was changed when refused");

    // Failed encryption keeps the original.
    fs::path f2 = g_dir / "precious.txt";
    WriteAll(f2, RandomData(2000, 4));
    VaultJob j6;
    EncryptAndShredOriginal(kSecret, f2, f / "cannot" / "be" / "here.svlt", 1, j6);  // parent is not a folder
    CHECK(!j6.ok.load() && j6.done.load(), "unwritable output fails");
    CHECK(fs::exists(f2) && ReadAll(f2) == RandomData(2000, 4), "a failed encrypt keeps the original intact");

    // Missing original.
    VaultJob j7;
    EncryptAndShredOriginal(kSecret, g_dir / "nothing.txt", g_dir / "nothing.svlt", 1, j7);
    CHECK(!j7.ok.load() && j7.done.load(), "missing original fails cleanly");
}

// Wiping a job's stored text, including from code that already holds the lock (the GUI's PollJob
// does). Locking the same mutex twice crashed the windowed app on every text operation.
static void TestWipeResult() {
    VaultJob j;
    j.SetResult(true, "decrypted secret text");
    {
        std::lock_guard<std::mutex> lk(j.result_mutex);
        j.WipeResultLocked();  // must not try to lock again
        CHECK(j.result_text.empty(), "WipeResultLocked clears the text while the lock is held");
    }
    j.SetResult(true, "more secret text");
    j.WipeResult();
    std::lock_guard<std::mutex> lk(j.result_mutex);
    CHECK(j.result_text.empty(), "WipeResult clears the text");
}

int main() {
    SetDefaultKdfParams(Argon2Params{1024, 1, 1});
    std::random_device rd;
    g_dir = fs::temp_directory_path() / ("svfeat_" + std::to_string(rd()));
    fs::create_directories(g_dir);

    TestStrength();
    TestVersions();
    TestExtractAndCheck();
    TestSettingsFields();
    TestShredOriginal();
    TestWipeResult();

    std::error_code ec;
    fs::remove_all(g_dir, ec);
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
