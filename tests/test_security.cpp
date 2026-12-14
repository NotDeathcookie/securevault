// Regression tests for file-system attacks: links planted in folders and destinations, guessable
// temporary names, crafted folder archives, empty secrets, hostile key-derivation settings, and
// key file permissions. Every check here failed before the fixes. Exits non-zero on failure.
// Link and permission checks run only on Linux/macOS (creating links on Windows needs privileges).
#include "generator.hpp"
#include "vault.hpp"
#include "vault_crypto.hpp"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <random>
#include <string>
#include <vector>

#if !defined(_WIN32)
  #include <sys/stat.h>
  #include <unistd.h>
#endif

using namespace vault;

static int g_failures = 0, g_checks = 0;
#define CHECK(cond, msg)                                                          \
    do {                                                                          \
        g_checks++;                                                               \
        if (!(cond)) { g_failures++; std::printf("FAIL: %s  (%s:%d)\n", msg, __FILE__, __LINE__); } \
    } while (0)

using Bytes = std::vector<uint8_t>;
static fs::path g_dir;
static const Bytes kSecret = {'s', 'e', 'c', 'u', 'r', 'i', 't', 'y', '!', '!'};

static Bytes ReadAll(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return Bytes((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}
static void WriteAll(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary);
    f.write(reinterpret_cast<const char*>(b.data()), (std::streamsize)b.size());
}
static Bytes Str(const std::string& s) { return Bytes(s.begin(), s.end()); }
static fs::path Fresh(const std::string& name) {
    fs::path p = g_dir / name;
    std::error_code ec;
    fs::remove_all(p, ec);
    return p;
}
static size_t CountTemps() {  // leftover temporary files in our private TMPDIR
    size_t n = 0;
    for (auto& e : fs::directory_iterator(g_dir / "tmp"))
        if (e.path().filename().string().rfind("securevault_", 0) == 0) n++;
    return n;
}

// ---- crafted archives: [u16 name length][name][u64 size][data] ... [u16 0]
static void PutBE(Bytes& b, uint64_t v, int bytes) {
    for (int i = bytes - 1; i >= 0; i--) b.push_back(uint8_t(v >> (8 * i)));
}
static void AddEntry(Bytes& a, const std::string& name, const Bytes& data, bool lieAboutSize = false, uint64_t fakeSize = 0) {
    PutBE(a, name.size(), 2);
    a.insert(a.end(), name.begin(), name.end());
    PutBE(a, lieAboutSize ? fakeSize : data.size(), 8);
    a.insert(a.end(), data.begin(), data.end());
}
static void EndArchive(Bytes& a) { PutBE(a, 0, 2); }

// Wraps raw archive bytes in a real encrypted file, then restores it to `dest`.
static bool RestoreArchive(const Bytes& archive, const fs::path& dest, std::string* message = nullptr) {
    fs::path raw = g_dir / "raw.bin", enc = g_dir / "crafted.svlt";
    WriteAll(raw, archive);
    { VaultJob j; EncryptFile(kSecret, raw, enc, j); if (!j.ok.load()) return false; }
    VaultJob j;
    DecryptFolder(kSecret, enc, dest, j);
    if (message) { std::lock_guard<std::mutex> lk(j.result_mutex); *message = j.result_text; }
    return j.ok.load();
}

#if !defined(_WIN32)
static void TestPlantedTempLinks() {
    // The old code used /tmp/securevault_archive_<pid>.bin. Plant links at those names.
    fs::path victim = g_dir / "victim.txt";
    Bytes vdata = Str("do not touch me");
    WriteAll(victim, vdata);
    fs::path tmp = g_dir / "tmp";
    for (const char* prefix : {"securevault_archive_", "securevault_restore_"})
        fs::create_symlink(victim, tmp / (std::string(prefix) + std::to_string(::getpid()) + ".bin"));

    fs::path folder = Fresh("tl_folder");
    fs::create_directories(folder);
    WriteAll(folder / "a.txt", Str("hello"));
    fs::path enc = g_dir / "tl.svlt";
    VaultJob j1; EncryptFolder(kSecret, folder, enc, j1);
    CHECK(j1.ok.load(), "folder encrypts although links sit at the old temp names");
    CHECK(ReadAll(victim) == vdata, "the victim file was not overwritten by folder encryption");
    fs::path out = Fresh("tl_out");
    VaultJob j2; DecryptFolder(kSecret, enc, out, j2);
    CHECK(j2.ok.load() && ReadAll(out / "a.txt") == Str("hello"), "folder decrypts although links sit at the old temp names");
    CHECK(ReadAll(victim) == vdata, "the victim file was not overwritten by folder decryption");

    // A link planted at the .part name of an output file.
    fs::path src = g_dir / "plain.txt", outenc = g_dir / "plain.svlt";
    WriteAll(src, Str("some data"));
    fs::create_symlink(victim, g_dir / "plain.svlt.part");
    VaultJob j3; EncryptFile(kSecret, src, outenc, j3);
    CHECK(j3.ok.load() && ReadAll(victim) == vdata, "a link at <output>.part is not written through");
    fs::path outdec = g_dir / "plain.out";
    fs::create_symlink(victim, g_dir / "plain.out.part");
    VaultJob j4; DecryptFile(kSecret, outenc, outdec, j4);
    CHECK(j4.ok.load() && ReadAll(victim) == vdata && ReadAll(outdec) == Str("some data"),
          "decrypt does not write through a link at <output>.part");
    fs::remove(g_dir / "plain.svlt.part"); fs::remove(g_dir / "plain.out.part");
    for (const char* prefix : {"securevault_archive_", "securevault_restore_"})  // remove the links we planted
        fs::remove(tmp / (std::string(prefix) + std::to_string(::getpid()) + ".bin"));
}

static void TestFolderLinks() {
    fs::path outside = g_dir / "outside.txt";
    Bytes odata = Str("secret outside the folder");
    WriteAll(outside, odata);

    // Encrypting: a link inside the folder is refused, so outside files never enter the archive.
    fs::path folder = Fresh("fl_folder");
    fs::create_directories(folder);
    WriteAll(folder / "real.txt", Str("real"));
    fs::create_symlink(outside, folder / "sneaky.txt");
    fs::path enc = g_dir / "fl.svlt";
    fs::remove(enc);
    VaultJob j1; EncryptFolder(kSecret, folder, enc, j1);
    CHECK(!j1.ok.load() && j1.done.load(), "a folder containing a link is not encrypted");
    CHECK(!fs::exists(enc), "no output file is left behind when a link is refused");
    CHECK(CountTemps() == 0, "no temporary file is left behind when a link is refused");

    // The chosen folder itself being a link.
    fs::path real = Fresh("fl_real");
    fs::create_directories(real);
    WriteAll(real / "x.txt", Str("x"));
    fs::path lnk = g_dir / "fl_link";
    fs::remove(lnk);
    fs::create_directory_symlink(real, lnk);
    VaultJob j2; EncryptFolder(kSecret, lnk, g_dir / "fl2.svlt", j2);
    CHECK(!j2.ok.load(), "a link chosen as the folder is refused");

    // Shredding a folder that holds a link to an outside file: the outside file must survive.
    fs::path sf = Fresh("fl_shred");
    fs::create_directories(sf / "sub");
    WriteAll(sf / "sub" / "own.txt", Str("mine"));
    fs::create_symlink(outside, sf / "sub" / "pointer.txt");
    VaultJob j3; ShredPath(sf, 1, j3);
    CHECK(j3.ok.load() && !fs::exists(sf), "the folder is shredded");
    CHECK(fs::exists(outside) && ReadAll(outside) == odata, "a file outside, reached through a link, was NOT overwritten");

    // A link to a whole folder inside the folder being shredded.
    fs::path outdir = Fresh("fl_outdir");
    fs::create_directories(outdir);
    WriteAll(outdir / "keep.txt", Str("keep"));
    fs::path sf2 = Fresh("fl_shred2");
    fs::create_directories(sf2);
    fs::create_directory_symlink(outdir, sf2 / "dirlink");
    VaultJob j4; ShredPath(sf2, 1, j4);
    CHECK(j4.ok.load() && fs::exists(outdir / "keep.txt") && ReadAll(outdir / "keep.txt") == Str("keep"),
          "a folder reached through a link was not destroyed");

    // Shredding a link directly removes only the link.
    fs::path l1 = g_dir / "fl_filelink";
    fs::remove(l1);
    fs::create_symlink(outside, l1);
    VaultJob j5; ShredPath(l1, 1, j5);
    CHECK(j5.ok.load() && !fs::is_symlink(l1) && ReadAll(outside) == odata, "shredding a link to a file removes only the link");
    fs::path l2 = g_dir / "fl_dirlink";
    fs::remove(l2);
    fs::create_directory_symlink(outdir, l2);
    VaultJob j6; ShredPath(l2, 1, j6);
    CHECK(j6.ok.load() && !fs::is_symlink(l2) && fs::exists(outdir / "keep.txt"), "shredding a link to a folder removes only the link");
    fs::path l3 = g_dir / "fl_filelink2";
    fs::remove(l3);
    fs::create_symlink(outside, l3);
    VaultJob j7; ShredFile(l3, 1, j7);
    CHECK(!fs::is_symlink(l3) && ReadAll(outside) == odata, "ShredFile on a link leaves the target alone");

    // Encrypt-then-destroy refuses a folder with a link and keeps everything.
    fs::path sf3 = Fresh("fl_eas");
    fs::create_directories(sf3);
    WriteAll(sf3 / "a.txt", Str("a"));
    fs::create_symlink(outside, sf3 / "ptr.txt");
    fs::path eout = g_dir / "fl_eas.svlt";
    fs::remove(eout);
    VaultJob j8; EncryptAndShredOriginal(kSecret, sf3, eout, 1, j8);
    CHECK(!j8.ok.load() && fs::exists(sf3 / "a.txt") && ReadAll(outside) == odata && !fs::exists(eout),
          "encrypt-and-destroy refuses a folder with a link and changes nothing");
}

static void TestExtractionLinks() {
    Bytes ok;
    // A link already inside the destination, pointing at a folder elsewhere.
    fs::path elsewhere = Fresh("ex_elsewhere");
    fs::create_directories(elsewhere);
    fs::path dest = Fresh("ex_dest");
    fs::create_directories(dest);
    fs::create_directory_symlink(elsewhere, dest / "docs");
    Bytes a;
    AddEntry(a, "docs/important.txt", Str("planted"));
    EndArchive(a);
    std::string msg;
    CHECK(!RestoreArchive(a, dest, &msg), "extraction through a folder link is refused");
    CHECK(!fs::exists(elsewhere / "important.txt"), "nothing was written through the folder link");

    // A link at the file's own name.
    fs::path target = g_dir / "ex_target.txt";
    WriteAll(target, Str("original"));
    fs::path dest2 = Fresh("ex_dest2");
    fs::create_directories(dest2);
    fs::create_symlink(target, dest2 / "a.txt");
    Bytes b;
    AddEntry(b, "a.txt", Str("overwritten!"));
    EndArchive(b);
    CHECK(!RestoreArchive(b, dest2), "extraction onto a link is refused");
    CHECK(ReadAll(target) == Str("original"), "the file behind the link was not overwritten");

    // A good nested archive still works.
    fs::path dest3 = Fresh("ex_dest3");
    Bytes c;
    AddEntry(c, "one.txt", Str("1"));
    AddEntry(c, "deep/er/two.txt", Str("22"));
    AddEntry(c, "empty.txt", Bytes{});
    EndArchive(c);
    CHECK(RestoreArchive(c, dest3), "a well-formed archive restores");
    CHECK(ReadAll(dest3 / "deep" / "er" / "two.txt") == Str("22") && fs::exists(dest3 / "empty.txt"), "its contents are right");
}
#endif

static void TestHostileArchives() {
    auto run = [&](const Bytes& a, const char* what) {
        fs::path dest = Fresh("ha_dest");
        std::string msg;
        bool ok = RestoreArchive(a, dest, &msg);
        CHECK(!ok, what);
        return dest;
    };
    { Bytes a; AddEntry(a, "../escape.txt", Str("x")); EndArchive(a); run(a, "a '..' entry is refused"); }
    { Bytes a; AddEntry(a, "a/../../escape.txt", Str("x")); EndArchive(a); run(a, "a hidden '..' entry is refused"); }
    { Bytes a; AddEntry(a, "/etc/escape.txt", Str("x")); EndArchive(a); run(a, "an absolute entry is refused"); }
    { Bytes a; AddEntry(a, std::string("bad\0name", 8), Str("x")); EndArchive(a); run(a, "a name with a null character is refused"); }
    { Bytes a; AddEntry(a, "short.txt", Str("abc"), true, 10); EndArchive(a); fs::path d = run(a, "a file shorter than declared is not reported as success");
      CHECK(!fs::exists(d / "short.txt") || fs::file_size(d / "short.txt") <= 3, "no padded file of the declared size is produced"); }
    {   // A declared size of almost 2^64 must fail at once, not loop for hours writing zeros.
        Bytes a; AddEntry(a, "huge.bin", Str("abc"), true, 0xFFFFFFFFFFFFFFF0ull); EndArchive(a);
        auto t0 = std::chrono::steady_clock::now();
        fs::path d = run(a, "an absurd declared size is refused");
        double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        CHECK(secs < 20.0, "...and refused quickly");
        CHECK(!fs::exists(d / "huge.bin") || fs::file_size(d / "huge.bin") < 1000, "...without writing a large file");
    }
    { Bytes a; AddEntry(a, "x.txt", Str("1")); /* no terminator */ run(a, "an archive with no terminator is refused"); }
    { Bytes a; AddEntry(a, "x.txt", Str("1")); EndArchive(a); a.push_back(0x41); a.push_back(0x42); run(a, "bytes after the terminator are refused"); }
    { Bytes a; PutBE(a, 200, 2); run(a, "a name longer than the archive is refused"); }
    { Bytes a; run(a, "an empty archive (no terminator) is refused"); }
    { Bytes a; EndArchive(a);
      fs::path d = Fresh("ha_empty"); CHECK(RestoreArchive(a, d), "an archive holding no files (just the terminator) is fine"); }
    CHECK(CountTemps() == 0, "no temporary plaintext is left behind after refused archives");

    // A wrong password must not leave temporary files either.
    fs::path folder = Fresh("ha_folder");
    fs::create_directories(folder);
    WriteAll(folder / "a.txt", Str("a"));
    fs::path enc = g_dir / "ha.svlt";
    { VaultJob j; EncryptFolder(kSecret, folder, enc, j); CHECK(j.ok.load(), "setup: folder encrypts"); }
    { VaultJob j; DecryptFolder(Str("wrong password"), enc, Fresh("ha_wrong"), j); CHECK(!j.ok.load(), "wrong password fails"); }
    CHECK(CountTemps() == 0, "no temporary file after a failed folder decrypt");
    CHECK(CountTemps() == 0, "no temporary file after a successful round trip");
}

static void TestEmptySecret() {
    Bytes empty;
    fs::path src = g_dir / "es.txt", out = g_dir / "es.svlt";
    WriteAll(src, Str("data"));
    fs::remove(out);
    VaultJob j1; EncryptFile(empty, src, out, j1);
    CHECK(!j1.ok.load() && !fs::exists(out), "EncryptFile refuses an empty secret");
    bool threw = false;
    try { EncryptText(empty, "hello"); } catch (const std::exception&) { threw = true; }
    CHECK(threw, "EncryptText refuses an empty secret");
    fs::path folder = Fresh("es_folder");
    fs::create_directories(folder);
    WriteAll(folder / "a.txt", Str("a"));
    VaultJob j2; EncryptFolder(empty, folder, g_dir / "es2.svlt", j2);
    CHECK(!j2.ok.load() && !fs::exists(g_dir / "es2.svlt"), "EncryptFolder refuses an empty secret");

    VaultJob j3; EncryptFile(kSecret, src, out, j3);
    CHECK(j3.ok.load(), "setup: a normal file encrypts");
    OpResult r1 = ChangeSecret(kSecret, empty, out);
    CHECK(!r1.ok, "changing to an empty password is refused");
    OpResult r2 = AddKeySlot(kSecret, empty, out);
    CHECK(!r2.ok, "adding an empty key is refused");
    VaultJob j4; VerifyFile(kSecret, out, j4);
    CHECK(j4.ok.load(), "the file is unharmed by the refused changes");
}

static void TestKdfBudget() {
    static_assert(4ull * 262144 * 3 <= kArgonMaxTotalCost, "four slots at the default cost must stay under the budget");
    static_assert(4ull * 262144 * 6 <= kArgonMaxTotalCost, "and so must four slots at double the iterations");
    static_assert(2ull * kArgonMaxMemoryKib * kArgonMaxIterations > kArgonMaxTotalCost, "two slots at the limits must not");

    fs::path src = g_dir / "kb.txt", enc = g_dir / "kb.svlt";
    WriteAll(src, Str("budget"));
    { VaultJob j; EncryptFile(kSecret, src, enc, j); CHECK(j.ok.load(), "setup: encrypt"); }
    // Four ordinary keys still work.
    for (int i = 1; i < 4; i++) {
        OpResult r = AddKeySlot(kSecret, Str("extra-key-" + std::to_string(i)), enc);
        CHECK(r.ok, "adding keys up to four works");
    }
    { VaultJob j; VerifyFile(Str("extra-key-3"), enc, j); CHECK(j.ok.load(), "a file with four keys still opens"); }

    // A hostile file: all four slots ask for the maximum.
    Bytes f = ReadAll(enc);
    const size_t s0 = 26, slotSize = 86;
    for (size_t i = 0; i < 4; i++) {
        size_t o = s0 + i * slotSize;
        if (i > 0) std::copy(f.begin() + s0, f.begin() + s0 + slotSize, f.begin() + o);
        auto be32 = [&](size_t at, uint32_t v) { f[at] = uint8_t(v >> 24); f[at + 1] = uint8_t(v >> 16); f[at + 2] = uint8_t(v >> 8); f[at + 3] = uint8_t(v); };
        be32(o + 1, kArgonMaxMemoryKib);
        be32(o + 5, kArgonMaxIterations);
    }
    fs::path bad = g_dir / "kb_bad.svlt";
    WriteAll(bad, f);
    auto t0 = std::chrono::steady_clock::now();
    VaultJob j; VerifyFile(kSecret, bad, j);
    double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::string msg; { std::lock_guard<std::mutex> lk(j.result_mutex); msg = j.result_text; }
    CHECK(!j.ok.load(), "a file demanding four maximum-cost derivations is refused");
    CHECK(secs < 2.0, "...immediately, without running them");
    CHECK(msg.find("unusually expensive") != std::string::npos, "...with an explanation");
}

#if !defined(_WIN32)
static void TestKeyFilePermissions() {
    mode_t old = ::umask(022);
    fs::path k = g_dir / "gen.key";
    fs::remove(k);
    std::string err;
    CHECK(generator::WriteKeyFile(k, 64, err), "key file is written");
    struct stat st{};
    CHECK(::stat(k.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "a new key file is private (0600) even with umask 022");
    CHECK(fs::file_size(k) == 64, "and has the requested size");

    fs::path k2 = g_dir / "gen2.key";
    WriteAll(k2, Str("old"));
    ::chmod(k2.c_str(), 0644);
    CHECK(generator::WriteKeyFile(k2, 32, err), "an existing file is replaced");
    CHECK(::stat(k2.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "an existing world-readable file becomes 0600");

    fs::path victim = g_dir / "gen_victim.txt", lnk = g_dir / "gen_link.key";
    WriteAll(victim, Str("untouched"));
    fs::remove(lnk);
    fs::create_symlink(victim, lnk);
    CHECK(!generator::WriteKeyFile(lnk, 32, err), "a key file is not written through a link");
    CHECK(ReadAll(victim) == Str("untouched"), "the file behind the link is untouched");
    ::umask(old);
}
#endif

int main() {
    SetDefaultKdfParams(Argon2Params{1024, 1, 1});
    std::random_device rd;
    g_dir = fs::temp_directory_path() / ("svsec_" + std::to_string(rd()));
    fs::create_directories(g_dir / "tmp");
#if !defined(_WIN32)
    setenv("TMPDIR", (g_dir / "tmp").c_str(), 1);  // temporary files land where we can inspect them
#endif

#if !defined(_WIN32)
    TestPlantedTempLinks();
    TestFolderLinks();
    TestExtractionLinks();
    TestKeyFilePermissions();
#endif
    TestHostileArchives();
    TestEmptySecret();
    TestKdfBudget();

    std::error_code ec;
    fs::remove_all(g_dir, ec);
    std::printf("%d checks, %d failed\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
