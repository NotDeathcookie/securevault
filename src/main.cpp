// Secure Vault GUI
// A C++ / Dear ImGui rewrite of secure_vault-wy-hash.py, styled after the
// pink-neon "card dashboard" reference screenshot.
//
// AES-256-GCM + PBKDF2-HMAC-SHA256 crypto lives in vault.{hpp,cpp}; this file
// is purely presentation + state glue.

#include "imgui.h"
#include "imgui_impl_glfw.h"
#include "imgui_impl_opengl3.h"
#include <GLFW/glfw3.h>

#include "vault.hpp"
#include "theme.hpp"
#include "pathutil.hpp"
#include "filedialog.hpp"
#include "generator.hpp"
#include "launchargs.hpp"
#include "platform_args.hpp"
#include "settings.hpp"
#include "shellintegration.hpp"
#include "strength.hpp"
#include "version.hpp"
#ifdef SV_UPDATE_REPO
#include "updatecheck.hpp"
#endif

// Optional build-time customisation. A derived build can set these with compiler
// definitions: SV_APP_NAME / SV_LOGO_TEXT rename the app, SV_THEME_MAROON picks
// the alternative palette (theme.hpp), and SV_EXTRAS adds one extra tab drawn by
// extras.hpp (extras::kTabName, extras::Init(), extras::Draw()).
#ifndef SV_APP_NAME
#define SV_APP_NAME "Secure Vault"
#endif
#ifndef SV_APP_ID
#define SV_APP_ID "SecureVault"  // names the Explorer registry entries; must be plain ASCII
#endif
#ifndef SV_SETTINGS_DIR
#define SV_SETTINGS_DIR "SecureVault"
#endif
#ifndef SV_LOGO_TEXT
#define SV_LOGO_TEXT "VAULT"
#endif
#ifdef SV_EXTRAS
#include "extras.hpp"
#endif

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

enum class Mode { Text, File, Folder };

struct LogLine {
    std::string timestamp;
    std::string text;
    bool ok;
};

// Which part of the UI started the running job, so its result lands in the right place.
enum class Target { Home, Hash, Shred, Verify, Change };

constexpr int kAutoLockMinutes[] = {0, 1, 5, 15, 30};  // 0 = off

struct AppState {
    // Navigation
    int activeTab = 0;  // 0 = Home, 1 = Log, 2 = Tools, 3 = Generate
    bool privateMode = false;  // masks the password field + log contents

    // Operation selection (Home tab)
    Mode mode = Mode::Text;
    bool deleteOriginal = false;   // encrypt a file/folder, check the result, then destroy the original
    bool jobWasText = false;       // the running/last Home job handled text, whose result must stay out of the log
    bool jobWasEncrypt = false;
    bool encryptDirection = true;  // true = encrypt, false = decrypt

    char message[8192] = "";       // text mode input (plaintext or b64 payload)
    char path[1024] = "";          // file/folder path
    char password[256] = "";
    bool useKeyfile = false;
    char keyfilePath[1024] = "";

    char resultBuffer[16384] = "";  // last textual result (payload / decrypted text / messages)

    // Tools tab
    char hashPath[1024] = "";
    int hashAlgoIdx = 0;  // index into kHashAlgoNames
    char hashResult[256] = "";

    char shredPath[1024] = "";
    std::string shredStatus;
    bool shredOk = true;
    int shredPasses = 2;
    bool shredConfirmed = false;

    // Inspect / verify (Tools tab)
    char inspectPath[1024] = "";

    // Manage tab: change password, right-click menu
    char chgFile[1024] = "";
    char recDir[1024] = "";        // folder where a new recovery key file is saved
    char chgOldPw[256] = "";
    char chgOldKey[1024] = "";
    bool chgOldUseKey = false;
    char chgNew1[256] = "";
    char chgNew2[256] = "";
    char chgNewKey[1024] = "";
    bool chgNewUseKey = false;
    int manageMode = 0;  // 0 = change password, 1 = add a key, 2 = remove a key, 3 = recovery key
    std::string manageStatus;
    bool manageOk = true;
    std::string shellStatus;
    bool shellOk = true;
    bool shellKnown = false;
    bool shellRegistered = false;
    std::string inspectSummary;
    std::string verifyLine;
    bool verifyOk = true;

    // Generate tab
    int genMode = 0;  // 0 = password, 1 = passphrase
    generator::PasswordOptions genOpts;
    int genWords = 6;
    char genOutput[512] = "";
    std::string genNote;
    std::string keyfileMessage;
    bool keyfileOk = true;
    bool pendingKeyfile = false;

    // Clipboard auto-clear and idle auto-lock
    std::string clipboardCopied;
    double clipboardClearAt = 0.0;
    int autoLockIdx = 2;  // 5 minutes
    double lastActivity = 0.0;

    // Update notifier (only used when built with SV_UPDATE_REPO)
    bool checkUpdates = true;
    std::string skipVersion;        // a release the person chose to ignore
    bool updateBannerHidden = false;  // "Remind me later": hidden until the next start
    bool updateManual = false;      // the running check was started by "Check now"
    std::string updateStatus;       // result line of a manual check
    bool updateStatusOk = true;
    bool updateAvailable = false;
    std::string updateTag, updateUrl;
    bool openUpdatePopup = false;
#ifdef SV_UPDATE_REPO
    updatecheck::Notifier notifier;
#endif

    Target jobTarget = Target::Home;

    // A file or folder dropped on the window (filled by a GLFW callback, handled each frame).
    std::vector<std::string> pendingDrops;  // everything dropped on the window, handled between frames
    std::vector<std::string> batchPaths;    // several files chosen at once (Home, File mode)

    // Job + stats
    vault::VaultJob job;
    bool jobConsumed = true;
    int attempts = 0, successes = 0, failures = 0;
    uint64_t bytesProcessed = 0;

    std::deque<float> progressHistory;  // rolling sparkline of recent activity
    std::vector<LogLine> logLines;

    // A "Browse" click is recorded here and handled between frames, so the
    // blocking system dialog never opens in the middle of drawing the UI.
    char* browseTarget = nullptr;
    size_t browseCap = 0;
    filedialog::Kind browseKind = filedialog::Kind::OpenFile;

    std::thread worker;
};

const char* kHashAlgoNames[] = {"SHA-256", "SHA-512", "SHA-384", "SHA-1", "MD5"};
vault::HashAlgo kHashAlgoEnum[] = {vault::HashAlgo::SHA256, vault::HashAlgo::SHA512,
                                   vault::HashAlgo::SHA384, vault::HashAlgo::SHA1,
                                   vault::HashAlgo::MD5};

std::string NowString() {
    auto t = std::time(nullptr);
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02d:%02d:%02d", tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

void AddLog(AppState& app, const std::string& text, bool ok) {
    app.logLines.push_back({NowString(), text, ok});
    if (app.logLines.size() > 200) app.logLines.erase(app.logLines.begin());
}

// Overwrites a buffer in a way the compiler cannot optimise away.
void Wipe(void* p, size_t n) {
    volatile unsigned char* v = static_cast<volatile unsigned char*>(p);
    while (n--) *v++ = 0;
}

std::vector<uint8_t> ReadSecretFrom(bool useKeyfile, const char* password, const char* keyfilePath) {
    if (useKeyfile) {
        std::ifstream f(pathutil::ToPath(pathutil::CleanPath(keyfilePath)), std::ios::binary);
        if (!f) throw std::runtime_error("Could not open key file.");
        return std::vector<uint8_t>(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    std::string pw(password);
    std::vector<uint8_t> out(pw.begin(), pw.end());
    Wipe(&pw[0], pw.size());
    return out;
}

std::vector<uint8_t> GetSecret(AppState& app) {
    return ReadSecretFrom(app.useKeyfile, app.password, app.keyfilePath);
}

bool JobBusy(AppState& app) { return app.job.running.load(); }

// Launches the currently-configured operation on a background thread.
void StartOperation(AppState& app) {
    if (JobBusy(app)) return;
    app.job.running = true;
    app.job.done = false;
    app.job.cancel = false;
    app.job.progress = 0.0f;
    app.jobConsumed = false;
    app.jobTarget = Target::Home;
    app.resultBuffer[0] = '\0';

    if (app.worker.joinable()) app.worker.join();

    Mode mode = app.mode;
    bool enc = app.encryptDirection;
    app.jobWasText = (mode == Mode::Text);
    app.jobWasEncrypt = enc;

    try {
        std::vector<uint8_t> secret = GetSecret(app);
        // An empty password or an empty key file would make a file anyone can open.
        if (enc && secret.empty())
            throw std::runtime_error(app.useKeyfile ? "That key file is empty. Choose a different key file."
                                                    : "Enter a password first. An empty password would not protect anything.");

        if (mode == Mode::Text) {
            // Text ops are effectively instant; still run off-thread for consistency.
            std::string input(app.message);
            app.worker = std::thread([&app, secret, input, enc]() {
                try {
                    std::string out = enc ? vault::EncryptText(secret, input)
                                           : vault::DecryptText(secret, input);
                    app.job.progress = 1.0f;
                    app.job.SetResult(true, out);
                } catch (const std::exception& e) {
                    app.job.SetResult(false, e.what());
                }
            });
        } else if (mode == Mode::File && app.batchPaths.size() > 1) {
            std::vector<vault::BatchItem> items;
            for (const std::string& b : app.batchPaths) {
                std::string in = pathutil::CleanPath(b);
                items.push_back({pathutil::ToPath(in), pathutil::ToPath(pathutil::FileOutputPath(in, enc))});
            }
            const bool destroy = enc && app.deleteOriginal;
            const int passes = app.shredPasses;
            app.worker = std::thread([&app, secret, items, enc, destroy, passes]() {
                vault::ProcessBatch(secret, items, enc, destroy, passes, app.job);
            });
        } else if (mode == Mode::File) {
            std::string inPath = pathutil::CleanPath(app.path);
            if (inPath.empty()) throw std::runtime_error("Enter a file path first.");
            std::string outPath = pathutil::FileOutputPath(inPath, enc);
            const bool destroy = enc && app.deleteOriginal;
            const int passes = app.shredPasses;
            app.worker = std::thread([&app, secret, inPath, outPath, enc, destroy, passes]() {
                using pathutil::ToPath;
                if (destroy)  vault::EncryptAndShredOriginal(secret, ToPath(inPath), ToPath(outPath), passes, app.job);
                else if (enc) vault::EncryptFile(secret, ToPath(inPath), ToPath(outPath), app.job);
                else          vault::DecryptFile(secret, ToPath(inPath), ToPath(outPath), app.job);
            });
        } else {  // Folder
            std::string inPath = pathutil::CleanPath(app.path);
            if (inPath.empty()) throw std::runtime_error("Enter a folder path first.");
            std::string outPath = pathutil::FolderOutputPath(inPath, enc);
            const bool destroy = enc && app.deleteOriginal;
            const int passes = app.shredPasses;
            app.worker = std::thread([&app, secret, inPath, outPath, enc, destroy, passes]() {
                using pathutil::ToPath;
                if (destroy)  vault::EncryptAndShredOriginal(secret, ToPath(inPath), ToPath(outPath), passes, app.job);
                else if (enc) vault::EncryptFolder(secret, ToPath(inPath), ToPath(outPath), app.job);
                else          vault::DecryptFolder(secret, ToPath(inPath), ToPath(outPath), app.job);
            });
        }
    } catch (const std::exception& e) {
        app.job.SetResult(false, e.what());
    }
}

void StartHash(AppState& app) {
    if (JobBusy(app)) return;
    app.job.running = true;
    app.job.done = false;
    app.job.cancel = false;
    app.job.progress = 0.0f;
    app.jobConsumed = false;
    app.jobTarget = Target::Hash;
    app.hashResult[0] = '\0';
    if (app.worker.joinable()) app.worker.join();

    std::string p = pathutil::CleanPath(app.hashPath);
    if (p.empty()) { app.job.SetResult(false, "Enter a file path first."); return; }
    vault::HashAlgo algo = kHashAlgoEnum[app.hashAlgoIdx];
    app.worker = std::thread([&app, p, algo]() {
        vault::HashFile(pathutil::ToPath(p), algo, app.job);
    });
}

void StartShred(AppState& app) {
    if (JobBusy(app) || !app.shredConfirmed) return;
    app.job.running = true;
    app.job.done = false;
    app.job.cancel = false;
    app.job.progress = 0.0f;
    app.jobConsumed = false;
    app.jobTarget = Target::Shred;
    app.shredStatus.clear();
    if (app.worker.joinable()) app.worker.join();

    std::string p = pathutil::CleanPath(app.shredPath);
    if (p.empty()) { app.job.SetResult(false, "Enter a file or folder path first."); return; }
    int passes = app.shredPasses;
    app.worker = std::thread([&app, p, passes]() {
        vault::ShredPath(pathutil::ToPath(p), passes, app.job);
    });
}

void StartChange(AppState& app) {
    if (JobBusy(app)) return;
    app.job.running = true;
    app.job.done = false;
    app.job.cancel = false;
    app.job.progress = 0.0f;
    app.jobConsumed = false;
    app.jobTarget = Target::Change;
    app.manageStatus.clear();
    if (app.worker.joinable()) app.worker.join();

    std::string p = pathutil::CleanPath(app.chgFile);
    if (p.empty()) { app.job.SetResult(false, "Enter the encrypted file first."); return; }
    try {
        std::vector<uint8_t> oldSecret = ReadSecretFrom(app.chgOldUseKey, app.chgOldPw, app.chgOldKey);
        if (oldSecret.empty()) throw std::runtime_error("Enter the current password or key file.");
        const int op = app.manageMode;
        std::vector<uint8_t> newSecret;
        if (op == 0 || op == 1) {  // removing a key, or making a recovery key, needs no new secret by hand
            if (app.chgNewUseKey) {
                newSecret = ReadSecretFrom(true, "", app.chgNewKey);
                if (newSecret.empty()) throw std::runtime_error("The new key file is empty.");
            } else {
                if (std::strcmp(app.chgNew1, app.chgNew2) != 0)
                    throw std::runtime_error("The two new passwords do not match.");
                if (!app.chgNew1[0]) throw std::runtime_error("Enter a new password.");
                newSecret = ReadSecretFrom(false, app.chgNew1, "");
            }
        }
        std::string recKeyPath;
        if (op == 3) {
            std::string dir = pathutil::CleanPath(app.recDir);
            if (dir.empty()) throw std::runtime_error("Choose the folder to save the recovery key in, such as a USB drive.");
            std::error_code dec;
            if (!std::filesystem::is_directory(pathutil::ToPath(dir), dec))
                throw std::runtime_error("That folder does not exist.");
            recKeyPath = (pathutil::ToPath(dir) / (pathutil::ToPath(p).filename().string() + ".recovery.key")).string();
        }
        app.worker = std::thread([&app, oldSecret, newSecret, p, op, recKeyPath]() mutable {
            vault::OpResult r = op == 0 ? vault::ChangeSecret(oldSecret, newSecret, pathutil::ToPath(p))
                              : op == 1 ? vault::AddKeySlot(oldSecret, newSecret, pathutil::ToPath(p))
                              : op == 2 ? vault::RemoveKeySlot(oldSecret, pathutil::ToPath(p))
                                        : generator::CreateRecoveryKey(oldSecret, pathutil::ToPath(p), pathutil::ToPath(recKeyPath));
            vault::SecureZero(oldSecret.data(), oldSecret.size());
            vault::SecureZero(newSecret.data(), newSecret.size());
            app.job.SetResult(r.ok, r.message);
        });
    } catch (const std::exception& e) {
        app.job.SetResult(false, e.what());
    }
}

void StartVerify(AppState& app) {
    if (JobBusy(app)) return;
    app.job.running = true;
    app.job.done = false;
    app.job.cancel = false;
    app.job.progress = 0.0f;
    app.jobConsumed = false;
    app.jobTarget = Target::Verify;
    app.verifyLine.clear();
    if (app.worker.joinable()) app.worker.join();

    std::string p = pathutil::CleanPath(app.inspectPath);
    if (p.empty()) { app.job.SetResult(false, "Enter a file path first."); return; }
    try {
        std::vector<uint8_t> secret = GetSecret(app);
        app.worker = std::thread([&app, secret, p]() {
            vault::VerifyFile(secret, pathutil::ToPath(p), app.job);
        });
    } catch (const std::exception& e) {
        app.job.SetResult(false, e.what());
    }
}

// Pulls a finished job's result into the right place in app state + log/stats.
void PollJob(AppState& app) {
    if (app.job.done.load() && !app.jobConsumed) {
        std::lock_guard<std::mutex> lk(app.job.result_mutex);
        app.jobConsumed = true;
        app.attempts++;
        if (app.job.ok) app.successes++; else app.failures++;

        const char* label = "Operation";
        switch (app.jobTarget) {
            case Target::Home:   label = "Operation"; break;
            case Target::Hash:   label = "Hash"; break;
            case Target::Shred:  label = "Shred"; break;
            case Target::Verify: label = "Verify"; break;
            case Target::Change:
                label = app.manageMode == 1 ? "Add key" : app.manageMode == 2 ? "Remove key"
                      : app.manageMode == 3 ? "Recovery key" : "Change password";
                break;
        }
        // The result of a text operation is the text itself (decrypted plaintext, or the encrypted
        // block). It goes to the result box only, never into the activity log.
        const bool textResult = app.jobTarget == Target::Home && app.jobWasText && app.job.ok;
        AddLog(app, std::string(label) + ": " +
                        (textResult ? std::string(app.jobWasEncrypt ? "text encrypted." : "text decrypted.")
                                    : app.job.result_text),
               app.job.ok);

        switch (app.jobTarget) {
            case Target::Home:
                std::snprintf(app.resultBuffer, sizeof(app.resultBuffer), "%s", app.job.result_text.c_str());
                break;
            case Target::Hash:
                std::snprintf(app.hashResult, sizeof(app.hashResult), "%s", app.job.result_text.c_str());
                break;
            case Target::Shred:
                app.shredStatus = app.job.result_text;
                app.shredOk = app.job.ok;
                break;
            case Target::Verify:
                app.verifyLine = app.job.result_text;
                app.verifyOk = app.job.ok;
                break;
            case Target::Change:
                app.manageStatus = app.job.result_text;
                app.manageOk = app.job.ok;
                if (app.job.ok) {  // done: do not leave the passwords sitting in the boxes
                    Wipe(app.chgOldPw, sizeof(app.chgOldPw));
                    Wipe(app.chgNew1, sizeof(app.chgNew1));
                    Wipe(app.chgNew2, sizeof(app.chgNew2));
                }
                break;
        }
        // The text now lives only in the result box, which auto-lock clears. Do not keep a second copy.
        // (result_mutex is already held by this function, so use the variant that does not lock again.)
        if (app.jobTarget == Target::Home && app.jobWasText) app.job.WipeResultLocked();
    }
    app.progressHistory.push_back(app.job.running ? app.job.progress.load()
                                                    : (app.progressHistory.empty() ? 0.0f
                                                                                   : app.progressHistory.back()));
    if (app.progressHistory.size() > 120) app.progressHistory.pop_front();
}

// Clears the password and any plaintext on screen after a period with no input.
void UpdateAutoLock(AppState& app, double now, bool activity) {
    if (activity || JobBusy(app)) { app.lastActivity = now; return; }
    int minutes = kAutoLockMinutes[app.autoLockIdx];
    if (minutes == 0 || now - app.lastActivity < minutes * 60.0) return;

    bool hadSecrets = app.password[0] || app.message[0] || app.resultBuffer[0] || app.genOutput[0] ||
                      app.chgOldPw[0] || app.chgNew1[0] || app.chgNew2[0];
    Wipe(app.password, sizeof(app.password));
    Wipe(app.message, sizeof(app.message));
    Wipe(app.resultBuffer, sizeof(app.resultBuffer));
    Wipe(app.genOutput, sizeof(app.genOutput));
    Wipe(app.chgOldPw, sizeof(app.chgOldPw));
    Wipe(app.chgNew1, sizeof(app.chgNew1));
    Wipe(app.chgNew2, sizeof(app.chgNew2));
    app.job.WipeResult();
    if (!app.clipboardCopied.empty()) app.clipboardClearAt = 0.0;  // clear the clipboard right away
    app.lastActivity = now;
    if (hadSecrets)
        AddLog(app, "Auto-locked after " + std::to_string(minutes) + " min idle: password and text cleared.", true);
}

// ---------------------------------------------------------------------
// Small UI helpers
// ---------------------------------------------------------------------

bool BeginCard(const char* id, ImVec2 size, const char* title) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::kCard);
    ImGui::PushStyleColor(ImGuiCol_Border, theme::kCardBorder);
    bool open = ImGui::BeginChild(id, size, true, ImGuiWindowFlags_NoScrollbar);
    if (open && title) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextDim);
        ImGui::TextUnformatted(title);
        ImGui::PopStyleColor();
        ImGui::Spacing();
    }
    return open;
}
void EndCard() {
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
}

void StatusDot(bool ok, const char* text) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    ImVec2 p = ImGui::GetCursorScreenPos();
    ImU32 col = ImGui::ColorConvertFloat4ToU32(ok ? theme::kGreen : theme::kRed);
    dl->AddCircleFilled(ImVec2(p.x + 6, p.y + 10), 6.0f, col);
    ImGui::Dummy(ImVec2(18, 0));
    ImGui::SameLine();
    ImGui::TextUnformatted(text);
}

void PillButton(const char* label, bool active, const ImVec2& size = ImVec2(0, 0)) {
    if (active) {
        ImGui::PushStyleColor(ImGuiCol_Button, theme::kPink);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, theme::kPink);
    }
    ImGui::Button(label, size);
    if (active) ImGui::PopStyleColor(2);
}

// A four-segment strength bar with a word and, for weak passwords, one line of advice.
// Shown only while encrypting or choosing a new password: it never blocks anything.
void StrengthMeter(const char* password) {
    if (!password[0]) return;
    const strength::Result r = strength::Estimate(password);
    static const ImVec4* const kLevelColor[] = {&theme::kRed, &theme::kRed, &theme::kGold, &theme::kGreen, &theme::kGreen};
    const ImVec4 col = *kLevelColor[r.level];
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float segW = 34.0f, segH = 6.0f, gapW = 4.0f;
    for (int i = 0; i < 4; i++) {
        const bool filled = i < (r.level == 0 ? 1 : r.level);
        const ImVec4 c = filled ? col : ImVec4(1, 1, 1, 0.12f);
        dl->AddRectFilled(ImVec2(p.x + i * (segW + gapW), p.y + 6),
                          ImVec2(p.x + i * (segW + gapW) + segW, p.y + 6 + segH),
                          ImGui::ColorConvertFloat4ToU32(c), 3.0f);
    }
    ImGui::Dummy(ImVec2(4 * (segW + gapW), 18));
    ImGui::SameLine();
    ImGui::TextColored(col, "%s", r.label.c_str());
    if (!r.hint.empty() && r.level <= 2) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextDim);
        ImGui::TextWrapped("%s", r.hint.c_str());
        ImGui::PopStyleColor();
    }
}

// "v2.1.0" -> "2.1.0" (the form stored in the settings file)
std::string TagToVersion(const std::string& tag) {
    return (!tag.empty() && (tag[0] == 'v' || tag[0] == 'V')) ? tag.substr(1) : tag;
}

#ifdef SV_UPDATE_REPO
void StartUpdateCheck(AppState& app, bool manual) {
    if (app.notifier.Busy()) return;
    app.updateManual = manual;
    if (manual) { app.updateStatus = "Checking..."; app.updateStatusOk = true; }
    app.notifier.Start(SV_UPDATE_REPO, SV_VERSION);
}

// Moves a finished check's answer into the app state. Call once per frame.
void PollUpdateCheck(AppState& app) {
    updatecheck::Outcome o;
    if (!app.notifier.TakeResult(o)) return;
    using State = updatecheck::Outcome::State;
    const bool manual = app.updateManual;
    app.updateManual = false;
    if (o.state == State::Available) {
        // A release the person skipped stays quiet, unless they asked by pressing "Check now".
        const bool skipped = !manual && TagToVersion(o.tag) == app.skipVersion;
        app.updateAvailable = !skipped;
        app.updateTag = o.tag;
        app.updateUrl = o.url;
        if (manual) { app.updateBannerHidden = false; app.updateStatus = "A newer version is available: " + o.tag + "."; app.updateStatusOk = true; }
    } else if (manual) {
        app.updateAvailable = false;
        if (o.state == State::UpToDate) { app.updateStatus = "You have the newest version (" + o.tag + ")."; app.updateStatusOk = true; }
        else { app.updateStatus = "Could not check: " + o.error; app.updateStatusOk = false; }
    }
}

// The slim bar under the tabs, and the window it opens.
void DrawUpdateBanner(AppState& app) {
    if (!app.updateAvailable || app.updateBannerHidden) return;
    ImGui::PushStyleColor(ImGuiCol_Text, theme::kGold);
    ImGui::Text("A newer version is available: %s", app.updateTag.c_str());
    ImGui::PopStyleColor();
    ImGui::SameLine();
    if (ImGui::SmallButton("DETAILS")) app.openUpdatePopup = true;
    ImGui::SameLine();
    if (ImGui::SmallButton("LATER")) app.updateBannerHidden = true;
    ImGui::Separator();
}

void DrawUpdatePopup(AppState& app) {
    if (app.openUpdatePopup) { ImGui::OpenPopup("Update available"); app.openUpdatePopup = false; }
    ImGui::SetNextWindowSize(ImVec2(520, 0));
    if (!ImGui::BeginPopupModal("Update available", nullptr, ImGuiWindowFlags_NoResize | ImGuiWindowFlags_AlwaysAutoResize))
        return;
    ImGui::Text("You have version %s. The newest is %s.", SV_VERSION, app.updateTag.c_str());
    ImGui::Spacing();
    ImGui::TextWrapped(
        "The button below opens the release page on github.com in your browser. Nothing is downloaded or "
        "installed by this program. Download the new version yourself, and check it before you run it: "
        "the release page lists a SHA-256 checksum for every file, and each file carries a build "
        "attestation you can check with  gh attestation verify <file> --repo NotDeathcookie/securevault");
    ImGui::Spacing();
    if (ImGui::Button("OPEN RELEASE PAGE", ImVec2(190, 32))) {
        if (!updatecheck::OpenInBrowser(app.updateUrl)) {
            app.updateStatus = "Could not open the browser. The page is: " + app.updateUrl;
            app.updateStatusOk = false;
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("REMIND ME LATER", ImVec2(160, 32))) { app.updateBannerHidden = true; ImGui::CloseCurrentPopup(); }
    ImGui::SameLine();
    if (ImGui::Button("SKIP THIS VERSION", ImVec2(160, 32))) {
        app.skipVersion = TagToVersion(app.updateTag);
        app.updateAvailable = false;
        ImGui::CloseCurrentPopup();
    }
    if (!app.updateStatus.empty() && !app.updateStatusOk)
        ImGui::TextColored(theme::kRed, "%s", app.updateStatus.c_str());
    ImGui::EndPopup();
}
#endif

// A path text box with Browse button(s) on the same row. A path pasted with
// surrounding quotes (Windows "Copy as path") has them removed right away.
// Never use this for passwords.
void PathRow(AppState& app, const char* id, char* buf, size_t cap, bool allowFile,
             bool allowFolder) {
    const float sp = ImGui::GetStyle().ItemSpacing.x;
    const bool both = allowFile && allowFolder;
    const float total = both ? (60.0f + 70.0f + 2 * sp) : (90.0f + sp);

    ImGui::SetNextItemWidth(-total);
    if (ImGui::InputText(id, buf, cap)) pathutil::StripQuotesInPlace(buf, cap);
    ImGui::SameLine();

    auto request = [&](filedialog::Kind kind) {
        app.browseTarget = buf;
        app.browseCap = cap;
        app.browseKind = kind;
    };
    ImGui::PushID(id);
    if (both) {
        if (ImGui::Button("File", ImVec2(60, 0))) request(filedialog::Kind::OpenFile);
        ImGui::SameLine();
        if (ImGui::Button("Folder", ImVec2(70, 0))) request(filedialog::Kind::PickFolder);
    } else if (ImGui::Button("Browse", ImVec2(90, 0))) {
        request(allowFolder ? filedialog::Kind::PickFolder : filedialog::Kind::OpenFile);
    }
    ImGui::PopID();
}

// Dropping a file or folder on the window fills in the relevant path box:
//   Home tab:  the operation path (and the mode, and encrypt/decrypt, are chosen to match)
//   Tools tab: an .enc file goes to Inspect / Verify, any other file to Hash
// Points the Home tab at a path and picks File/Folder mode and Encrypt/Decrypt to match.
// Used for drag and drop and for the Explorer right-click menu / double-click.
void SetOperationPath(AppState& app, const std::string& p, launchargs::Action action) {
    std::error_code ec;
    const bool isDir = std::filesystem::is_directory(pathutil::ToPath(p), ec);
    const bool isEnc = pathutil::EndsWith(p, ".enc");
    const bool isFolderArchive = pathutil::EndsWith(p, "_folder.enc");

    std::snprintf(app.path, sizeof(app.path), "%s", p.c_str());
    app.batchPaths.clear();
    app.activeTab = 0;
    switch (action) {
        case launchargs::Action::Encrypt:
            app.mode = isDir ? Mode::Folder : Mode::File;
            app.encryptDirection = true;
            break;
        case launchargs::Action::Decrypt:
            app.mode = isFolderArchive ? Mode::Folder : Mode::File;
            app.encryptDirection = false;
            break;
        default:
            if (isDir) { app.mode = Mode::Folder; app.encryptDirection = true; }
            else if (isFolderArchive) { app.mode = Mode::Folder; app.encryptDirection = false; }
            else { app.mode = Mode::File; app.encryptDirection = !isEnc; }
            break;
    }
}

std::wstring AsciiToWide(const char* s) {
    std::wstring w;
    while (*s) w += (wchar_t)(unsigned char)*s++;
    return w;
}

void HandleDrop(AppState& app, const std::vector<std::string>& droppedAll) {
    if (droppedAll.empty()) return;
    std::error_code ec;
    const int count = (int)droppedAll.size();
    const std::string p = pathutil::CleanPath(droppedAll[0]);
    const bool isDir = std::filesystem::is_directory(pathutil::ToPath(p), ec);
    const bool isEnc = pathutil::EndsWith(p, ".enc");
    const std::string extra = count > 1 ? " (only the first of " + std::to_string(count) + " items was used)" : "";

    if (app.activeTab == 0 && count > 1) {
        // Several items: if they are all plain files, take them all as a batch. Folders go one at a time.
        std::vector<std::string> files;
        bool allEnc = true, allPlain = true;
        for (const std::string& d : droppedAll) {
            std::string c = pathutil::CleanPath(d);
            std::error_code e2;
            if (std::filesystem::is_directory(pathutil::ToPath(c), e2)) { files.clear(); break; }
            files.push_back(c);
            if (pathutil::EndsWith(c, ".enc")) allPlain = false; else allEnc = false;
        }
        if (files.size() == droppedAll.size() && (allEnc || allPlain)) {
            app.batchPaths = files;
            app.mode = Mode::File;
            app.encryptDirection = allPlain;
            app.path[0] = '\0';
            app.activeTab = 0;
            AddLog(app, "Dropped " + std::to_string(files.size()) + " files to " +
                            (allPlain ? "encrypt." : "decrypt."), true);
        } else {
            SetOperationPath(app, p, launchargs::Action::Open);
            app.batchPaths.clear();
            AddLog(app, "Dropped: " + p + " (several items were dropped, but a batch needs files that are "
                        "all plain or all .enc, with no folders. Only the first item was used.)", true);
        }
    } else if (app.activeTab == 0) {
        app.batchPaths.clear();
        SetOperationPath(app, p, launchargs::Action::Open);
        AddLog(app, "Dropped: " + p + extra, true);
    } else if (app.activeTab == 4) {
        if (isDir) { AddLog(app, "Drop an encrypted file on the Manage tab, not a folder.", false); return; }
        std::snprintf(app.chgFile, sizeof(app.chgFile), "%s", p.c_str());
        AddLog(app, "Dropped for Manage: " + p + extra, true);
    } else if (app.activeTab == 2) {
        if (isDir) { AddLog(app, "Drop a file on the Tools tab, not a folder.", false); return; }
        char* target = isEnc ? app.inspectPath : app.hashPath;
        size_t cap = isEnc ? sizeof(app.inspectPath) : sizeof(app.hashPath);
        std::snprintf(target, cap, "%s", p.c_str());
        AddLog(app, std::string("Dropped for ") + (isEnc ? "Inspect / Verify: " : "Hash: ") + p + extra, true);
    }
}

AppState* g_dropTarget = nullptr;

void DropCallback(GLFWwindow*, int count, const char** paths) {
    if (g_dropTarget && count > 0 && paths) {
        g_dropTarget->pendingDrops.clear();
        for (int i = 0; i < count; i++)
            if (paths[i]) g_dropTarget->pendingDrops.push_back(paths[i]);  // GLFW delivers UTF-8
    }
}

settings::Ui SnapshotSettings(const AppState& a) {
    settings::Ui u;
    u.autoLockIdx = a.autoLockIdx;
    u.privateMode = a.privateMode;
    u.hashAlgoIdx = a.hashAlgoIdx;
    u.shredPasses = a.shredPasses;
    u.genMode = a.genMode;
    u.genLength = a.genOpts.length;
    u.genLower = a.genOpts.lower;
    u.genUpper = a.genOpts.upper;
    u.genDigits = a.genOpts.digits;
    u.genSymbols = a.genOpts.symbols;
    u.genWords = a.genWords;
    u.checkUpdates = a.checkUpdates;
    u.skipVersion = a.skipVersion;
    return u;
}

void ApplySettings(AppState& a, const settings::Ui& u) {
    a.autoLockIdx = u.autoLockIdx;
    a.privateMode = u.privateMode;
    a.hashAlgoIdx = u.hashAlgoIdx;
    a.shredPasses = u.shredPasses;
    a.genMode = u.genMode;
    a.genOpts.length = u.genLength;
    a.genOpts.lower = u.genLower;
    a.genOpts.upper = u.genUpper;
    a.genOpts.digits = u.genDigits;
    a.genOpts.symbols = u.genSymbols;
    a.genWords = u.genWords;
    a.checkUpdates = u.checkUpdates;
    a.skipVersion = u.skipVersion;
}

}  // namespace

// ---------------------------------------------------------------------
// GLFW error callback
// ---------------------------------------------------------------------
static void GlfwErrorCallback(int error, const char* desc) {
    std::fprintf(stderr, "GLFW error %d: %s\n", error, desc);
}

int main(int argc, char** argv) {
    glfwSetErrorCallback(GlfwErrorCallback);
    if (!glfwInit()) return 1;

    const char* glsl_version = "#version 130";
    glfwWindowHint(GLFW_CONTEXT_VERSION_MAJOR, 3);
    glfwWindowHint(GLFW_CONTEXT_VERSION_MINOR, 0);

    GLFWwindow* window = glfwCreateWindow(1180, 760, SV_APP_NAME " " SV_VERSION, nullptr, nullptr);
    if (!window) { glfwTerminate(); return 1; }
    glfwMakeContextCurrent(window);
    filedialog::SetOwner(window);
    glfwSwapInterval(1);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ImGui::StyleColorsDark();
    theme::Apply(ImGui::GetStyle());

    ImGui_ImplGlfw_InitForOpenGL(window, true);
    ImGui_ImplOpenGL3_Init(glsl_version);

    AppState app;
    const auto settingsPath = settings::FilePath(SV_SETTINGS_DIR);
    settings::Ui lastSaved = settings::Load(settingsPath);
    ApplySettings(app, lastSaved);
    g_dropTarget = &app;
    glfwSetDropCallback(window, DropCallback);

    // Started from Explorer ("Encrypt with ...", or double-clicking a .enc file)?
    {
        launchargs::Request launch = launchargs::Parse(platform::CommandLineArgs(argc, argv));
        if (launch.action != launchargs::Action::None && !launch.path.empty()) {
            const std::string p = pathutil::CleanPath(launch.path);
            SetOperationPath(app, p, launch.action);
            AddLog(app, "Opened from Explorer: " + p, true);
        }
    }
#ifdef SV_UPDATE_REPO
    if (app.checkUpdates) StartUpdateCheck(app, false);
#endif
    AddLog(app, SV_APP_NAME " " SV_VERSION " initialized. AES-256-GCM with Argon2id key derivation.", true);
#ifdef SV_EXTRAS
    extras::Init();
#endif

    while (!glfwWindowShouldClose(window)) {
        glfwPollEvents();

        if (!app.pendingDrops.empty()) {
            HandleDrop(app, app.pendingDrops);
            app.pendingDrops.clear();
            app.lastActivity = glfwGetTime();  // a drop counts as activity for auto-lock
        }

        // Handle a pending Browse click here, outside of any ImGui frame.
        if (app.browseTarget) {
            std::string picked;
            if (filedialog::Browse(app.browseKind, picked)) {
                picked = pathutil::CleanPath(picked);
                std::snprintf(app.browseTarget, app.browseCap, "%s", picked.c_str());
            }
            app.browseTarget = nullptr;
        }

        if (app.pendingKeyfile) {
            app.pendingKeyfile = false;
            std::string picked;
            if (filedialog::Browse(filedialog::Kind::SaveFile, picked)) {
                picked = pathutil::CleanPath(picked);
                std::string err;
                if (generator::WriteKeyFile(pathutil::ToPath(picked), generator::kKeyFileBytes, err)) {
                    std::snprintf(app.keyfilePath, sizeof(app.keyfilePath), "%s", picked.c_str());
                    app.useKeyfile = true;
                    app.keyfileOk = true;
                    app.keyfileMessage = "Created and selected on the Home tab: " + picked;
                    AddLog(app, "Created key file " + picked, true);
                } else {
                    app.keyfileOk = false;
                    app.keyfileMessage = "Could not create the key file: " + err;
                }
            }
        }

        ImGui_ImplOpenGL3_NewFrame();
        ImGui_ImplGlfw_NewFrame();
        ImGui::NewFrame();

        {
            const double now = glfwGetTime();

            // Clear the clipboard 30 seconds after a generated password was copied,
            // but only if it still holds that password (don't wipe something newer).
            if (!app.clipboardCopied.empty() && now >= app.clipboardClearAt) {
                const char* cur = ImGui::GetClipboardText();
                if (cur && app.clipboardCopied == cur) ImGui::SetClipboardText("");
                app.clipboardCopied.clear();
            }

            bool activity = io.MouseDelta.x != 0.0f || io.MouseDelta.y != 0.0f || io.MouseWheel != 0.0f ||
                            io.InputQueueCharacters.Size > 0 ||
                            ImGui::IsMouseClicked(ImGuiMouseButton_Left) ||
                            ImGui::IsMouseClicked(ImGuiMouseButton_Right) ||
                            ImGui::IsKeyPressed(ImGuiKey_Enter) || ImGui::IsKeyPressed(ImGuiKey_Backspace) ||
                            ImGui::IsKeyPressed(ImGuiKey_Delete) || ImGui::IsKeyPressed(ImGuiKey_Tab) ||
                            ImGui::IsKeyPressed(ImGuiKey_LeftArrow) || ImGui::IsKeyPressed(ImGuiKey_RightArrow) ||
                            ImGui::IsKeyPressed(ImGuiKey_UpArrow) || ImGui::IsKeyPressed(ImGuiKey_DownArrow);
            UpdateAutoLock(app, now, activity);

            // Remember preferences. Wait for the mouse to be released so dragging a
            // slider does not write the file on every frame.
            settings::Ui current = SnapshotSettings(app);
            if (!(current == lastSaved) && !ImGui::IsAnyMouseDown()) {
                settings::Save(settingsPath, current);
                lastSaved = current;
            }
        }

        // F9 toggles the window's title bar and border (handy for clean screenshots).
        // F9 rather than F10, because Windows treats F10 as a menu key.
        if (ImGui::IsKeyPressed(ImGuiKey_F9, false)) {
            static bool decorated = true;
            decorated = !decorated;
            glfwSetWindowAttrib(window, GLFW_DECORATED, decorated ? GLFW_TRUE : GLFW_FALSE);
        }

        PollJob(app);
#ifdef SV_UPDATE_REPO
        PollUpdateCheck(app);
#endif

        ImGuiViewport* vp = ImGui::GetMainViewport();
        ImGui::SetNextWindowPos(vp->WorkPos);
        ImGui::SetNextWindowSize(vp->WorkSize);
        ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
        ImGui::Begin("##root", nullptr,
                     ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoMove |
                         ImGuiWindowFlags_NoBringToFrontOnFocus);
        ImGui::PopStyleVar();

        theme::DrawBackdrop(ImGui::GetWindowDrawList(), vp->WorkSize);

        // ---------------- Top bar ----------------
        {
            ImDrawList* dl = ImGui::GetWindowDrawList();
            ImVec2 p = ImGui::GetCursorScreenPos();
            theme::DrawFlower(dl, ImVec2(p.x + 20, p.y + 18), 16.0f,
                               ImGui::ColorConvertFloat4ToU32(theme::kPinkSoft),
                               ImGui::ColorConvertFloat4ToU32(theme::kPink));
            ImGui::Dummy(ImVec2(44, 0));
            ImGui::SameLine();
            ImGui::SetWindowFontScale(1.6f);
            ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextBright);
            ImGui::TextUnformatted(SV_LOGO_TEXT);
            ImGui::PopStyleColor();
            ImGui::SetWindowFontScale(1.0f);

            ImGui::SameLine(0, 40);
            std::vector<const char*> tabs = {"Home", "Log", "Tools", "Generate", "Manage"};
#ifdef SV_EXTRAS
            tabs.push_back(extras::kTabName);
#endif
            for (int i = 0; i < (int)tabs.size(); i++) {
                ImGui::PushID(i);
                if (app.activeTab == i) ImGui::PushStyleColor(ImGuiCol_Text, theme::kPink);
                else ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextDim);
                if (ImGui::Button(tabs[i], ImVec2(82, 28))) app.activeTab = i;
                ImGui::PopStyleColor();
                ImGui::SameLine();
                ImGui::PopID();
            }

            const bool showCancel = JobBusy(app) && app.jobTarget != Target::Change;
            float rightEdge = vp->WorkSize.x - (showCancel ? 500.0f : 400.0f);
            ImGui::SameLine(rightEdge);
            {
                int mins = kAutoLockMinutes[app.autoLockIdx];
                std::string label = mins == 0 ? "AUTO-LOCK: OFF" : "AUTO-LOCK: " + std::to_string(mins) + " MIN";
                PillButton((label + "##autolock").c_str(), mins != 0, ImVec2(160, 28));
                if (ImGui::IsItemClicked())
                    app.autoLockIdx = (app.autoLockIdx + 1) % (int)IM_ARRAYSIZE(kAutoLockMinutes);
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("Clears the password and any text on screen after this much idle time. Click to change.");
                ImGui::SameLine();
            }
            PillButton(app.privateMode ? "PRIVATE: ON" : "PRIVATE: OFF", app.privateMode,
                       ImVec2(140, 28));
            if (ImGui::IsItemClicked()) app.privateMode = !app.privateMode;
            ImGui::SameLine();
            bool busy = JobBusy(app);
            ImGui::PushStyleColor(ImGuiCol_Text, busy ? theme::kGold : theme::kGreen);
            ImGui::Text(busy ? "RUNNING" : "READY");
            ImGui::PopStyleColor();
            if (showCancel) {
                ImGui::SameLine();
                const bool cancelling = app.job.cancel.load();
                ImGui::BeginDisabled(cancelling);
                if (ImGui::SmallButton(cancelling ? "CANCELLING..." : "CANCEL")) app.job.cancel = true;
                ImGui::EndDisabled();
            }
        }
        ImGui::Spacing();
        ImGui::Separator();
#ifdef SV_UPDATE_REPO
        DrawUpdateBanner(app);
        DrawUpdatePopup(app);
#endif
        ImGui::Spacing();

        ImVec2 avail = ImGui::GetContentRegionAvail();
        float rowH = (avail.y - 24) * 0.58f;
        float row2H = (avail.y - 24) * 0.42f - 10;

        if (app.activeTab == 0) {
            // ---------------- HOME: operation card (left, tall) ----------------
            float leftW = avail.x * 0.42f;
            if (BeginCard("opcard", ImVec2(leftW, rowH), "OPERATION")) {
                const char* modeName[] = {"TEXT", "FILE", "FOLDER"};
                ImGui::SetWindowFontScale(1.8f);
                ImGui::PushStyleColor(ImGuiCol_Text, theme::kPink);
                ImGui::Text("%s %s", app.encryptDirection ? "ENCRYPT" : "DECRYPT", modeName[(int)app.mode]);
                ImGui::PopStyleColor();
                ImGui::SetWindowFontScale(1.0f);
                ImGui::Spacing();

                PillButton("TEXT", app.mode == Mode::Text, ImVec2(70, 26));
                if (ImGui::IsItemClicked()) app.mode = Mode::Text;
                ImGui::SameLine();
                PillButton("FILE", app.mode == Mode::File, ImVec2(70, 26));
                if (ImGui::IsItemClicked()) app.mode = Mode::File;
                ImGui::SameLine();
                PillButton("FOLDER", app.mode == Mode::Folder, ImVec2(80, 26));
                if (ImGui::IsItemClicked()) app.mode = Mode::Folder;
                ImGui::SameLine(0, 24);
                PillButton("ENCRYPT", app.encryptDirection, ImVec2(80, 26));
                if (ImGui::IsItemClicked()) app.encryptDirection = true;
                ImGui::SameLine();
                PillButton("DECRYPT", !app.encryptDirection, ImVec2(80, 26));
                if (ImGui::IsItemClicked()) app.encryptDirection = false;

                ImGui::Spacing();
                ImGui::Separator();
                ImGui::Spacing();

                if (app.mode == Mode::Text) {
                    ImGui::TextColored(theme::kTextDim, app.encryptDirection
                                            ? "Message to encrypt"
                                            : "Encrypted payload (base64)");
                    ImGui::InputTextMultiline("##msg", app.message, sizeof(app.message),
                                               ImVec2(-1, 90));
                } else {
                    ImGui::TextColored(theme::kTextDim, app.mode == Mode::File
                                            ? "File path" : "Folder path");
                    // Encrypting a folder picks a folder; everything else picks a file
                    // (decrypting a folder starts from its .enc file).
                    bool pickFolder = app.mode == Mode::Folder && app.encryptDirection;
                    if (app.mode == Mode::File && app.batchPaths.size() > 1) {
                        ImGui::Text("%d files selected", (int)app.batchPaths.size());
                        ImGui::SameLine();
                        if (ImGui::SmallButton("CLEAR")) app.batchPaths.clear();
                        ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextDim);
                        for (size_t i = 0; i < app.batchPaths.size() && i < 4; i++)
                            ImGui::TextUnformatted(pathutil::ToPath(app.batchPaths[i]).filename().string().c_str());
                        if (app.batchPaths.size() > 4) ImGui::Text("...and %d more", (int)app.batchPaths.size() - 4);
                        ImGui::PopStyleColor();
                    } else {
                        PathRow(app, "##path", app.path, sizeof(app.path), !pickFolder, pickFolder);
                    }
                }

                ImGui::Spacing();
                ImGui::TextColored(theme::kTextDim, "Authentication");
                ImGui::Checkbox("Use key file instead of password", &app.useKeyfile);
                if (app.useKeyfile) {
                    PathRow(app, "##keyfile", app.keyfilePath, sizeof(app.keyfilePath), true, false);
                } else {
                    ImGui::SetNextItemWidth(-1);
                    ImGuiInputTextFlags pwFlags =
                        app.privateMode ? ImGuiInputTextFlags_Password : 0;
                    ImGui::InputText("##pw", app.password, sizeof(app.password), pwFlags);
                    if (app.encryptDirection) StrengthMeter(app.password);
                }

                const bool canDestroy = app.encryptDirection && app.mode != Mode::Text;
                if (canDestroy) {
                    ImGui::Spacing();
                    ImGui::Checkbox("Delete the original after encrypting", &app.deleteOriginal);
                    if (app.deleteOriginal) {
                        ImGui::PushStyleColor(ImGuiCol_Text, theme::kGold);
                        ImGui::TextWrapped(
                            "The new file is checked first, and the original is destroyed (%d pass%s, set on the "
                            "Tools tab) only if the check passes. On SSDs and some file systems this cannot "
                            "be guaranteed to erase every trace.",
                            app.shredPasses, app.shredPasses == 1 ? "" : "es");
                        ImGui::PopStyleColor();
                    }
                }

                ImGui::Spacing();
                bool busy = JobBusy(app);
                ImGui::BeginDisabled(busy);
                const bool willDestroy = app.deleteOriginal && app.encryptDirection && app.mode != Mode::Text;
                if (ImGui::Button(busy ? "WORKING..." : "START", ImVec2(140, 36))) {
                    if (willDestroy) ImGui::OpenPopup("Destroy the original?");
                    else StartOperation(app);
                }
                ImGui::EndDisabled();
                if (ImGui::BeginPopupModal("Destroy the original?", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
                    ImGui::TextWrapped("After encrypting, the original %s will be permanently destroyed. "
                                       "Make sure you will remember the password or still have the key file: "
                                       "without it the data cannot be recovered.",
                                       app.mode == Mode::Folder ? "folder and everything in it" : (app.batchPaths.size() > 1 ? "files" : "file"));
                    ImGui::Spacing();
                    if (ImGui::Button("ENCRYPT AND DESTROY", ImVec2(200, 32))) {
                        ImGui::CloseCurrentPopup();
                        StartOperation(app);
                    }
                    ImGui::SameLine();
                    if (ImGui::Button("CANCEL", ImVec2(120, 32))) ImGui::CloseCurrentPopup();
                    ImGui::EndPopup();
                }
                ImGui::SameLine();
                ImGui::ProgressBar(app.job.progress.load(), ImVec2(-1, 20));
            }
            EndCard();

            ImGui::SameLine();

            // ---------------- HOME: right column, top row ----------------
            float rightW = avail.x - leftW - ImGui::GetStyle().ItemSpacing.x;
            float rCardH = (rowH - ImGui::GetStyle().ItemSpacing.y) * 0.5f;
            if (BeginCard("statuscard", ImVec2(rightW, rCardH), "STATUS")) {
                bool busy = JobBusy(app);
                StatusDot(!busy, busy ? "Operation running..." : "Idle - ready for input");
                ImGui::Spacing();
                ImGui::TextColored(theme::kTextDim, "Cipher");
                ImGui::Text("AES-256-GCM, file format v3");
                ImGui::TextColored(theme::kTextDim, "Key derivation");
                {
                    const auto kdf = vault::DefaultKdfParams();
                    ImGui::Text("Argon2id, %u MiB, %u passes", kdf.memory_kib / 1024, kdf.iterations);
                }
            }
            EndCard();

            ImGui::Dummy(ImVec2(leftW + ImGui::GetStyle().ItemSpacing.x, 0));
            ImGui::SameLine();
            if (BeginCard("resultcard", ImVec2(rightW, rCardH), "RESULT")) {
                if (app.privateMode && app.mode == Mode::Text) {
                    ImGui::TextColored(theme::kTextDim, "(hidden in Private mode)");
                } else {
                    ImGui::InputTextMultiline("##result", app.resultBuffer,
                                               sizeof(app.resultBuffer), ImVec2(-1, -1),
                                               ImGuiInputTextFlags_ReadOnly);
                }
            }
            EndCard();

            // ---------------- HOME: bottom row ----------------
            float bLeftW = avail.x * 0.42f;
            float bRightW = avail.x - bLeftW - ImGui::GetStyle().ItemSpacing.x;
            if (BeginCard("activitycard", ImVec2(bLeftW, row2H), "ACTIVITY")) {
                ImGui::SetWindowFontScale(2.2f);
                ImGui::PushStyleColor(ImGuiCol_Text, theme::kTextBright);
                ImGui::Text("%d", app.attempts);
                ImGui::PopStyleColor();
                ImGui::SetWindowFontScale(1.0f);
                ImGui::SameLine();
                ImGui::TextColored(theme::kTextDim, "  operations run");

                std::vector<float> hist(app.progressHistory.begin(), app.progressHistory.end());
                if (hist.empty()) hist.push_back(0.0f);
                ImGui::PlotLines("##hist", hist.data(), (int)hist.size(), 0, nullptr, 0.0f, 1.0f,
                                  ImVec2(-1, 60));
            }
            EndCard();

            ImGui::SameLine();
            if (BeginCard("statscard", ImVec2(bRightW, row2H), "STATISTICS")) {
                ImGui::Columns(2, nullptr, false);
                ImGui::TextColored(theme::kTextDim, "ATTEMPTS");
                ImGui::Text("%d", app.attempts);
                ImGui::NextColumn();
                ImGui::TextColored(theme::kTextDim, "FAILURES");
                ImGui::Text("%d", app.failures);
                ImGui::NextColumn();
                ImGui::Spacing(); ImGui::Spacing();
                ImGui::NextColumn();
                ImGui::Spacing(); ImGui::Spacing();
                ImGui::NextColumn();
                ImGui::TextColored(theme::kTextDim, "SUCCESSES");
                ImGui::Text("%d", app.successes);
                ImGui::NextColumn();
                ImGui::TextColored(theme::kTextDim, "SUCCESS RATE");
                ImGui::Text("%.0f%%", app.attempts > 0
                                           ? 100.0f * (float)app.successes / (float)app.attempts
                                           : 0.0f);
                ImGui::Columns(1);
            }
            EndCard();

        } else if (app.activeTab == 1) {
            // ---------------- LOG ----------------
            if (BeginCard("logcard", ImVec2(avail.x, avail.y), "ACTIVITY LOG")) {
                if (app.privateMode) {
                    ImGui::TextColored(theme::kTextDim, "Log hidden while Private mode is on.");
                } else {
                    for (auto it = app.logLines.rbegin(); it != app.logLines.rend(); ++it) {
                        ImGui::TextColored(theme::kTextDim, "[%s]", it->timestamp.c_str());
                        ImGui::SameLine();
                        ImGui::PushStyleColor(ImGuiCol_Text, it->ok ? theme::kGreen : theme::kRed);
                        ImGui::TextWrapped("%s", it->text.c_str());
                        ImGui::PopStyleColor();
                    }
                }
            }
            EndCard();

        } else if (app.activeTab == 2) {
            // ---------------- TOOLS: Hash + Shred (top), Inspect / Verify (bottom) ----------------
            float toolsRowH = (avail.y - ImGui::GetStyle().ItemSpacing.y) * 0.52f;
            float inspectH = avail.y - toolsRowH - ImGui::GetStyle().ItemSpacing.y;
            float w = (avail.x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;
            if (BeginCard("hashcard", ImVec2(w, toolsRowH), "HASH A FILE")) {
                ImGui::TextColored(theme::kTextDim, "File path");
                PathRow(app, "##hashpath", app.hashPath, sizeof(app.hashPath), true, false);
                ImGui::SetNextItemWidth(220);
                ImGui::Combo("##algo", &app.hashAlgoIdx, kHashAlgoNames,
                             IM_ARRAYSIZE(kHashAlgoNames));
                ImGui::SameLine();
                bool busy = JobBusy(app);
                ImGui::BeginDisabled(busy);
                if (ImGui::Button("COMPUTE", ImVec2(120, 0))) StartHash(app);
                ImGui::EndDisabled();
                ImGui::Spacing();
                ImGui::ProgressBar(app.job.progress.load(), ImVec2(-1, 18));
                ImGui::Spacing();
                ImGui::TextColored(theme::kTextDim, "Digest");
                ImGui::InputText("##hashresult", app.hashResult, sizeof(app.hashResult),
                                  ImGuiInputTextFlags_ReadOnly);
            }
            EndCard();

            ImGui::SameLine();
            if (BeginCard("shredcard", ImVec2(w, toolsRowH), "SECURE SHRED")) {
                ImGui::TextColored(theme::kRed, "Permanently destroys the target - cannot be undone.");
                ImGui::TextColored(theme::kTextDim, "File or folder path");
                PathRow(app, "##shredpath", app.shredPath, sizeof(app.shredPath), true, true);
                ImGui::SetNextItemWidth(160);
                ImGui::SliderInt("passes", &app.shredPasses, 1, 5);
                ImGui::Checkbox("I understand this is irreversible", &app.shredConfirmed);
                bool busy = JobBusy(app);
                ImGui::BeginDisabled(busy || !app.shredConfirmed);
                ImGui::PushStyleColor(ImGuiCol_Button, theme::kRed);
                if (ImGui::Button("SHRED NOW", ImVec2(140, 0))) StartShred(app);
                ImGui::PopStyleColor();
                ImGui::EndDisabled();
                ImGui::SameLine();
                ImGui::ProgressBar(app.job.progress.load(), ImVec2(-1, 0));
                if (!app.shredStatus.empty())
                    ImGui::TextColored(app.shredOk ? theme::kGreen : theme::kRed, "%s", app.shredStatus.c_str());
            }
            EndCard();

            if (BeginCard("inspectcard", ImVec2(avail.x, inspectH), "INSPECT / VERIFY AN ENCRYPTED FILE")) {
                ImGui::Columns(2, nullptr, false);
                ImGui::SetColumnWidth(0, avail.x * 0.55f);

                ImGui::TextColored(theme::kTextDim, "Encrypted file");
                PathRow(app, "##inspectpath", app.inspectPath, sizeof(app.inspectPath), true, false);
                ImGui::Checkbox("Use key file instead of password##inspect", &app.useKeyfile);
                if (app.useKeyfile) {
                    PathRow(app, "##inspectkey", app.keyfilePath, sizeof(app.keyfilePath), true, false);
                } else {
                    ImGui::SetNextItemWidth(-1);
                    ImGui::InputText("##inspectpw", app.password, sizeof(app.password),
                                     app.privateMode ? ImGuiInputTextFlags_Password : 0);
                }
                bool busy = JobBusy(app);
                if (ImGui::Button("INSPECT", ImVec2(110, 0))) {
                    std::string p = pathutil::CleanPath(app.inspectPath);
                    app.verifyLine.clear();
                    app.inspectSummary = p.empty() ? "Enter a file path first."
                                                   : vault::InspectFile(pathutil::ToPath(p)).summary;
                }
                ImGui::SameLine();
                ImGui::BeginDisabled(busy);
                if (ImGui::Button("VERIFY", ImVec2(110, 0))) StartVerify(app);
                ImGui::EndDisabled();
                ImGui::SameLine();
                ImGui::ProgressBar(app.job.progress.load(), ImVec2(-1, 0));
                ImGui::TextColored(theme::kTextDim, "Inspect needs no password. Verify checks every chunk.");

                ImGui::NextColumn();
                ImGui::BeginChild("inspectout", ImVec2(-1, -1), false);
                if (!app.inspectSummary.empty()) ImGui::TextWrapped("%s", app.inspectSummary.c_str());
                if (!app.verifyLine.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(app.verifyOk ? theme::kGreen : theme::kRed, "%s", app.verifyLine.c_str());
                }
                ImGui::EndChild();
                ImGui::Columns(1);
            }
            EndCard();

        } else if (app.activeTab == 3) {
            // ---------------- GENERATE: passwords / passphrases, key files ----------------
            float w = (avail.x - ImGui::GetStyle().ItemSpacing.x) * 0.5f;
            if (BeginCard("gencard", ImVec2(w, avail.y), "PASSWORD GENERATOR")) {
                PillButton("PASSWORD", app.genMode == 0, ImVec2(110, 26));
                if (ImGui::IsItemClicked()) app.genMode = 0;
                ImGui::SameLine();
                PillButton("PASSPHRASE", app.genMode == 1, ImVec2(120, 26));
                if (ImGui::IsItemClicked()) app.genMode = 1;
                ImGui::Spacing();

                double bits = 0.0;
                if (app.genMode == 0) {
                    ImGui::SetNextItemWidth(220);
                    ImGui::SliderInt("length", &app.genOpts.length, generator::kMinPasswordLength, 64);
                    ImGui::Checkbox("a-z", &app.genOpts.lower);
                    ImGui::SameLine();
                    ImGui::Checkbox("A-Z", &app.genOpts.upper);
                    ImGui::SameLine();
                    ImGui::Checkbox("0-9", &app.genOpts.digits);
                    ImGui::SameLine();
                    ImGui::Checkbox("symbols", &app.genOpts.symbols);
                    bits = generator::PasswordBits(app.genOpts);
                } else {
                    ImGui::SetNextItemWidth(220);
                    ImGui::SliderInt("words", &app.genWords, generator::kMinWords, 12);
                    ImGui::TextColored(theme::kTextDim, "Random words from a 2048-word list, joined with dashes.");
                    bits = generator::PassphraseBits(app.genWords);
                }

                ImGui::Spacing();
                if (ImGui::Button("GENERATE", ImVec2(140, 34))) {
                    try {
                        std::string out = app.genMode == 0 ? generator::GeneratePassword(app.genOpts)
                                                           : generator::GeneratePassphrase(app.genWords);
                        std::snprintf(app.genOutput, sizeof(app.genOutput), "%s", out.c_str());
                        Wipe(&out[0], out.size());
                        app.genNote.clear();
                    } catch (const std::exception& e) {
                        app.genNote = e.what();
                    }
                }

                ImGui::SetNextItemWidth(-1);
                ImGui::InputText("##genout", app.genOutput, sizeof(app.genOutput),
                                 ImGuiInputTextFlags_ReadOnly |
                                     (app.privateMode ? ImGuiInputTextFlags_Password : 0));
                const char* rating = bits >= 80 ? "strong" : bits >= 60 ? "good" : "weak";
                ImGui::TextColored(theme::kTextDim, "About %.0f bits of entropy (%s)", bits, rating);
                if (!app.genNote.empty()) ImGui::TextColored(theme::kRed, "%s", app.genNote.c_str());

                ImGui::Spacing();
                ImGui::BeginDisabled(app.genOutput[0] == '\0');
                if (ImGui::Button("COPY", ImVec2(100, 0))) {
                    ImGui::SetClipboardText(app.genOutput);
                    app.clipboardCopied = app.genOutput;
                    app.clipboardClearAt = glfwGetTime() + 30.0;
                    app.genNote = "Copied. The clipboard is cleared in 30 seconds.";
                }
                ImGui::SameLine();
                if (ImGui::Button("USE AS PASSWORD", ImVec2(170, 0))) {
                    std::snprintf(app.password, sizeof(app.password), "%s", app.genOutput);
                    app.useKeyfile = false;
                    app.genNote = "Set as the password on the Home tab. Save it somewhere safe: it is not stored.";
                }
                ImGui::EndDisabled();
                ImGui::TextColored(theme::kTextDim,
                                   "Clipboard history tools (such as Win+V) may keep their own copy.");
            }
            EndCard();

            ImGui::SameLine();
            if (BeginCard("keycard", ImVec2(w, avail.y), "KEY FILE")) {
                ImGui::TextWrapped(
                    "A key file is a random 64-byte file you use instead of a password. "
                    "Anyone who has the file can open what it protects, and if you lose it, "
                    "everything encrypted with it is gone for good.");
                ImGui::Spacing();
                ImGui::TextColored(theme::kGold, "Keep a backup somewhere safe, and keep it private.");
                ImGui::Spacing();
                if (ImGui::Button("CREATE KEY FILE...", ImVec2(220, 36))) app.pendingKeyfile = true;
                if (!app.keyfileMessage.empty()) {
                    ImGui::Spacing();
                    ImGui::TextColored(app.keyfileOk ? theme::kGreen : theme::kRed, "%s",
                                       app.keyfileMessage.c_str());
                }
            }
            EndCard();
        }
        else if (app.activeTab == 4) {
            // ---------------- MANAGE: change password, right-click menu ----------------
            const float gap = ImGui::GetStyle().ItemSpacing.x;
            const float leftW = (avail.x - gap) * 0.62f;
            static const char* kManageTitle[] = {"CHANGE PASSWORD", "ADD ANOTHER KEY", "REMOVE A KEY", "MAKE A RECOVERY KEY"};
            const int op = app.manageMode;
            if (BeginCard("changecard", ImVec2(leftW, avail.y), kManageTitle[op])) {
                PillButton("CHANGE", op == 0, ImVec2(80, 26));
                if (ImGui::IsItemClicked()) { app.manageMode = 0; app.manageStatus.clear(); }
                ImGui::SameLine();
                PillButton("ADD A KEY", op == 1, ImVec2(90, 26));
                if (ImGui::IsItemClicked()) { app.manageMode = 1; app.manageStatus.clear(); }
                ImGui::SameLine();
                PillButton("REMOVE A KEY", op == 2, ImVec2(110, 26));
                if (ImGui::IsItemClicked()) { app.manageMode = 2; app.manageStatus.clear(); }
                ImGui::SameLine();
                PillButton("RECOVERY KEY", op == 3, ImVec2(110, 26));
                if (ImGui::IsItemClicked()) { app.manageMode = 3; app.manageStatus.clear(); }
                ImGui::Spacing();

                ImGui::TextColored(theme::kTextDim, "Encrypted file");
                PathRow(app, "##chgfile", app.chgFile, sizeof(app.chgFile), true, false);

                ImGui::Spacing();
                ImGui::TextColored(theme::kTextDim, op == 2 ? "Password or key file of the key to remove"
                                                            : op >= 1 ? "A password or key file that already opens it"
                                                                      : "Current password or key file");
                ImGui::Checkbox("Use key file##chgold", &app.chgOldUseKey);
                if (app.chgOldUseKey) {
                    PathRow(app, "##chgoldkey", app.chgOldKey, sizeof(app.chgOldKey), true, false);
                } else {
                    ImGui::SetNextItemWidth(-1);
                    ImGui::InputTextWithHint("##chgoldpw", "Current password", app.chgOldPw, sizeof(app.chgOldPw),
                                             ImGuiInputTextFlags_Password);
                }

                if (op == 3) {
                    ImGui::Spacing();
                    ImGui::TextColored(theme::kTextDim, "Save the recovery key in this folder (a USB drive is ideal)");
                    PathRow(app, "##recdir", app.recDir, sizeof(app.recDir), false, true);
                }
                if (op == 0 || op == 1) {
                    ImGui::Spacing();
                    ImGui::TextColored(theme::kTextDim, op == 1 ? "The extra password or key file" : "New password or key file");
                    ImGui::Checkbox("Use key file##chgnew", &app.chgNewUseKey);
                    if (app.chgNewUseKey) {
                        PathRow(app, "##chgnewkey", app.chgNewKey, sizeof(app.chgNewKey), true, false);
                    } else {
                        ImGui::SetNextItemWidth(-1);
                        ImGui::InputTextWithHint("##chgnew1", "New password", app.chgNew1, sizeof(app.chgNew1),
                                                 ImGuiInputTextFlags_Password);
                        ImGui::SetNextItemWidth(-1);
                        ImGui::InputTextWithHint("##chgnew2", "Repeat new password", app.chgNew2, sizeof(app.chgNew2),
                                                 ImGuiInputTextFlags_Password);
                        StrengthMeter(app.chgNew1);
                    }
                }

                ImGui::Spacing();
                const bool busy = JobBusy(app);
                ImGui::BeginDisabled(busy);
                static const char* kManageButton[] = {"CHANGE PASSWORD", "ADD KEY", "REMOVE KEY", "MAKE RECOVERY KEY"};
                if (ImGui::Button(busy ? "WORKING..." : kManageButton[op], ImVec2(220, 36))) StartChange(app);
                ImGui::EndDisabled();
                if (!app.manageStatus.empty())
                    ImGui::TextColored(app.manageOk ? theme::kGreen : theme::kRed, "%s", app.manageStatus.c_str());

                ImGui::Spacing();
                ImGui::TextWrapped("%s",
                    op == 1 ? "A file can have up to 4 keys, and any one of them opens it. Use this to give a "
                              "second person their own password, or to keep a key file as a spare."
                  : op == 2 ? "Removes the key you enter above. The last remaining key cannot be removed, and "
                              "the other keys keep working."
                  : op == 3 ? "Makes a new random key file and adds it as one more way to open this file, so a "
                              "forgotten password is not the end. Anyone who has the key file can open the file, so "
                              "keep it somewhere safe and separate from the encrypted file."
                            : "Only the file's header is rewritten, so this is instant for any file size and the "
                              "encrypted data is never touched. It works on files made with version 2.0 or newer; "
                              "older files must be decrypted and encrypted again first. Use the Generate tab for a "
                              "strong new password.");
                if (op != 0)
                    ImGui::TextColored(theme::kTextDim, "Only files made with version 2.0 or newer have key slots.");
                if (op == 3) ImGui::TextColored(theme::kTextDim, "Uses one of the file's 4 key slots.");
            }
            EndCard();

            ImGui::SameLine();
#ifdef SV_UPDATE_REPO
            const float shellH = avail.y * 0.60f;
#else
            const float shellH = avail.y;
#endif
            ImGui::BeginGroup();
            if (BeginCard("shellcard", ImVec2(avail.x - leftW - gap, shellH), "RIGHT-CLICK MENU")) {
                const std::wstring appId = AsciiToWide(SV_APP_ID);
                const std::wstring appName = AsciiToWide(SV_APP_NAME);
                if (!app.shellKnown) {
                    app.shellRegistered = shellint::IsRegistered(appId);
                    app.shellKnown = true;
                }
                ImGui::TextWrapped(
                    "Adds \"Encrypt with " SV_APP_NAME "\" to the right-click menu of files and folders, and "
                    "makes double-clicking a .enc file open " SV_APP_NAME " ready to decrypt it. You still "
                    "type the password in the window. No administrator rights needed.");
                ImGui::Spacing();
                ImGui::TextColored(app.shellRegistered ? theme::kGreen : theme::kTextDim, "%s",
                                   app.shellRegistered ? "Status: installed" : "Status: not installed");
                ImGui::Spacing();
                if (ImGui::Button("ADD TO MENU", ImVec2(170, 32))) {
                    shellint::Result r = shellint::Register(appId, appName);
                    app.shellStatus = r.message;
                    app.shellOk = r.ok;
                    app.shellKnown = false;
                }
                ImGui::SameLine();
                if (ImGui::Button("REMOVE", ImVec2(120, 32))) {
                    shellint::Result r = shellint::Unregister(appId);
                    app.shellStatus = r.message;
                    app.shellOk = r.ok;
                    app.shellKnown = false;
                }
                if (!app.shellStatus.empty())
                    ImGui::TextColored(app.shellOk ? theme::kGreen : theme::kRed, "%s", app.shellStatus.c_str());
                ImGui::Spacing();
                ImGui::TextColored(theme::kTextDim,
                                   "On Windows 11 it appears under \"Show more options\". If you move the program, "
                                   "remove and add it again. Select one item at a time.");
            }
            EndCard();
#ifdef SV_UPDATE_REPO
            if (BeginCard("updatecard", ImVec2(avail.x - leftW - gap, avail.y - shellH - gap), "UPDATES")) {
                ImGui::Checkbox("Check for a newer version when the program starts", &app.checkUpdates);
                ImGui::BeginDisabled(app.notifier.Busy());
                if (ImGui::Button(app.notifier.Busy() ? "CHECKING..." : "CHECK NOW", ImVec2(150, 30))) StartUpdateCheck(app, true);
                ImGui::EndDisabled();
                if (!app.updateStatus.empty())
                    ImGui::TextColored(app.updateStatusOk ? theme::kGreen : theme::kRed, "%s", app.updateStatus.c_str());
                ImGui::TextColored(theme::kTextDim,
                                   "One request to github.com asking for the newest release. It sends nothing "
                                   "about you or your files, and nothing is downloaded or installed.");
            }
            EndCard();
#endif
            ImGui::EndGroup();
        }
#ifdef SV_EXTRAS
        else if (app.activeTab == 5) {
            extras::Draw(avail.x, avail.y);
        }
#endif

        ImGui::End();  // ##root

        ImGui::Render();
        int display_w, display_h;
        glfwGetFramebufferSize(window, &display_w, &display_h);
        glViewport(0, 0, display_w, display_h);
        glClearColor(0.05f, 0.02f, 0.05f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
        glfwSwapBuffers(window);
    }

    if (app.worker.joinable()) app.worker.join();

#ifdef SV_EXTRAS
    extras::Shutdown();
#endif

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplGlfw_Shutdown();
    ImGui::DestroyContext();
    glfwDestroyWindow(window);
    glfwTerminate();
    return 0;
}
