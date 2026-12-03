// shellintegration.hpp - Windows Explorer integration, written per user (no admin needed):
//   * "Encrypt with <app>" on the right-click menu of files and folders
//   * double-clicking a .enc file (or "Decrypt with <app>") opens the app ready to decrypt
// On Windows 11 the classic entries appear under "Show more options".
#pragma once

#include <string>
#include <vector>

namespace shellint {

struct RegValue {
    std::wstring key;    // under HKEY_CURRENT_USER\Software\Classes
    std::wstring name;   // empty = the key's default value
    std::wstring data;
};

inline std::wstring Quote(const std::wstring& s) { return L"\"" + s + L"\""; }

// Pure function: every registry value that makes up the integration (tested on any OS).
inline std::vector<RegValue> BuildValues(const std::wstring& exePath, const std::wstring& appId,
                                         const std::wstring& appName) {
    const std::wstring exe = Quote(exePath);
    const std::wstring icon = exe + L",0";
    const std::wstring fileVerb = L"*\\shell\\" + appId + L".Encrypt";
    const std::wstring dirVerb = L"Directory\\shell\\" + appId + L".Encrypt";
    const std::wstring progId = appId + L".EncryptedFile";
    return {
        {fileVerb, L"", L"Encrypt with " + appName},
        {fileVerb, L"Icon", icon},
        {fileVerb + L"\\command", L"", exe + L" --encrypt \"%1\""},
        {dirVerb, L"", L"Encrypt folder with " + appName},
        {dirVerb, L"Icon", icon},
        {dirVerb + L"\\command", L"", exe + L" --encrypt \"%1\""},
        {progId, L"", appName + L" encrypted file"},
        {progId + L"\\DefaultIcon", L"", icon},
        {progId + L"\\shell\\open", L"", L"Decrypt with " + appName},
        {progId + L"\\shell\\open\\command", L"", exe + L" --decrypt \"%1\""},
        {L".enc", L"", progId},
    };
}

// The keys removed again on Unregister (the .enc default value is only removed if it is ours).
inline std::vector<std::wstring> KeysToRemove(const std::wstring& appId) {
    return {L"*\\shell\\" + appId + L".Encrypt", L"Directory\\shell\\" + appId + L".Encrypt",
            appId + L".EncryptedFile"};
}

struct Result {
    bool ok;
    std::string message;
};

// Windows only; on other systems these report that they are unavailable.
Result Register(const std::wstring& appId, const std::wstring& appName);
Result Unregister(const std::wstring& appId);
bool IsRegistered(const std::wstring& appId);

}  // namespace shellint
