#include "shellintegration.hpp"

#if defined(_WIN32)

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>

namespace shellint {

namespace {

const wchar_t* kRoot = L"Software\\Classes\\";

std::wstring ExePath() {
    wchar_t buf[MAX_PATH * 2];
    DWORD n = GetModuleFileNameW(nullptr, buf, (DWORD)(sizeof(buf) / sizeof(buf[0])));
    return n > 0 && n < sizeof(buf) / sizeof(buf[0]) ? std::wstring(buf, n) : std::wstring();
}

bool SetValue(const RegValue& v) {
    HKEY key = nullptr;
    std::wstring path = std::wstring(kRoot) + v.key;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) !=
        ERROR_SUCCESS)
        return false;
    LONG rc = RegSetValueExW(key, v.name.empty() ? nullptr : v.name.c_str(), 0, REG_SZ,
                             reinterpret_cast<const BYTE*>(v.data.c_str()),
                             (DWORD)((v.data.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(key);
    return rc == ERROR_SUCCESS;
}

std::wstring GetDefault(const std::wstring& subkey) {
    HKEY key = nullptr;
    std::wstring path = std::wstring(kRoot) + subkey;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return L"";
    wchar_t buf[2048];
    DWORD size = sizeof(buf), type = 0;
    LONG rc = RegQueryValueExW(key, nullptr, nullptr, &type, reinterpret_cast<BYTE*>(buf), &size);
    RegCloseKey(key);
    if (rc != ERROR_SUCCESS || type != REG_SZ) return L"";
    return std::wstring(buf);
}

}  // namespace

Result Register(const std::wstring& appId, const std::wstring& appName) {
    std::wstring exe = ExePath();
    if (exe.empty()) return {false, "Could not find this program's location."};
    for (const RegValue& v : BuildValues(exe, appId, appName))
        if (!SetValue(v)) return {false, "Could not write to the registry for the current user."};
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return {true, "Added to the right-click menu. On Windows 11 look under \"Show more options\"."};
}

Result Unregister(const std::wstring& appId) {
    for (const std::wstring& k : KeysToRemove(appId))
        RegDeleteTreeW(HKEY_CURRENT_USER, (std::wstring(kRoot) + k).c_str());
    // Remove the .enc association only if it still points at us.
    if (GetDefault(L".enc") == appId + L".EncryptedFile") {
        HKEY key = nullptr;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, (std::wstring(kRoot) + L".enc").c_str(), 0, KEY_SET_VALUE, &key) ==
            ERROR_SUCCESS) {
            RegDeleteValueW(key, nullptr);
            RegCloseKey(key);
        }
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, nullptr, nullptr);
    return {true, "Removed from the right-click menu."};
}

bool IsRegistered(const std::wstring& appId) {
    std::wstring exe = ExePath();
    if (exe.empty()) return false;
    std::wstring cmd = GetDefault(L"*\\shell\\" + appId + L".Encrypt\\command");
    return !cmd.empty() && cmd.find(exe) != std::wstring::npos;
}

}  // namespace shellint

#else  // not Windows

namespace shellint {
Result Register(const std::wstring&, const std::wstring&) { return {false, "Windows only."}; }
Result Unregister(const std::wstring&) { return {false, "Windows only."}; }
bool IsRegistered(const std::wstring&) { return false; }
}  // namespace shellint

#endif
