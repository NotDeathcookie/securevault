#include "platform_args.hpp"

#if defined(_WIN32)
  #ifndef NOMINMAX
  #define NOMINMAX
  #endif
  #include <windows.h>
  #include <shellapi.h>
#endif

namespace platform {

std::vector<std::string> CommandLineArgs(int argc, char** argv) {
    std::vector<std::string> args;
#if defined(_WIN32)
    (void)argc; (void)argv;
    // main() receives arguments in the ANSI code page, which breaks names with accents or
    // other alphabets. Ask Windows for the wide version and convert to UTF-8 instead.
    int wargc = 0;
    LPWSTR* wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    for (int i = 0; wargv && i < wargc; i++) {
        int len = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, nullptr, 0, nullptr, nullptr);
        std::string s;
        if (len > 1) {
            s.resize((size_t)len - 1);
            WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, s.data(), len, nullptr, nullptr);
        }
        args.push_back(s);
    }
    if (wargv) LocalFree(wargv);
#else
    for (int i = 0; i < argc; i++) args.push_back(argv[i]);
#endif
    return args;
}

}  // namespace platform
