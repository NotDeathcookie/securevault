// launchargs.hpp - what Explorer passes to the GUI when you use the right-click menu
// or double-click an encrypted file:  --encrypt PATH, --decrypt PATH, or just PATH.
// The program only fills in the path; you still type the password in the window, so no
// secret ever appears on a command line.
#pragma once

#include <string>
#include <vector>

namespace launchargs {

enum class Action { None, Encrypt, Decrypt, Open };

struct Request {
    Action action = Action::None;
    std::string path;
};

// args[0] is the program itself. Unknown options are ignored. The first path wins.
inline Request Parse(const std::vector<std::string>& args) {
    Request r;
    for (size_t i = 1; i < args.size(); i++) {
        const std::string& a = args[i];
        if (a == "--encrypt" || a == "--decrypt" || a == "--open") {
            if (i + 1 < args.size() && r.path.empty()) {
                r.action = a == "--encrypt" ? Action::Encrypt : a == "--decrypt" ? Action::Decrypt : Action::Open;
                r.path = args[++i];
            }
        } else if (!a.empty() && a[0] == '-') {
            continue;
        } else if (r.path.empty()) {
            r.action = Action::Open;
            r.path = a;
        }
    }
    return r;
}

}  // namespace launchargs
