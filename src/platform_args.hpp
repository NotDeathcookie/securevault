// platform_args.hpp - the program's command-line arguments as UTF-8 on every platform.
#pragma once
#include <string>
#include <vector>

namespace platform {
std::vector<std::string> CommandLineArgs(int argc, char** argv);
}
