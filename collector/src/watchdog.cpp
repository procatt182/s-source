#include "collector.hpp"

namespace {

const char* const BROWSER_PROCESSES[] = {
    "chrome.exe", "chromium.exe", "brave.exe", "opera.exe", "vivaldi.exe",
    "firefox.exe", "yandexbrowser.exe", "coccoc.exe", "qqbrowser.exe",
    "360chrome.exe", "360chromex.exe", "dcbrowser.exe", "sogouexplorer.exe",
    "arc.exe", "duckduckgo.exe"
};

int running_targets() {
    static const std::unordered_set<std::string> targets = [] {
        std::unordered_set<std::string> out;
        for (const char* name : BROWSER_PROCESSES) out.insert(lower(name));
        return out;
    }();

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W e{};
    e.dwSize = sizeof(e);
    int total = 0;
    if (Process32FirstW(snap, &e)) {
        do {
            if (targets.count(lower(wstr_to_utf8(std::wstring(e.szExeFile))))) ++total;
        } while (Process32NextW(snap, &e));
    }
    CloseHandle(snap);
    return total;
}

} // namespace

int watchdog_timeout_seconds() {
    std::string raw = env_or("OLL_WATCHDOG_SECONDS", "120");
    try {
        int value = std::stoi(raw);
        return value < 0 ? 0 : std::min(value, 3600);
    } catch (...) {
        return 120;
    }
}

bool wait_for_browser_exit(int seconds) {
    int running = running_targets();
    if (!running) {
        logmsg("watchdog: no target browser running");
        return true;
    }
    logmsg("watchdog: waiting for " + std::to_string(running) + " browser process(es), " +
           std::to_string(seconds) + "s max");
    for (int tick = 0; tick < seconds * 2; ++tick) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        running = running_targets();
        if (!running) {
            logmsg("watchdog: browsers closed");
            return true;
        }
    }
    logmsg("watchdog: timeout, continuing with live copy fallback");
    return false;
}
