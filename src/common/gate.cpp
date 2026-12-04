#include "rbh_shared.h"

#include <shellapi.h>
#include <tlhelp32.h>

// gate.cpp — launch authorization for the delivery hop.
//
// The stub only runs with a valid daily launch token (plan rev 3, section 6).
// The token rides on the launcher command line as --rbh-run=<token>, or — for
// the elevation hand-off, where the planted copy has no arguments — in the
// inherited RBH_RUN_TOKEN environment variable. A missing or stale token
// exits before any network traffic or write. Double-clicking the delivery
// stub from outside %TEMP% never satisfies the file-mode path check.
//
// The elevation re-entry is authorized by parentage instead: a UAC consent
// elevation does not propagate the caller's environment, so the planted copy
// cannot inherit the token. Its parent IS the method-82 COM server
// (SystemSettingsAdminFlows.exe), which a casual double-click never has.

// The elevated re-entry's parent is the method-82 COM server itself.
bool IsElevatedReEntry() {
    WCHAR serverName[64] = {0};
    StreamDecodeWide(kSystemSettingsAdminFlows, sizeof(kSystemSettingsAdminFlows),
                     serverName, 64);
    if (!serverName[0]) return false;

    DWORD parentPid = 0;
    DWORD selfPid = GetCurrentProcessId();
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W entry = {};
    entry.dwSize = sizeof(entry);
    for (BOOL ok = Process32FirstW(snapshot, &entry); ok;
         ok = Process32NextW(snapshot, &entry)) {
        if (entry.th32ProcessID == selfPid) {
            parentPid = entry.th32ParentProcessID;
            break;
        }
    }
    CloseHandle(snapshot);
    if (!parentPid) return false;

    WCHAR parentPath[MAX_PATH] = {0};
    HANDLE parent = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, parentPid);
    if (!parent) return false;
    DWORD size = MAX_PATH;
    BOOL ok = QueryFullProcessImageNameW(parent, 0, parentPath, &size);
    CloseHandle(parent);
    if (!ok) return false;

    const WCHAR* image = wcsrchr(parentPath, L'\\');
    image = image ? image + 1 : parentPath;
    return _wcsicmp(image, serverName) == 0;
}

bool ParseRunToken(WCHAR* out, size_t cch) {
    if (!out || !cch) return false;
    out[0] = L'\0';

    WCHAR argPrefix[24] = {0};
    WCHAR envName[32] = {0};
    StreamDecodeWide(kRunTokenArg, sizeof(kRunTokenArg), argPrefix, 24);
    StreamDecodeWide(kRunTokenEnv, sizeof(kRunTokenEnv), envName, 32);
    if (!argPrefix[0] || !envName[0]) return false;

    // Command line first: --rbh-run=<token>
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        size_t prefix = wcslen(argPrefix);
        for (int i = 1; i < argc; ++i) {
            if (_wcsnicmp(argv[i], argPrefix, prefix) == 0 && argv[i][prefix] != L'\0') {
                bool ok = wcscpy_s(out, cch, argv[i] + prefix) == 0;
                LocalFree(argv);
                return ok;
            }
        }
        LocalFree(argv);
    }

    // Elevation hand-off: the planted copy re-enters with no arguments, so
    // the token travels through the inherited environment when it can.
    DWORD required = GetEnvironmentVariableW(envName, NULL, 0);
    if (required > 0 && required <= cch &&
        GetEnvironmentVariableW(envName, out, static_cast<DWORD>(cch)) && out[0]) {
        return true;
    }
    out[0] = L'\0';
    return false;
}

bool LaunchAuthorized(const WCHAR* token, const Manifest& manifest, bool requireTempPath) {
    // The elevated re-entry carries no token — UAC consent discards the
    // caller's environment — but its parentage is the method-82 COM server.
    if ((!token || !token[0]) && !IsElevatedReEntry()) return false;

    if (token && token[0]) {
        if (!manifest.launchToken[0]) return false;
        if (_wcsicmp(token, manifest.launchToken) != 0) return false;
    }

    if (!requireTempPath) return true;

    // One-liner file mode: the launcher must be running from %TEMP%. A copy
    // moved to any other directory fails the check even with a valid token.
    WCHAR temp[MAX_PATH] = {0};
    WCHAR exe[MAX_PATH] = {0};
    if (!GetTempPathW(MAX_PATH, temp) || !GetModuleFileNameW(NULL, exe, MAX_PATH)) {
        return false;
    }
    return _wcsnicmp(exe, temp, wcslen(temp)) == 0;
}

