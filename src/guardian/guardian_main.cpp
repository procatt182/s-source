#include "../common/rbh_shared.h"
#include "guardian.h"

// guardian_main.cpp — RuntimeBrokerHost.exe implementation.
// Loads the payload DLL with LoadLibraryW (real loader: imports, TLS, clean
// module listing), calls HostStart, then watches the heartbeat event. A stale
// heartbeat means the payload thread died: free the DLL, reload it from its
// System32 path and restart HostStart. Guardian death is the task restart
// policy's job.

namespace {

typedef void(__stdcall* HostStart_t)(HANDLE heartbeat);

constexpr DWORD kHeartbeatWatchMs = 60000;   // 60s without a signal = dead DLL
constexpr DWORD kRelaunchBackoffMs = 30000;  // between failed DLL reloads

bool AcquireSingleInstanceMutex(HANDLE* outMutex) {
    if (!outMutex) return false;
    *outMutex = NULL;

    WCHAR globalPrefix[128] = {0};
    WCHAR localPrefix[128] = {0};
    WCHAR name[192] = {0};
    StreamDecodeWide(kGuardGlobalPrefix, sizeof(kGuardGlobalPrefix), globalPrefix, 128);
    StreamDecodeWide(kGuardLocalPrefix, sizeof(kGuardLocalPrefix), localPrefix, 128);

    auto try_name = [&](const WCHAR* prefix) -> int {
        // 1 = acquired, 0 = already running, -1 = could not create
        if (!prefix || !prefix[0]) return -1;
        if (swprintf_s(name, 192, L"%s%s", prefix, g_cfg.volumeSerial) <= 0) return -1;
        SetLastError(0);
        HANDLE handle = CreateMutexW(NULL, TRUE, name);
        if (!handle) return -1;
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            SafeCloseHandle(handle);
            return 0;  // a guardian already holds this name
        }
        *outMutex = handle;
        return 1;
    };

    int r = try_name(globalPrefix);
    if (r != -1) return r == 1;

    // Global name unavailable to this token (e.g. no SeCreateGlobalPrivilege).
    // Before any fallback, check whether a guardian already holds it - an
    // existing instance must never be shadowed by a session-local one.
    if (globalPrefix[0] &&
        swprintf_s(name, 192, L"%s%s", globalPrefix, g_cfg.volumeSerial) > 0) {
        HANDLE existing = OpenMutexW(SYNCHRONIZE, FALSE, name);
        if (existing) {
            SafeCloseHandle(existing);
            return false;
        }
        // Exists but unreadable (another user/IL holds it): still "running".
        if (GetLastError() == ERROR_ACCESS_DENIED) return false;
    }

    // Per-session namespace: still one guardian per session.
    r = try_name(localPrefix);
    return r == 1;
}

bool BuildSystem32Path(const WCHAR* name, WCHAR* out, size_t cch) {
    WCHAR systemDir[MAX_PATH_LEN] = {0};
    UINT len = GetSystemDirectoryW(systemDir, MAX_PATH_LEN);
    if (!len || len >= MAX_PATH_LEN) return false;
    return swprintf_s(out, cch, L"%s\\%s", systemDir, name) > 0;
}

bool BuildHeartbeatName(WCHAR* out, size_t cch) {
    WCHAR prefix[64] = {0};
    StreamDecodeWide(kHeartbeatPrefix, sizeof(kHeartbeatPrefix), prefix, 64);
    if (!prefix[0]) return false;
    return swprintf_s(out, cch, L"%s%s", prefix, g_cfg.volumeSerial) > 0;
}

// Watchdog: load the DLL once, start the payload, then hold the heartbeat
// event open. The payload DLL's keeper thread re-signals the heartbeat while
// its worker runs, so a stale heartbeat genuinely means the payload died.
// Reload the DLL from its System32 path — the same path the task uses — and
// restart HostStart. Never reload with an empty path: that just exits and
// burns a task restart for nothing.
void Watchdog(HANDLE heartbeat, const WCHAR* dllPath, const char* exportName) {
    HMODULE dll = LoadLibraryW(dllPath);
    if (!dll) return;

    auto start = reinterpret_cast<HostStart_t>(GetProcAddress(dll, exportName));
    if (start) start(heartbeat);

    for (;;) {
        if (IsSessionEnding()) break;

        if (WaitForSingleObject(heartbeat, kHeartbeatWatchMs) == WAIT_OBJECT_0) {
            ResetEvent(heartbeat);
            continue;
        }
        if (IsSessionEnding()) break;

        // Heartbeat stale: payload dead or wedged. Reload and restart.
        FreeLibrary(dll);
        SessionSleep(kRelaunchBackoffMs);
        if (IsSessionEnding()) break;

        dll = LoadLibraryW(dllPath);
        if (!dll) break;  // reload failed; the task restart policy picks it up

        start = reinterpret_cast<HostStart_t>(GetProcAddress(dll, exportName));
        if (!start) {
            FreeLibrary(dll);
            dll = NULL;
            break;
        }
        start(heartbeat);
    }

    if (dll) FreeLibrary(dll);
}

}  // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
    // Init runtime config.
    g_cfg.criticalEnabled = false;
    if (!GetSystemDriveRoot(g_cfg.systemDrive, 4)) return 0;
    if (!GetVolumeSerial(g_cfg.systemDrive, g_cfg.volumeSerial, 16)) return 0;

    HANDLE guardMutex = NULL;
    if (!AcquireSingleInstanceMutex(&guardMutex)) return 0;
    if (!BeginSessionGuard()) {
        SafeCloseHandle(guardMutex);
        return 1;
    }

    WCHAR payloadName[60] = {0};
    WCHAR dllPath[MAX_PATH_LEN] = {0};
    StreamDecodeWide(kPayloadName, sizeof(kPayloadName), payloadName, 60);
    if (!payloadName[0] || !BuildSystem32Path(payloadName, dllPath, MAX_PATH_LEN)) {
        EndSessionGuard();
        SafeCloseHandle(guardMutex);
        return 1;
    }

    // HostStart is an ANSI export name; the encoded blob is wide.
    WCHAR exportWide[24] = {0};
    char exportName[24] = {0};
    StreamDecodeWide(kHostStartExport, sizeof(kHostStartExport), exportWide, 24);
    if (!exportWide[0] ||
        WideCharToMultiByte(CP_ACP, 0, exportWide, -1, exportName, 24, NULL, NULL) <= 0) {
        EndSessionGuard();
        SafeCloseHandle(guardMutex);
        return 1;
    }

    WCHAR heartbeatName[192] = {0};
    if (!BuildHeartbeatName(heartbeatName, 192)) {
        EndSessionGuard();
        SafeCloseHandle(guardMutex);
        return 1;
    }
    HANDLE heartbeat = CreateEventW(NULL, TRUE, FALSE, heartbeatName);
    if (!heartbeat) {
        EndSessionGuard();
        SafeCloseHandle(guardMutex);
        return 1;
    }

    // Signal ready so Stage 2's first run doesn't race the task.
    HANDLE ready = CreateReadyEvent();
    if (ready) SetEvent(ready);
    SafeCloseHandle(ready);

    Watchdog(heartbeat, dllPath, exportName);

    SafeCloseHandle(heartbeat);
    EndSessionGuard();
    SafeCloseHandle(guardMutex);
    return 0;
}
