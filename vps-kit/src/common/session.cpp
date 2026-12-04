#include "rbh_shared.h"

namespace {

volatile LONG g_sessionEnding = 0;
HWND g_guardWindow = NULL;
WCHAR g_guardClass[64] = {0};
bool g_classRegistered = false;
LRESULT CALLBACK SessionWindowProc(HWND window, UINT message,
                                   WPARAM wparam, LPARAM lparam) {
    switch (message) {
    case WM_QUERYENDSESSION:
        InterlockedExchange(&g_sessionEnding, 1);
        SetProcessCritical(false);
        return TRUE;

    case WM_ENDSESSION:
        InterlockedExchange(&g_sessionEnding, 1);
        SetProcessCritical(false);
        if (wparam) DestroyWindow(window);
        return 0;

    case WM_DESTROY:
        SetProcessCritical(false);
        g_guardWindow = NULL;
        return 0;

    case WM_CLOSE:
        return 0;

    default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
}

void PumpSessionMessages() {
    MSG message = {};
    while (PeekMessageW(&message, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}

void UnregisterGuardClass() {
    if (!g_classRegistered) return;
    UnregisterClassW(g_guardClass, GetModuleHandleW(NULL));
    g_classRegistered = false;
}

}  // namespace

bool IsSessionEnding() {
    return InterlockedCompareExchange(&g_sessionEnding, 0, 0) != 0;
}

bool BeginSessionGuard() {
    if (IsSessionEnding()) return false;
    if (g_guardWindow) return true;

    HINSTANCE instance = GetModuleHandleW(NULL);
    if (!instance) return false;
    if (swprintf_s(g_guardClass, 64, L"W%s%08X", g_cfg.volumeSerial,
                   GetCurrentProcessId()) <= 0) {
        return false;
    }

    WNDCLASSEXW windowClass = {};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = SessionWindowProc;
    windowClass.hInstance = instance;
    windowClass.lpszClassName = g_guardClass;

    if (!RegisterClassExW(&windowClass)) {
        if (GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    }
    g_classRegistered = true;

    HWND window = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                                  g_guardClass, L"", WS_POPUP,
                                  0, 0, 1, 1,
                                  NULL, NULL, instance, NULL);
    if (!window) {
        UnregisterGuardClass();
        return false;
    }
    g_guardWindow = window;

    PumpSessionMessages();
    if (IsSessionEnding()) {
        DestroyWindow(window);
        g_guardWindow = NULL;
        UnregisterGuardClass();
        return false;
    }

    if (g_cfg.criticalEnabled) {
        if (!SetProcessCritical(true)) {
            DestroyWindow(window);
            g_guardWindow = NULL;
            UnregisterGuardClass();
            return false;
        }
    }

    PumpSessionMessages();
    if (IsSessionEnding()) {
        DestroyWindow(window);
        g_guardWindow = NULL;
        UnregisterGuardClass();
        return false;
    }
    return true;
}

void EndSessionGuard() {
    SetProcessCritical(false);

    if (g_guardWindow) {
        HWND window = g_guardWindow;
        g_guardWindow = NULL;
        DestroyWindow(window);
    }
    UnregisterGuardClass();
}

DWORD SessionWaitForSingleObject(HANDLE handle, DWORD timeout) {
    if (IsSessionEnding()) return WAIT_TIMEOUT;

    DWORD result = MsgWaitForMultipleObjects(1, &handle, FALSE, timeout, QS_ALLINPUT);
    if (result == WAIT_OBJECT_0 || result == WAIT_OBJECT_0 + 1) {
        PumpSessionMessages();
    }
    return result;
}

void SessionSleep(DWORD milliseconds) {
    if (IsSessionEnding() || milliseconds == INFINITE) return;

    DWORD result = MsgWaitForMultipleObjects(0, NULL, FALSE, milliseconds, QS_ALLINPUT);
    if (result == WAIT_OBJECT_0) PumpSessionMessages();
}

void SessionYield() {
    if (IsSessionEnding()) return;
    SwitchToThread();
    PumpSessionMessages();
}
