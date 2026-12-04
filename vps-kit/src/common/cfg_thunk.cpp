// cfg_thunk.cpp — unguarded indirect-call thunks for code that lives outside
// any loader-registered image.
//
// A manually mapped stage image is not in the process Control Flow Guard
// bitmap. Any /guard:cf-instrumented indirect call whose target lands in that
// mapping is validated by ntdll, fails, and raises
// __fastfail(FAST_FAIL_GUARD_ICALL_CHECK_FAILURE) — 0xC0000409 with the
// faulting module reported as ntdll, killing the whole process before the
// mapped entry ever runs.
//
// The transition into mapped code therefore goes through these thunks. This
// translation unit is compiled WITHOUT /GL and WITHOUT /guard:cf (see
// build.bat) so the calls it makes are plain `call rax` with no dispatch
// check. Everything else in the chain keeps CFG.

#include <windows.h>

namespace {

// Entry points: EXE CRT entry takes no arguments; DLL entry is DllMain-shaped.
typedef void* (*EntryNoArgs_t)();
typedef void* (*EntryDllMain_t)(void*, unsigned long, void*);

// PE TLS callbacks: (PVOID DllHandle, DWORD Reason, PVOID Reserved).
typedef void (*TlsCallback_t)(void*, unsigned long, void*);

}  // namespace

extern "C" void* RbhCallEntryNoArgs(void* entry) {
    if (!entry) return NULL;
    return reinterpret_cast<EntryNoArgs_t>(entry)();
}

extern "C" void* RbhCallEntryDllMain(void* entry, void* module, unsigned long reason,
                                     void* reserved) {
    if (!entry) return NULL;
    return reinterpret_cast<EntryDllMain_t>(entry)(module, reason, reserved);
}

extern "C" void RbhCallTlsCallback(void* callback, void* module, unsigned long reason,
                                   void* reserved) {
    if (!callback) return;
    reinterpret_cast<TlsCallback_t>(callback)(module, reason, reserved);
}
