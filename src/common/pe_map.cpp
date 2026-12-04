#include "rbh_shared.h"

// pe_map.cpp — proper in-memory PE mapping for stage hand-off.
// Ported from the legacy chain's battle-tested ReflectiveLoadPE: section
// mapping at virtual addresses, base relocation, import resolution, TLS
// callbacks, per-section protection. The flat memcpy MapShellcode is NOT
// sufficient for PE images — calling a DOS header as a function is instant
// death.

#include <tlhelp32.h>


namespace {

bool RvaInRange(DWORD rva, SIZE_T size, DWORD imageSize) {
    return rva < imageSize && size <= (SIZE_T)(imageSize - rva);
}

bool BoundedString(const char* s, const BYTE* end) {
    if (!s || (const BYTE*)s >= end) return false;
    const char* p = s;
    while (p < (const char*)end && *p) ++p;
    return p < (const char*)end;
}

bool FixRelocations(BYTE* base, DWORD64 delta) {
    if (delta == 0) return true;

    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    PIMAGE_NT_HEADERS64 nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos->e_lfanew);
    DWORD imageSize = nt->OptionalHeader.SizeOfImage;

    DWORD relocRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    DWORD relocSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;
    if (!relocRva || !relocSize) return delta == 0;
    if (!RvaInRange(relocRva, relocSize, imageSize)) return false;

    BYTE* reloc = base + relocRva;
    BYTE* end = reloc + relocSize;

    while ((SIZE_T)(end - reloc) >= sizeof(IMAGE_BASE_RELOCATION)) {
        PIMAGE_BASE_RELOCATION block = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reloc);
        DWORD blockSize = block->SizeOfBlock;
        if (blockSize < sizeof(IMAGE_BASE_RELOCATION) ||
            blockSize > (DWORD)(end - reloc)) {
            return false;
        }

        DWORD count = (blockSize - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        WORD* entries = reinterpret_cast<WORD*>(reloc + sizeof(IMAGE_BASE_RELOCATION));
        for (DWORD i = 0; i < count; ++i) {
            WORD type = entries[i] >> 12;
            DWORD offset = entries[i] & 0xFFF;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;

            DWORD target = block->VirtualAddress + offset;
            if (type == IMAGE_REL_BASED_DIR64) {
                if (!RvaInRange(target, sizeof(DWORD64), imageSize)) return false;
                *reinterpret_cast<DWORD64*>(base + target) += delta;
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                if (!RvaInRange(target, sizeof(DWORD), imageSize)) return false;
                *reinterpret_cast<DWORD*>(base + target) += static_cast<DWORD>(delta);
            } else {
                return false;
            }
        }
        reloc += blockSize;
    }
    return true;
}

bool ResolveImports(BYTE* base) {
    InitProcessShims();

    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    PIMAGE_NT_HEADERS64 nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos->e_lfanew);
    DWORD imageSize = nt->OptionalHeader.SizeOfImage;

    DWORD importRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    DWORD importSize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (!importRva) return true;
    if (!importSize || !RvaInRange(importRva, importSize, imageSize)) return false;

    PIMAGE_IMPORT_DESCRIPTOR desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(base + importRva);
    BYTE* descEnd = base + importRva + importSize;
    BYTE* imageEnd = base + imageSize;
    DWORD descriptorCount = 0;

    while ((BYTE*)desc + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= descEnd &&
           desc->Name && descriptorCount++ < 64) {
        if (!RvaInRange(desc->Name, 1, imageSize)) return false;
        const char* dllName = reinterpret_cast<const char*>(base + desc->Name);
        if (!BoundedString(dllName, imageEnd)) return false;

        HMODULE module = LoadLibraryExA(dllName, NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module) return false;

        DWORD originalRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        DWORD iatRva = desc->FirstThunk;
        if (!RvaInRange(originalRva, sizeof(IMAGE_THUNK_DATA64), imageSize) ||
            !RvaInRange(iatRva, sizeof(IMAGE_THUNK_DATA64), imageSize)) {
            return false;
        }

        PIMAGE_THUNK_DATA64 original = reinterpret_cast<PIMAGE_THUNK_DATA64>(base + originalRva);
        PIMAGE_THUNK_DATA64 iat = reinterpret_cast<PIMAGE_THUNK_DATA64>(base + iatRva);
        DWORD thunkCount = 0;

        while (thunkCount++ < 4096 &&
               (BYTE*)original + sizeof(IMAGE_THUNK_DATA64) <= imageEnd &&
               (BYTE*)iat + sizeof(IMAGE_THUNK_DATA64) <= imageEnd &&
               original->u1.AddressOfData) {
            FARPROC proc = NULL;
            const char* importName = NULL;
            if (original->u1.Ordinal & IMAGE_ORDINAL_FLAG64) {
                WORD ordinal = (WORD)(original->u1.Ordinal & 0xFFFF);
                proc = GetProcAddress(module, reinterpret_cast<LPCSTR>(static_cast<ULONG_PTR>(ordinal)));
            } else {
                DWORD nameRva = static_cast<DWORD>(original->u1.AddressOfData);
                if (!RvaInRange(nameRva, sizeof(IMAGE_IMPORT_BY_NAME), imageSize)) return false;
                PIMAGE_IMPORT_BY_NAME byName =
                    reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(base + nameRva);
                if (!BoundedString(reinterpret_cast<const char*>(byName->Name), imageEnd)) return false;
                importName = reinterpret_cast<const char*>(byName->Name);
                proc = GetProcAddress(module, importName);
            }

            if (!proc) return false;
            if (importName) {
                if (std::strcmp(importName, "GetProcAddress") == 0) {
                    proc = reinterpret_cast<FARPROC>(&GetProcAddressShim);
                } else if (std::strcmp(importName, "ExitProcess") == 0) {
                    proc = reinterpret_cast<FARPROC>(&ExitProcessShim);
                }
            }
            iat->u1.Function = reinterpret_cast<DWORD64>(proc);

            ++original;
            ++iat;
        }
        ++desc;
    }
    return true;
}

bool RunTLSCallbacks(BYTE* base, DWORD reason) {
    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    PIMAGE_NT_HEADERS64 nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos->e_lfanew);
    DWORD imageSize = nt->OptionalHeader.SizeOfImage;

    DWORD tlsRva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress;
    if (!tlsRva) return true;
    if (!RvaInRange(tlsRva, sizeof(IMAGE_TLS_DIRECTORY64), imageSize)) return false;

    PIMAGE_TLS_DIRECTORY64 tls = reinterpret_cast<PIMAGE_TLS_DIRECTORY64>(base + tlsRva);
    if (!tls->AddressOfCallBacks) return true;

    ULONG_PTR callbackVa = static_cast<ULONG_PTR>(tls->AddressOfCallBacks);
    ULONG_PTR imageBase = reinterpret_cast<ULONG_PTR>(base);
    if (callbackVa < imageBase || callbackVa - imageBase >= imageSize) return false;

    DWORD callbackRva = static_cast<DWORD>(callbackVa - imageBase);
    if (!RvaInRange(callbackRva, sizeof(PIMAGE_TLS_CALLBACK), imageSize)) return false;

    PIMAGE_TLS_CALLBACK* callbacks =
        reinterpret_cast<PIMAGE_TLS_CALLBACK*>(base + callbackRva);
    DWORD count = (imageSize - callbackRva) / sizeof(PIMAGE_TLS_CALLBACK);
    if (count > 64) count = 64;
    for (DWORD i = 0; i < count; ++i) {
        ULONG_PTR callback = reinterpret_cast<ULONG_PTR>(callbacks[i]);
        if (callback == 0) break;
        if (callback < imageBase || callback - imageBase >= imageSize) return false;
        // Unguarded: the callback lives in mapped memory, which is not a valid
        // CFG call target in this process.
        RbhCallTlsCallback(reinterpret_cast<void*>(callback), base,
                           static_cast<unsigned long>(reason), NULL);
    }
    return true;
}

struct StageLaunchContext {
    StageContext* ctx;
    BYTE* base;
};

// Entry thread: stage images are real /MT PEs. The context rides in the
// mapped image's DOS header (see MapAndRunStage); TakeStageHandoff() recovers
// it.
DWORD WINAPI StageEntryThread(LPVOID parameter) {
    BYTE* base = static_cast<BYTE*>(parameter);
    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    PIMAGE_NT_HEADERS64 nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos->e_lfanew);

    DWORD entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    if (!entryRva) return 0;

    // Both branches go through the CFG-free thunk: a guarded indirect call
    // into manually mapped memory fails validation and fast-fails the
    // process. See cfg_thunk.cpp.
    if (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) {
        void* result = RbhCallEntryDllMain(base + entryRva, base,
                                           static_cast<unsigned long>(DLL_PROCESS_ATTACH), NULL);
        return (result != NULL) ? 0 : 1;
    }

    RbhCallEntryNoArgs(base + entryRva);
    return 0;
}

}  // namespace

bool MapAndRunStage(const std::vector<BYTE>& pe, StageContext* ctx,
                    HANDLE* outThread, BYTE** outBase) {
    *outThread = NULL;
    *outBase = NULL;

    constexpr SIZE_T kMinNtHeaderBytes = sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64);
    if (pe.size() < kMinNtHeaderBytes) return false;

    const BYTE* raw = pe.data();
    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew < 0) return false;

    SIZE_T ntOffset = static_cast<SIZE_T>(dos->e_lfanew);
    if (ntOffset > pe.size() || pe.size() - ntOffset < sizeof(IMAGE_NT_HEADERS64)) {
        return false;
    }

    const IMAGE_NT_HEADERS64* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + ntOffset);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    WORD sectionCount = nt->FileHeader.NumberOfSections;
    if (!sectionCount || sectionCount > 96) return false;

    DWORD headerSize = nt->OptionalHeader.SizeOfHeaders;
    SIZE_T sectionTableOffset = ntOffset + sizeof(IMAGE_NT_HEADERS64);
    if (headerSize < sizeof(IMAGE_NT_HEADERS64) || headerSize > pe.size() ||
        sectionTableOffset + sectionCount * sizeof(IMAGE_SECTION_HEADER) > headerSize) {
        return false;
    }

    DWORD alignment = nt->OptionalHeader.SectionAlignment ?
                      nt->OptionalHeader.SectionAlignment : 0x1000;
    const IMAGE_SECTION_HEADER* sections =
        reinterpret_cast<const IMAGE_SECTION_HEADER*>(raw + sectionTableOffset);

    DWORD64 maxEnd = headerSize;
    for (WORD i = 0; i < sectionCount; ++i) {
        DWORD virtualSize = sections[i].Misc.VirtualSize ?
                            sections[i].Misc.VirtualSize : sections[i].SizeOfRawData;
        DWORD64 end = (DWORD64)sections[i].VirtualAddress + virtualSize;
        if (end > 0x7FFFFFFF) return false;
        if (end > maxEnd) maxEnd = end;
        if (sections[i].SizeOfRawData &&
            (DWORD64)sections[i].PointerToRawData + sections[i].SizeOfRawData > pe.size()) {
            return false;
        }
    }

    DWORD64 alignedEnd = (maxEnd + alignment - 1) & ~((DWORD64)alignment - 1);
    DWORD imageSize = nt->OptionalHeader.SizeOfImage;
    if (alignedEnd > imageSize) imageSize = static_cast<DWORD>(alignedEnd);

    BYTE* preferred = reinterpret_cast<BYTE*>(static_cast<ULONG_PTR>(nt->OptionalHeader.ImageBase));
    BYTE* base = static_cast<BYTE*>(VirtualAlloc(preferred, imageSize,
                                                 MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!base) {
        base = static_cast<BYTE*>(VirtualAlloc(NULL, imageSize,
                                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    }
    if (!base) return false;

    std::memcpy(base, raw, headerSize);
    for (WORD i = 0; i < sectionCount; ++i) {
        DWORD rawSize = sections[i].SizeOfRawData;
        if (!rawSize) continue;
        if (!RvaInRange(sections[i].VirtualAddress, rawSize, imageSize)) {
            VirtualFree(base, 0, MEM_RELEASE);
            return false;
        }
        std::memcpy(base + sections[i].VirtualAddress,
                    raw + sections[i].PointerToRawData, rawSize);
    }

    DWORD64 delta = reinterpret_cast<DWORD64>(base) - nt->OptionalHeader.ImageBase;
    bool ok = FixRelocations(base, delta) &&
              ResolveImports(base) &&
              RunTLSCallbacks(base, DLL_PROCESS_ATTACH);
    if (!ok) {
        VirtualFree(base, 0, MEM_RELEASE);
        return false;
    }

    // Handoff: write the context pointer into the mapped stage's OWN image
    // (DOS header reserved area, e_res) BEFORE the protection flip — the
    // VirtualProtect below marks the header region PAGE_READONLY, and a
    // write after that flip is a guaranteed 0xC0000005.
    // A global can't cross a manually-mapped image boundary — each PE has
    // its own copy of any global — so the child recovers its own base with
    // VirtualQuery and reads the slot.
    *reinterpret_cast<StageContext**>(
        reinterpret_cast<BYTE*>(base) + RBH_HANDOFF_SLOT_OFFSET) = ctx;

    DWORD oldProtection = 0;
    VirtualProtect(base, headerSize, PAGE_READONLY, &oldProtection);
    for (WORD i = 0; i < sectionCount; ++i) {
        DWORD characteristics = sections[i].Characteristics;
        DWORD protection = (characteristics & IMAGE_SCN_MEM_EXECUTE)
            ? ((characteristics & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ)
            : ((characteristics & IMAGE_SCN_MEM_WRITE) ? PAGE_READWRITE : PAGE_READONLY);
        VirtualProtect(base + sections[i].VirtualAddress,
                       sections[i].Misc.VirtualSize ? sections[i].Misc.VirtualSize
                                                    : sections[i].SizeOfRawData,
                       protection, &oldProtection);
    }
    FlushInstructionCache(GetCurrentProcess(), base, imageSize);

    HANDLE thread = CreateThread(NULL, 0, StageEntryThread, base, 0, NULL);
    if (!thread) {
        VirtualFree(base, 0, MEM_RELEASE);
        return false;
    }

    *outThread = thread;
    *outBase = base;
    return true;
}

StageContext* TakeStageHandoff() {
    // Recover our own mapped-image base by querying the allocation that
    // contains this function's code — for a manually mapped image this is
    // the child image base, NOT the host EXE. Then read the handoff slot
    // the parent wrote into our DOS header before CreateThread.
    MEMORY_BASIC_INFORMATION mbi = {};
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(&TakeStageHandoff),
                      &mbi, sizeof(mbi))) {
        return NULL;
    }
    BYTE* imageBase = reinterpret_cast<BYTE*>(mbi.AllocationBase);

    // Sanity: the slot must live inside a valid PE image.
    PIMAGE_DOS_HEADER dos = reinterpret_cast<PIMAGE_DOS_HEADER>(imageBase);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    StageContext* candidate = *reinterpret_cast<StageContext**>(
        imageBase + RBH_HANDOFF_SLOT_OFFSET);
    if (!candidate) return NULL;

    // File mode: the linker's DOS header leaves non-zero junk at this offset
    // (e_lfarlc points at the DOS stub), so a real file-mode process would
    // "find" a garbage pointer here. Validate before trusting: a live context
    // lives on the loader's stack — committed, writable, not the no-access
    // null page the junk address points into.
    MEMORY_BASIC_INFORMATION cmbi = {};
    if (!VirtualQuery(reinterpret_cast<LPCVOID>(candidate), &cmbi, sizeof(cmbi))) {
        return NULL;
    }
    if (cmbi.State != MEM_COMMIT) return NULL;
    if (cmbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return NULL;
    if (cmbi.Protect == PAGE_READONLY) return NULL;
    return candidate;
}
