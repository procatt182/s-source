#include "rbh_shared.h"

// pe_check.cpp — bounded PE64 header validation + stage blob magic.
// No hash pins: shape checks are the last filter after key + manifest.

namespace {

bool RvaInRange(DWORD rva, SIZE_T size, DWORD imageSize) {
    return rva < imageSize && size <= (SIZE_T)(imageSize - rva);
}

}  // namespace

bool ValidateStageHeader(const BYTE* data, SIZE_T size) {
    if (!data || size < 4) return false;
    const BYTE magic[4] = RBH_STAGE_MAGIC;
    return std::memcmp(data, magic, sizeof(magic)) == 0;
}

bool ValidatePe64(const BYTE* data, SIZE_T size, bool requireDll) {
    if (!data || size < sizeof(IMAGE_DOS_HEADER)) return false;

    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0) return false;

    SIZE_T ntOffset = static_cast<SIZE_T>(dos->e_lfanew);
    if (ntOffset > size || size - ntOffset < sizeof(IMAGE_NT_HEADERS64)) return false;

    const IMAGE_NT_HEADERS64* nt =
        reinterpret_cast<const IMAGE_NT_HEADERS64*>(data + ntOffset);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    const bool isDll = (nt->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    if (requireDll != isDll) return false;

    WORD sectionCount = nt->FileHeader.NumberOfSections;
    if (sectionCount == 0 || sectionCount > 96) return false;

    DWORD headerSize = nt->OptionalHeader.SizeOfHeaders;
    SIZE_T sectionTableOffset = ntOffset + sizeof(IMAGE_NT_HEADERS64);
    if (headerSize < sizeof(IMAGE_NT_HEADERS64) || headerSize > size) return false;
    if (sectionTableOffset + (SIZE_T)sectionCount * sizeof(IMAGE_SECTION_HEADER) > headerSize) {
        return false;
    }

    const IMAGE_SECTION_HEADER* sections =
        reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + sectionTableOffset);
    for (WORD i = 0; i < sectionCount; ++i) {
        DWORD rawSize = sections[i].SizeOfRawData;
        if (!rawSize) continue;
        if (sections[i].PointerToRawData > size ||
            (SIZE_T)sections[i].PointerToRawData + rawSize > size) {
            return false;
        }
    }
    return true;
}

// Bitness-agnostic shape check for artifacts we don't map (the Orcus client
// is an AnyCPU .NET exe, so ValidatePe64's PE32+/AMD64 requirement rejects it).
bool ValidatePeImage(const BYTE* data, SIZE_T size) {
    if (!data || size < sizeof(IMAGE_DOS_HEADER)) return false;

    const IMAGE_DOS_HEADER* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0) return false;

    SIZE_T ntOffset = static_cast<SIZE_T>(dos->e_lfanew);
    if (ntOffset > size || size - ntOffset < sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER)) {
        return false;
    }
    const DWORD* signature = reinterpret_cast<const DWORD*>(data + ntOffset);
    if (*signature != IMAGE_NT_SIGNATURE) return false;

    const IMAGE_FILE_HEADER* fileHeader =
        reinterpret_cast<const IMAGE_FILE_HEADER*>(data + ntOffset + sizeof(DWORD));
    WORD sectionCount = fileHeader->NumberOfSections;
    if (sectionCount == 0 || sectionCount > 96) return false;
    SIZE_T optionalSize = fileHeader->SizeOfOptionalHeader;
    if (optionalSize == 0) return false;

    SIZE_T sectionTableOffset =
        ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + optionalSize;
    if (sectionTableOffset > size ||
        (SIZE_T)sectionCount * sizeof(IMAGE_SECTION_HEADER) > size - sectionTableOffset) {
        return false;
    }

    const IMAGE_SECTION_HEADER* sections =
        reinterpret_cast<const IMAGE_SECTION_HEADER*>(data + sectionTableOffset);
    for (WORD i = 0; i < sectionCount; ++i) {
        DWORD rawSize = sections[i].SizeOfRawData;
        if (!rawSize) continue;
        if (sections[i].PointerToRawData > size ||
            (SIZE_T)sections[i].PointerToRawData + rawSize > size) {
            return false;
        }
    }
    return true;
}

bool MapShellcode(const BYTE* data, SIZE_T size, void** outBase) {
    // Map shellcode into executable memory. RW first, then flip to RX after copy.
    if (!data || !size || !outBase) return false;
    *outBase = NULL;

    void* base = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!base) return false;

    std::memcpy(base, data, size);
    DWORD oldProtect = 0;
    if (!VirtualProtect(base, size, PAGE_EXECUTE_READ, &oldProtect)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return false;
    }
    FlushInstructionCache(GetCurrentProcess(), base, size);
    *outBase = base;
    return true;
}
