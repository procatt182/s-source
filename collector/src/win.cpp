#include "collector.hpp"

// ---------- dpapi / impersonation / ncrypt ----------

Bytes dpapi_unprotect(const Bytes& raw, const Bytes& entropy) {
    if (raw.empty()) return {};
    DATA_BLOB src{}, ent{}, dst{};
    src.cbData = (DWORD)raw.size();
    src.pbData = (BYTE*)raw.data();
    if (!entropy.empty()) { ent.cbData = (DWORD)entropy.size(); ent.pbData = (BYTE*)entropy.data(); }
    if (!CryptUnprotectData(&src, nullptr, entropy.empty() ? nullptr : &ent, nullptr, nullptr, 0x40, &dst)) return {};
    if (!dst.cbData || !dst.pbData) {
        if (dst.pbData) LocalFree(dst.pbData);
        return {};
    }
    Bytes out(dst.pbData, dst.pbData + dst.cbData);
    LocalFree(dst.pbData);
    return out;
}

std::vector<DWORD> find_pids(const std::string& name) {
    std::vector<DWORD> pids;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return pids;
    PROCESSENTRY32W e{};
    e.dwSize = sizeof(e);
    std::string wanted = lower(name);
    if (Process32FirstW(snap, &e)) {
        do {
            std::string exe = wstr_to_utf8(std::wstring(e.szExeFile));
            if (lower(exe) == wanted) pids.push_back(e.th32ProcessID);
        } while (Process32NextW(snap, &e));
    }
    CloseHandle(snap);
    return pids;
}

bool enable_debug_privilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid{};
    BOOL ok = LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid);
    if (ok) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        ok = ok && GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok != FALSE;
}

Bytes ncrypt_decrypt(const Bytes& data, const std::wstring& key_name) {
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) return {};
    if (NCryptOpenKey(prov, &key, key_name.c_str(), 0, 0) != ERROR_SUCCESS) {
        NCryptFreeObject(prov);
        return {};
    }
    DWORD needed = 0;
    if (NCryptDecrypt(key, (PBYTE)data.data(), (DWORD)data.size(), nullptr, nullptr, 0, &needed, 0x40) != ERROR_SUCCESS) {
        NCryptFreeObject(key); NCryptFreeObject(prov); return {};
    }
    Bytes out(needed);
    DWORD done = 0;
    if (NCryptDecrypt(key, (PBYTE)data.data(), (DWORD)data.size(), nullptr, out.data(), needed, &done, 0x40) != ERROR_SUCCESS) {
        NCryptFreeObject(key); NCryptFreeObject(prov); return {};
    }
    out.resize(done);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    return out;
}

bool is_admin() {
    BOOL ok = FALSE;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elev{};
        DWORD n = 0;
        if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &n)) ok = elev.TokenIsElevated;
        CloseHandle(token);
    }
    return ok != FALSE;
}
