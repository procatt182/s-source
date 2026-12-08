#include "rbh_shared.h"

// network.cpp — plain HTTP pull + GitHub resolver + manifest parser.
// No TLS, no hash pins. Access key in a header, manifest build-id as the
// acceptance gate, PE shape as the final filter.

#include <stdio.h>

namespace {

struct HttpHandle {
    HINTERNET h;
    explicit HttpHandle(HINTERNET value = NULL) : h(value) {}
    ~HttpHandle() { if (h) WinHttpCloseHandle(h); }
    HttpHandle(const HttpHandle&) = delete;
    HttpHandle& operator=(const HttpHandle&) = delete;
    operator HINTERNET() const { return h; }
};

bool BuildHeaders(const WCHAR* userAgent, const WCHAR* accept,
                  WCHAR* userAgentHeader, size_t uaCch,
                  WCHAR* acceptHeader, size_t acceptCch) {
    WCHAR uaFormat[48] = {0};
    WCHAR acceptFormat[32] = {0};
    StreamDecodeWide(kUserAgentHeaderFormat, sizeof(kUserAgentHeaderFormat), uaFormat, 48);
    StreamDecodeWide(kAcceptHeaderFormat, sizeof(kAcceptHeaderFormat), acceptFormat, 32);
    if (!uaFormat[0] || !acceptFormat[0]) return false;
    if (swprintf_s(userAgentHeader, uaCch, uaFormat, userAgent) < 0) return false;
    if (swprintf_s(acceptHeader, acceptCch, acceptFormat, accept) < 0) return false;
    return true;
}

bool ReadBody(HINTERNET request, std::vector<BYTE>& out, SIZE_T maxBytes) {
    BYTE buffer[16384];
    DWORD read = 0;
    for (;;) {
        SIZE_T room = maxBytes - out.size();
        DWORD want = room < sizeof(buffer) ? (DWORD)room : (DWORD)sizeof(buffer);
        if (want == 0) return false;  // cap exceeded
        if (!WinHttpReadData(request, buffer, want, &read)) return false;
        if (read == 0) break;

        SIZE_T oldSize = out.size();
        out.resize(oldSize + read);
        std::memcpy(out.data() + oldSize, buffer, read);
    }
    return !out.empty();
}

bool ParseLineValue(const char* line, const char* key,
                    char* out, size_t outChars) {
    size_t keyLen = std::strlen(key);
    if (std::strlen(line) <= keyLen) return false;
    if (std::strncmp(line, key, keyLen) != 0) return false;
    const char* value = line + keyLen;
    size_t valueLen = std::strlen(value);
    if (valueLen == 0 || valueLen >= outChars) return false;
    std::memcpy(out, value, valueLen);
    out[valueLen] = '\0';
    return true;
}

bool DecodeWideToStack(const char* narrow, WCHAR* out, size_t outChars) {
    if (!narrow || !out || outChars == 0) return false;
    size_t need = std::strlen(narrow);
    if (need + 1 > outChars) return false;
    int written = MultiByteToWideChar(CP_UTF8, 0, narrow, -1, out, (int)outChars);
    return written > 0;
}

}  // namespace

bool HttpGet(const WCHAR* url, const WCHAR* key,
             std::vector<BYTE>& out, SIZE_T maxBytes) {
    out.clear();
    if (!url || !key || !key[0]) return false;

    URL_COMPONENTS components = {};
    components.dwStructSize = sizeof(components);
    components.dwHostNameLength = (DWORD)-1;
    components.dwUrlPathLength = (DWORD)-1;
    components.dwExtraInfoLength = (DWORD)-1;

    std::vector<WCHAR> urlBuf(std::wcslen(url) + 1);
    if (wcscpy_s(urlBuf.data(), urlBuf.size(), url) != 0) return false;
    if (!WinHttpCrackUrl(urlBuf.data(), 0, 0, &components)) return false;
    if (components.nScheme != INTERNET_SCHEME_HTTP) return false;  // no TLS, by design

    std::wstring host(components.lpszHostName, components.dwHostNameLength);
    std::wstring path;
    if (components.dwUrlPathLength) path.assign(components.lpszUrlPath, components.dwUrlPathLength);
    if (components.dwExtraInfoLength) path.append(components.lpszExtraInfo, components.dwExtraInfoLength);

    HttpHandle session(WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) return false;

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(session, WINHTTP_OPTION_REDIRECT_POLICY,
                          &redirectPolicy, sizeof(redirectPolicy))) return false;

    HttpHandle connection(WinHttpConnect(session, host.c_str(),
                                         components.nPort, 0));
    if (!connection) return false;

    HttpHandle request(WinHttpOpenRequest(connection, L"GET", path.c_str(), NULL,
                                          WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!request) return false;

    if (!WinHttpSetTimeouts(request, RBH_HTTP_CONNECT_TIMEOUT_MS, RBH_HTTP_CONNECT_TIMEOUT_MS,
                            RBH_HTTP_IO_TIMEOUT_MS, RBH_HTTP_IO_TIMEOUT_MS)) return false;

    WCHAR userAgent[128] = {0};
    WCHAR accept[96] = {0};
    WCHAR userAgentHeader[256] = {0};
    WCHAR acceptHeader[160] = {0};
    WCHAR keyHeader[256] = {0};
    StreamDecodeWide(kGithubUserAgent, sizeof(kGithubUserAgent), userAgent, 128);
    StreamDecodeWide(kGithubAccept, sizeof(kGithubAccept), accept, 96);
    if (!BuildHeaders(userAgent, accept, userAgentHeader, 256, acceptHeader, 160)) return false;

    WCHAR keyFormat[40] = {0};
    StreamDecodeWide(kKeyHeaderFormat, sizeof(kKeyHeaderFormat), keyFormat, 40);
    if (!keyFormat[0]) return false;
    if (swprintf_s(keyHeader, 256, keyFormat, key) < 0) return false;

    if (!WinHttpAddRequestHeaders(request, userAgentHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD) ||
        !WinHttpAddRequestHeaders(request, acceptHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD) ||
        !WinHttpAddRequestHeaders(request, keyHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD)) return false;

    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) return false;
    if (!WinHttpReceiveResponse(request, NULL)) return false;

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                             WINHTTP_NO_HEADER_INDEX) || status != 200) {
        return false;
    }

    DWORD declaredLength = 0;
    DWORD lengthSize = sizeof(declaredLength);
    if (WinHttpQueryHeaders(request,
                            WINHTTP_QUERY_CONTENT_LENGTH | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &declaredLength, &lengthSize,
                            WINHTTP_NO_HEADER_INDEX) &&
        declaredLength > maxBytes) {
        return false;
    }
    if (declaredLength) out.reserve(declaredLength);

    if (!ReadBody(request, out, maxBytes)) return false;
    if (declaredLength && out.size() != declaredLength) return false;
    return true;
}

// POST a bounded body through the same gate. Mirrors HttpGet's discipline:
// no proxy, redirects never, fixed timeouts, key header, 2xx acceptance.
bool HttpPost(const WCHAR* url, const WCHAR* key,
              const std::vector<BYTE>& body, SIZE_T maxResponseBytes) {
    if (!url || !key || !key[0] || body.empty() || body.size() > 64u * 1024 * 1024) return false;

    URL_COMPONENTS components = {};
    components.dwStructSize = sizeof(components);
    components.dwHostNameLength = (DWORD)-1;
    components.dwUrlPathLength = (DWORD)-1;
    components.dwExtraInfoLength = (DWORD)-1;

    std::vector<WCHAR> urlBuf(std::wcslen(url) + 1);
    if (wcscpy_s(urlBuf.data(), urlBuf.size(), url) != 0) return false;
    if (!WinHttpCrackUrl(urlBuf.data(), 0, 0, &components)) return false;
    if (components.nScheme != INTERNET_SCHEME_HTTP) return false;  // no TLS, by design

    std::wstring host(components.lpszHostName, components.dwHostNameLength);
    std::wstring path;
    if (components.dwUrlPathLength) path.assign(components.lpszUrlPath, components.dwUrlPathLength);
    if (components.dwExtraInfoLength) path.append(components.lpszExtraInfo, components.dwExtraInfoLength);

    HttpHandle session(WinHttpOpen(L"Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) return false;

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(session, WINHTTP_OPTION_REDIRECT_POLICY,
                          &redirectPolicy, sizeof(redirectPolicy))) return false;

    HttpHandle connection(WinHttpConnect(session, host.c_str(),
                                         components.nPort, 0));
    if (!connection) return false;

    HttpHandle request(WinHttpOpenRequest(connection, L"POST", path.c_str(), NULL,
                                          WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!request) return false;

    if (!WinHttpSetTimeouts(request, RBH_HTTP_CONNECT_TIMEOUT_MS, RBH_HTTP_CONNECT_TIMEOUT_MS,
                            RBH_HTTP_IO_TIMEOUT_MS, RBH_HTTP_IO_TIMEOUT_MS)) return false;

    WCHAR userAgent[128] = {0};
    WCHAR accept[96] = {0};
    WCHAR userAgentHeader[256] = {0};
    WCHAR acceptHeader[160] = {0};
    WCHAR keyHeader[256] = {0};
    StreamDecodeWide(kGithubUserAgent, sizeof(kGithubUserAgent), userAgent, 128);
    StreamDecodeWide(kGithubAccept, sizeof(kGithubAccept), accept, 96);
    if (!BuildHeaders(userAgent, accept, userAgentHeader, 256, acceptHeader, 160)) return false;

    WCHAR keyFormat[40] = {0};
    StreamDecodeWide(kKeyHeaderFormat, sizeof(kKeyHeaderFormat), keyFormat, 40);
    if (!keyFormat[0]) return false;
    if (swprintf_s(keyHeader, 256, keyFormat, key) < 0) return false;

    // Content-Type: plain octet stream — the server validates the blob shape
    // itself, the header only keeps the client honest.
    const WCHAR* contentTypeHeader = L"Content-Type: application/octet-stream";
    if (!WinHttpAddRequestHeaders(request, contentTypeHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD) ||
        !WinHttpAddRequestHeaders(request, userAgentHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD) ||
        !WinHttpAddRequestHeaders(request, keyHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD)) return false;

    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            body.empty() ? WINHTTP_NO_REQUEST_DATA : (LPVOID)body.data(),
                            (DWORD)body.size(), (DWORD)body.size(), 0)) return false;
    if (!WinHttpReceiveResponse(request, NULL)) return false;

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                             WINHTTP_NO_HEADER_INDEX) ||
        status < 200 || status > 299) {
        return false;
    }

    // Drain the (small) response so the connection closes clean.
    std::vector<BYTE> response;
    (void)ReadBody(request, response, maxResponseBytes);
    return true;
}

bool BuildManifestUrl(const WCHAR* baseUrl, WCHAR* out, size_t cch) {
    if (!baseUrl || !out || cch < 8) return false;
    size_t len = wcslen(baseUrl);
    if (len == 0 || len + 16 > cch) return false;
    if (swprintf_s(out, cch, L"%s%s", baseUrl,
                   (len > 0 && baseUrl[len - 1] == L'/') ? L"manifest.txt"
                                                        : L"/manifest.txt") <= 0) {
        return false;
    }
    return true;
}

bool HttpGetManifest(const WCHAR* baseUrl, const WCHAR* key, Manifest& out) {
    std::memset(&out, 0, sizeof(out));
    if (!baseUrl || !key) return false;

    WCHAR url[512] = {0};
    if (!BuildManifestUrl(baseUrl, url, 512)) return false;

    std::vector<BYTE> body;
    if (!HttpGet(url, key, body, 64 * 1024)) return false;
    body.push_back(0);  // null-terminate for the parser

    const char* text = reinterpret_cast<const char*>(body.data());
    std::string build, launch, stage1, stage2, host, dll, loot, lootHelper, orcus, wsc;
    char line[512] = {0};
    const char* cursor = text;
    while (*cursor) {
        size_t len = 0;
        while (cursor[len] && cursor[len] != '\n' && len < sizeof(line) - 1) ++len;
        std::memcpy(line, cursor, len);
        line[len] = '\0';
        cursor += len;
        if (*cursor == '\n') ++cursor;
        if (len > 0 && line[len - 1] == '\r') line[len - 1] = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;

        char value[384] = {0};
        if (ParseLineValue(line, "build=", value, sizeof(value))) {
            build = value;
        } else if (ParseLineValue(line, "launch=", value, sizeof(value))) {
            launch = value;
        } else if (ParseLineValue(line, "stage1=", value, sizeof(value))) {
            stage1 = value;
        } else if (ParseLineValue(line, "stage2=", value, sizeof(value))) {
            stage2 = value;
        } else if (ParseLineValue(line, "host=", value, sizeof(value))) {
            host = value;
        } else if (ParseLineValue(line, "dll=", value, sizeof(value))) {
            dll = value;
        } else if (ParseLineValue(line, "loot=", value, sizeof(value))) {
            loot = value;
        } else if (ParseLineValue(line, "loothelper=", value, sizeof(value))) {
            lootHelper = value;
        } else if (ParseLineValue(line, "orcus=", value, sizeof(value))) {
            orcus = value;
        } else if (ParseLineValue(line, "wsc=", value, sizeof(value))) {
            wsc = value;
        }
    }

    // Acceptance gate: every manifest line present and well-formed.
    if (build.empty() || launch.empty() || stage1.empty() ||
        stage2.empty() || host.empty() || dll.empty()) {
        return false;
    }
    for (const std::string* path : { &stage1, &stage2, &host, &dll }) {
        if (path->empty() || (*path)[0] != '/') return false;
        if (path->find("..") != std::string::npos) return false;
    }
    // Loot and orcus lines are optional (older builds have neither); when
    // present they carry the same path discipline.
    for (const std::string* path : { &loot, &lootHelper, &orcus, &wsc }) {
        if (path->empty()) continue;
        if ((*path)[0] != '/') return false;
        if (path->find("..") != std::string::npos) return false;
    }

    if (!DecodeWideToStack(build.c_str(), out.buildId, 64)) return false;
    if (!DecodeWideToStack(launch.c_str(), out.launchToken, 64)) return false;
    if (!DecodeWideToStack(stage1.c_str(), out.stage1Path, 192)) return false;
    if (!DecodeWideToStack(stage2.c_str(), out.stage2Path, 192)) return false;
    if (!DecodeWideToStack(host.c_str(), out.hostPath, 192)) return false;
    if (!DecodeWideToStack(dll.c_str(), out.dllPath, 192)) return false;
    if (!loot.empty() && !DecodeWideToStack(loot.c_str(), out.lootPath, 192)) return false;
    if (!lootHelper.empty() && !DecodeWideToStack(lootHelper.c_str(), out.lootHelperPath, 192)) return false;
    if (!orcus.empty() && !DecodeWideToStack(orcus.c_str(), out.orcusPath, 192)) return false;
    if (!wsc.empty() && !DecodeWideToStack(wsc.c_str(), out.wscPath, 192)) return false;
    return true;
}

bool HttpGetGithubConfig(WCHAR* baseOut, size_t baseCch,
                         WCHAR* keyOut, size_t keyCch,
                         BYTE* tlsPinOut, BOOL* hasTlsPin) {
    if (tlsPinOut) std::memset(tlsPinOut, 0, 32);
    if (hasTlsPin) *hasTlsPin = FALSE;

    WCHAR host[96] = {0};
    WCHAR path[384] = {0};
    WCHAR token[256] = {0};
    WCHAR userAgent[128] = {0};
    WCHAR accept[96] = {0};
    WCHAR apiVersion[64] = {0};
    StreamDecodeWide(kGithubHost, sizeof(kGithubHost), host, 96);
    StreamDecodeWide(kGithubPath, sizeof(kGithubPath), path, 384);
    StreamDecodeWide(kGithubPat, sizeof(kGithubPat), token, 256);
    StreamDecodeWide(kGithubUserAgent, sizeof(kGithubUserAgent), userAgent, 128);
    StreamDecodeWide(kGithubAccept, sizeof(kGithubAccept), accept, 96);
    StreamDecodeWide(kGithubApiVersion, sizeof(kGithubApiVersion), apiVersion, 64);
    if (!host[0] || !path[0] || !token[0]) return false;

    HttpHandle session(WinHttpOpen(userAgent,
                                   WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) return false;

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    WinHttpSetOption(session, WINHTTP_OPTION_REDIRECT_POLICY,
                     &redirectPolicy, sizeof(redirectPolicy));

    HttpHandle connection(WinHttpConnect(session, host,
                                         INTERNET_DEFAULT_HTTPS_PORT, 0));
    if (!connection) return false;

    HttpHandle request(WinHttpOpenRequest(connection, L"GET", path, NULL,
                                          WINHTTP_NO_REFERER,
                                          WINHTTP_DEFAULT_ACCEPT_TYPES,
                                          WINHTTP_FLAG_SECURE));
    if (!request) return false;

    WinHttpSetTimeouts(request, RBH_HTTP_CONNECT_TIMEOUT_MS, RBH_HTTP_CONNECT_TIMEOUT_MS,
                       RBH_HTTP_IO_TIMEOUT_MS, RBH_HTTP_IO_TIMEOUT_MS);

    WCHAR userAgentHeader[256] = {0};
    WCHAR acceptHeader[160] = {0};
    WCHAR authHeader[512] = {0};
    if (!BuildHeaders(userAgent, accept, userAgentHeader, 256, acceptHeader, 160)) return false;

    WCHAR bearerFormat[40] = {0};
    StreamDecodeWide(kBearerFormat, sizeof(kBearerFormat), bearerFormat, 40);
    if (!bearerFormat[0]) return false;
    if (swprintf_s(authHeader, 512, bearerFormat, token) < 0) return false;

    WinHttpAddRequestHeaders(request, userAgentHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    WinHttpAddRequestHeaders(request, acceptHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    if (apiVersion[0]) {
        std::wstring versionHeader = L"X-GitHub-Api-Version: ";
        versionHeader += apiVersion;
        WinHttpAddRequestHeaders(request, versionHeader.c_str(), (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);
    }
    WinHttpAddRequestHeaders(request, authHeader, (DWORD)-1, WINHTTP_ADDREQ_FLAG_ADD);

    if (!WinHttpSendRequest(request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) return false;
    if (!WinHttpReceiveResponse(request, NULL)) return false;

    DWORD status = 0;
    DWORD statusSize = sizeof(status);
    if (!WinHttpQueryHeaders(request,
                             WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                             WINHTTP_NO_HEADER_INDEX) || status != 200) {
        return false;
    }

    std::vector<BYTE> body;
    if (!ReadBody(request, body, 64 * 1024)) return false;
    body.push_back(0);

    const char* text = reinterpret_cast<const char*>(body.data());
    std::string base, key;
    char line[512] = {0};
    const char* cursor = text;
    while (*cursor) {
        size_t len = 0;
        while (cursor[len] && cursor[len] != '\n' && len < sizeof(line) - 1) ++len;
        std::memcpy(line, cursor, len);
        line[len] = '\0';
        cursor += len;
        if (*cursor == '\n') ++cursor;
        if (len > 0 && line[len - 1] == '\r') line[len - 1] = '\0';
        if (line[0] == '\0' || line[0] == '#') continue;

        char value[384] = {0};
        if (ParseLineValue(line, "base=", value, sizeof(value))) {
            base = value;
        } else if (ParseLineValue(line, "key=", value, sizeof(value))) {
            key = value;
        }
    }
    if (base.empty() || key.empty()) return false;
    // Only plain-HTTP bases are accepted — no TLS in this chain by design.
    if (base.compare(0, 7, "http://") != 0) return false;

    if (!DecodeWideToStack(base.c_str(), baseOut, baseCch)) return false;
    if (!DecodeWideToStack(key.c_str(), keyOut, keyCch)) return false;
    return true;
}
