#include "collector.hpp"

std::string now_string(const char* fmt) {
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    std::tm tm{};
    localtime_s(&tm, &t);
    char buf[128]{};
    std::strftime(buf, sizeof(buf), fmt, &tm);
    return buf;
}

void logmsg(const std::string& s) {
    static std::mutex m;
    std::lock_guard<std::mutex> lock(m);
    LOG.push_back(s);
}
void failmsg(const std::string& s) {
    static std::mutex m;
    std::lock_guard<std::mutex> lock(m);
    ERR.push_back(s);
    LOG.push_back("ERROR " + s);
}

std::string env_or(const char* name, const std::string& fallback) {
    char buf[4096]{};
    DWORD n = GetEnvironmentVariableA(name, buf, sizeof(buf));
    if (!n) return fallback;
    if (n < sizeof(buf)) return std::string(buf, n);
    std::string out(n, '\0');
    DWORD got = GetEnvironmentVariableA(name, out.data(), n);
    return got ? out.substr(0, got) : fallback;
}

std::string wstr_to_utf8(const std::wstring& s) {
    if (s.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string out((size_t)n, '\0');
    int written = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    if (written <= 0) return "";
    out.resize((size_t)written);
    return out;
}

std::vector<fs::path> program_roots() {
    std::vector<fs::path> roots;
    for (const char* name : {"ProgramFiles(x86)", "ProgramW6432", "ProgramFiles"}) {
        std::string v = env_or(name, "");
        if (!v.empty()) {
            fs::path p(v);
            if (std::find(roots.begin(), roots.end(), p) == roots.end()) roots.push_back(p);
        }
    }
    if (roots.empty()) {
        std::string drive = env_or("SystemDrive", "C:");
        roots.push_back(fs::path(drive) / "Program Files");
        roots.push_back(fs::path(drive) / "Program Files (x86)");
    }
    return roots;
}

std::optional<fs::path> program_file(const std::string& relative) {
    for (const auto& root : PROGRAM_ROOTS) {
        fs::path c = root / relative;
        std::error_code ec;
        if (fs::exists(c, ec)) return c;
    }
    return std::nullopt;
}

bool has_wildcard(const std::string& s) {
    return s.find_first_of("*?[") != std::string::npos;
}

std::vector<fs::path> glob_paths(const std::string& pattern);

void glob_segment(const fs::path& base, const std::vector<std::string>& parts, size_t idx,
                         std::vector<fs::path>& out) {
    std::error_code ec;
    if (idx >= parts.size()) {
        if (fs::is_directory(base, ec)) out.push_back(base);
        return;
    }
    if (parts[idx].empty()) { glob_segment(base, parts, idx + 1, out); return; }
    if (!has_wildcard(parts[idx])) { glob_segment(base / parts[idx], parts, idx + 1, out); return; }
    WIN32_FIND_DATAW fd{};
    // base already includes all preceding segments; only this segment is wildcarded.
    std::wstring search = base.wstring() + L"\\" + std::wstring(parts[idx].begin(), parts[idx].end());
    HANDLE h = FindFirstFileW(search.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        std::wstring name(fd.cFileName);
        if (name == L"." || name == L"..") continue;
        glob_segment(base / name, parts, idx + 1, out);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

std::vector<fs::path> glob_paths(const std::string& pattern) {
    std::vector<fs::path> out;
    fs::path p(pattern);
    std::vector<std::string> parts;
    // Keep rooted prefix as first segment.
    if (p.has_root_name()) parts.push_back(p.root_name().string());
    for (const auto& c : p.relative_path()) parts.push_back(c.string());
    if (parts.empty()) return out;
    fs::path root = parts[0];
    if (root.has_root_name() && root.root_name().string().size() == 2) root = fs::path(parts[0] + "\\");
    glob_segment(root, parts, 1, out);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

Bytes concat(const Bytes& a, const Bytes& b) {
    Bytes out;
    out.reserve(a.size() + b.size());
    out.insert(out.end(), a.begin(), a.end());
    out.insert(out.end(), b.begin(), b.end());
    return out;
}

Bytes str_bytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) { return (char)std::tolower(c); });
    return s;
}

static int hex_nibble(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

Bytes from_hex(const std::string& hex) {
    Bytes out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = hex_nibble((unsigned char)hex[i]);
        int lo = hex_nibble((unsigned char)hex[i + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back((unsigned char)((hi << 4) | lo));
    }
    return out;
}

std::string to_hex(const Bytes& data) {
    static const char* d = "0123456789abcdef";
    std::string out;
    out.reserve(data.size() * 2);
    for (unsigned char b : data) { out += d[b >> 4]; out += d[b & 15]; }
    return out;
}
