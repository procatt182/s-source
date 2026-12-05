#include "collector.hpp"

// ---------- base64 ----------

static const std::string B64CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string b64encode(const Bytes& data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < data.size()) v |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < data.size()) v |= data[i + 2];
        out += B64CHARS[(v >> 18) & 63];
        out += B64CHARS[(v >> 12) & 63];
        out += i + 1 < data.size() ? B64CHARS[(v >> 6) & 63] : '=';
        out += i + 2 < data.size() ? B64CHARS[v & 63] : '=';
    }
    return out;
}

int b64val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

Bytes b64decode(const std::string& text) {
    Bytes out;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : text) {
        int v = b64val(c);
        if (v < 0) {
            if (c == '=') break;
            continue;
        }
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((unsigned char)((acc >> bits) & 0xFF));
        }
    }
    return out;
}

// ---------- utf8 / readable / table ----------

bool utf8_valid(const Bytes& data) {
    size_t i = 0;
    while (i < data.size()) {
        unsigned char c = data[i];
        if (c < 0x80) { ++i; continue; }
        int need = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) { need = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { need = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { need = 3; cp = c & 0x07; }
        else return false;
        if (i + need >= data.size()) return false;
        for (int k = 1; k <= need; ++k) {
            unsigned char d = data[i + k];
            if ((d & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (d & 0x3F);
        }
        if (need == 1 && cp < 0x80) return false;
        if (need == 2 && cp < 0x800) return false;
        if (need == 3 && cp < 0x10000) return false;
        if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        i += need + 1;
    }
    return true;
}

std::string safe_text(const std::string& text) {
    std::string out;
    for (unsigned char c : text) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '\t': out += "\\t"; break;
        case '\r': out += "\\r"; break;
        case '\n': out += "\\n"; break;
        default:
            if (c < 0x20 || c == 0x7F) {
                char b[8];
                std::snprintf(b, sizeof(b), "\\x%02x", c);
                out += b;
            } else out.push_back((char)c);
        }
    }
    return out.empty() ? "-" : out;
}

bool is_python_printable(const Bytes& data) {
    if (!utf8_valid(data)) return false;
    for (unsigned char c : data) {
        if (c < 0x80) {
            if (std::isalnum(c) || std::ispunct(c)) continue;
            if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f') continue;
            return false;
        }
        return false;
    }
    return true;
}

std::string readable(const Bytes& value) {
    if (value.empty()) return "-";
    if (!utf8_valid(value)) return "hex:" + to_hex(value);
    if (!is_python_printable(value)) return "base64:" + b64encode(value);
    return safe_text(std::string(value.begin(), value.end()));
}

int natural_cmp(const std::string& a, const std::string& b) {
    size_t i = 0, j = 0;
    while (i < a.size() && j < b.size()) {
        unsigned char ca = (unsigned char)a[i], cb = (unsigned char)b[j];
        if (std::isdigit(ca) && std::isdigit(cb)) {
            size_t ia = i, ib = j;
            while (ia < a.size() && a[ia] == '0') ++ia;
            while (ib < b.size() && b[ib] == '0') ++ib;
            size_t sa = ia, sb = ib;
            while (sa < a.size() && std::isdigit((unsigned char)a[sa])) ++sa;
            while (sb < b.size() && std::isdigit((unsigned char)b[sb])) ++sb;
            size_t da = sa - ia, db = sb - ib;
            if (da != db) return da < db ? -1 : 1;
            int cmp = a.compare(ia, da, b, ib, db);
            if (cmp != 0) return cmp < 0 ? -1 : 1;
            i = sa;
            j = sb;
            continue;
        }
        unsigned char la = (unsigned char)std::tolower(ca), lb = (unsigned char)std::tolower(cb);
        if (la != lb) return la < lb ? -1 : 1;
        ++i;
        ++j;
    }
    size_t ra = a.size() - i, rb = b.size() - j;
    if (ra == rb) return 0;
    return ra < rb ? -1 : 1;
}

void write_json_file(const fs::path& path, const std::string& payload) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream f(path, std::ios::binary);
    f.write(payload.data(), (std::streamsize)payload.size());
    if (!payload.empty() && payload.back() != '\n') f.write("\r\n", 2);
}

static bool all_digits(const std::string& s) {
    if (s.empty()) return false;
    for (unsigned char c : s) if (!std::isdigit(c)) return false;
    return true;
}

void write_json_table(const fs::path& path, const std::vector<std::string>& headers,
                      const std::vector<std::vector<std::string>>& rows) {
    std::vector<std::vector<std::string>> table;
    table.reserve(rows.size());
    for (const auto& row : rows) {
        std::vector<std::string> r;
        r.reserve(headers.size());
        for (size_t i = 0; i < headers.size(); ++i)
            r.push_back(safe_text(i < row.size() ? row[i] : "-"));
        table.push_back(std::move(r));
    }
    std::stable_sort(table.begin(), table.end(), [&](const auto& a, const auto& b) {
        for (size_t i = 0; i < headers.size(); ++i) {
            int cmp = natural_cmp(a[i], b[i]);
            if (cmp != 0) return cmp < 0;
        }
        return false;
    });

    std::string payload = "{\r\n  \"count\": " + std::to_string(table.size()) + ",\r\n  \"rows\": [";
    if (table.empty()) {
        payload += "]\r\n}\r\n";
        write_json_file(path, payload);
        return;
    }
    payload += "\r\n";
    for (size_t ri = 0; ri < table.size(); ++ri) {
        payload += "    {\r\n";
        for (size_t ci = 0; ci < headers.size(); ++ci) {
            payload += "      " + json_string(headers[ci]) + ": ";
            const std::string& value = table[ri][ci];
            if (headers[ci] == "count" && all_digits(value)) payload += value;
            else payload += json_string(value);
            if (ci + 1 < headers.size()) payload += ",";
            payload += "\r\n";
        }
        payload += "    }";
        if (ri + 1 < table.size()) payload += ",";
        payload += "\r\n";
    }
    payload += "  ]\r\n}\r\n";
    write_json_file(path, payload);
}

void write_json_lines(const fs::path& path, const std::vector<std::string>& lines) {
    std::string payload = "{\r\n  \"count\": " + std::to_string(lines.size()) + ",\r\n  \"lines\": [";
    if (lines.empty()) {
        payload += "]\r\n}\r\n";
        write_json_file(path, payload);
        return;
    }
    payload += "\r\n";
    for (size_t i = 0; i < lines.size(); ++i) {
        payload += "    " + json_string(lines[i]);
        if (i + 1 < lines.size()) payload += ",";
        payload += "\r\n";
    }
    payload += "  ]\r\n}\r\n";
    write_json_file(path, payload);
}
