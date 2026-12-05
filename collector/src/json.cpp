#include "collector.hpp"

// ---------- json ----------

class JsonParser {
    const std::string& text;
    size_t pos = 0;
    int depth = 0;
    void ws() { while (pos < text.size() && std::isspace((unsigned char)text[pos])) ++pos; }
    bool take(char c) { ws(); if (pos < text.size() && text[pos] == c) { ++pos; return true; } return false; }
    static void append_utf8(std::string& out, uint32_t cp) {
        if (cp < 0x80) out.push_back((char)cp);
        else if (cp < 0x800) { out.push_back((char)(0xC0 | (cp >> 6))); out.push_back((char)(0x80 | (cp & 0x3F))); }
        else if (cp < 0x10000) { out.push_back((char)(0xE0 | (cp >> 12))); out.push_back((char)(0x80 | ((cp >> 6) & 0x3F))); out.push_back((char)(0x80 | (cp & 0x3F))); }
        else { out.push_back((char)(0xF0 | (cp >> 18))); out.push_back((char)(0x80 | ((cp >> 12) & 0x3F))); out.push_back((char)(0x80 | ((cp >> 6) & 0x3F))); out.push_back((char)(0x80 | (cp & 0x3F))); }
    }
    uint32_t hex4() {
        uint32_t v = 0;
        for (int i = 0; i < 4 && pos < text.size(); ++i, ++pos) {
            char c = text[pos];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= c - '0';
            else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v |= c - 'A' + 10;
        }
        return v;
    }
    J parse_string() {
        J j;
        j.type = J::Str;
        if (!take('"')) return j;
        while (pos < text.size() && text[pos] != '"') {
            unsigned char c = (unsigned char)text[pos++];
            if (c != '\\') { j.s.push_back((char)c); continue; }
            if (pos >= text.size()) break;
            char e = text[pos++];
            switch (e) {
            case '"': j.s.push_back('"'); break;
            case '\\': j.s.push_back('\\'); break;
            case '/': j.s.push_back('/'); break;
            case 'b': j.s.push_back('\b'); break;
            case 'f': j.s.push_back('\f'); break;
            case 'n': j.s.push_back('\n'); break;
            case 'r': j.s.push_back('\r'); break;
            case 't': j.s.push_back('\t'); break;
            case 'u': {
                uint32_t cp = hex4();
                if (cp >= 0xD800 && cp <= 0xDBFF && pos + 1 < text.size() && text[pos] == '\\' && text[pos + 1] == 'u') {
                    pos += 2;
                    uint32_t low = hex4();
                    if (low >= 0xDC00 && low <= 0xDFFF) cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                }
                append_utf8(j.s, cp);
                break;
            }
            default: j.s.push_back(e);
            }
        }
        if (pos < text.size()) ++pos;
        return j;
    }
    J parse_value() {
        // depth cap: deep JSON kills the process via stack overflow (SEH, not
        // catchable) — return empty past the cap so scans degrade, not die
        if (depth > 1000) { ws(); return J{}; }
        ++depth;
        struct Guard { int& d; ~Guard() { --d; } } guard{depth};
        ws();
        if (pos >= text.size()) return J{};
        char c = text[pos];
        if (c == '"') return parse_string();
        if (c == '{') {
            J j; j.type = J::Obj; ++pos;
            while (true) {
                if (take('}')) return j;
                ws();
                if (pos >= text.size() || text[pos] != '"') break;
                std::string key = parse_string().s;
                take(':');
                j.obj[key] = parse_value();
                if (take('}')) break;
                if (!take(',')) break;
            }
            return j;
        }
        if (c == '[') {
            J j; j.type = J::Arr; ++pos;
            while (true) {
                if (take(']')) break;
                j.arr.push_back(parse_value());
                if (take(']')) break;
                if (!take(',')) break;
            }
            return j;
        }
        if (c == 't') { pos += 4; J j; j.type = J::Bool; j.b = true; return j; }
        if (c == 'f') { pos += 5; J j; j.type = J::Bool; j.b = false; return j; }
        if (c == 'n') { pos += 4; return J{}; }
        J j;
        j.type = J::Num;
        while (pos < text.size() && (std::isdigit((unsigned char)text[pos]) || text[pos] == '-' || text[pos] == '+' || text[pos] == '.' || text[pos] == 'e' || text[pos] == 'E')) j.s.push_back(text[pos++]);
        return j;
    }
public:
    explicit JsonParser(const std::string& t) : text(t) {}
    J parse() { return parse_value(); }
};

J parse_json_text(const std::string& text) { return JsonParser(text).parse(); }

J parse_json_file(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    std::string text((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    return parse_json_text(text);
}
