#include "collector.hpp"
#include "../vendor/miniz/miniz_tdef.h"

// ---------- zip (deflate entries via tdefl raw streams, zip64-free <4GiB) ----------

uint32_t crc32_bytes(const Bytes& data) {
    static const std::array<uint32_t, 256> table = [] {
        std::array<uint32_t, 256> t{};
        for (uint32_t i = 0; i < 256; ++i) {
            uint32_t c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            t[i] = c;
        }
        return t;
    }();
    uint32_t c = 0xFFFFFFFFu;
    for (unsigned char b : data) c = table[(c ^ b) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

void put16(Bytes& b, uint16_t v) { b.push_back((unsigned char)v); b.push_back((unsigned char)(v >> 8)); }
void put32(Bytes& b, uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back((unsigned char)(v >> (8 * i))); }

void write_zip(const fs::path& out, const std::vector<ZipEntry>& entries) {
    if (entries.size() > UINT16_MAX) return;
    size_t estimated = 22;
    for (const auto& e : entries) {
        if (e.name.size() > UINT16_MAX || e.data.size() > UINT32_MAX) return;
        estimated += 30 + e.name.size() + e.data.size() + 46 + e.name.size();
        if (estimated > UINT32_MAX) return;
    }
    Bytes file;
    file.reserve(estimated);
    // (index, crc, comp_size, uncomp_size, method, local_header_offset)
    std::vector<std::tuple<size_t, uint32_t, uint32_t, uint32_t, uint16_t, uint32_t>> central;
    central.reserve(entries.size());
    for (size_t index = 0; index < entries.size(); ++index) {
        const auto& e = entries[index];
        uint32_t offset = (uint32_t)file.size();
        // deflate (method 8) — raw stream, no zlib wrapper. tiny inputs and
        // incompressible results stay stored; the switch keeps both valid.
        uint32_t data_crc = e.crc;
        uint32_t data_size = (uint32_t)e.data.size();
        Bytes comp;
        if (e.data.size() > 64) {
            size_t comp_len = 0;
            // default probes (128) — good ratio, cheap; raw output
            void* p = tdefl_compress_mem_to_heap(e.data.data(), e.data.size(), &comp_len, TDEFL_DEFAULT_MAX_PROBES);
            if (p && comp_len && comp_len < e.data.size()) {
                comp.assign((unsigned char*)p, (unsigned char*)p + comp_len);
                free(p);
            } else if (p) {
                free(p);
            }
        }
        const Bytes& payload = comp.empty() ? e.data : comp;
        uint16_t method = comp.empty() ? 0 : 8;
        put32(file, 0x04034b50);
        put16(file, 20);
        put16(file, 0);
        put16(file, method);
        put16(file, 0);
        put16(file, 0);
        put32(file, data_crc);
        put32(file, (uint32_t)payload.size());
        put32(file, data_size);
        put16(file, (uint16_t)e.name.size());
        put16(file, 0);
        file.insert(file.end(), e.name.begin(), e.name.end());
        file.insert(file.end(), payload.begin(), payload.end());
        central.emplace_back(index, data_crc, (uint32_t)payload.size(), data_size, method, offset);
    }
    uint32_t cd_offset = (uint32_t)file.size();
    for (const auto& [index, crc, comp_size, uncomp_size, method, offset] : central) {
        const std::string& name = entries[index].name;
        put32(file, 0x02014b50);
        put16(file, 20);
        put16(file, 20);
        put16(file, 0);
        put16(file, method);
        put16(file, 0);
        put16(file, 0);
        put32(file, crc);
        put32(file, comp_size);
        put32(file, uncomp_size);
        put16(file, (uint16_t)name.size());
        put16(file, 0);
        put16(file, 0);
        put16(file, 0);
        put16(file, 0);
        put32(file, 0);
        put32(file, offset);
        file.insert(file.end(), name.begin(), name.end());
    }
    uint32_t cd_size = (uint32_t)file.size() - cd_offset;
    put32(file, 0x06054b50);
    put16(file, 0);
    put16(file, 0);
    put16(file, (uint16_t)central.size());
    put16(file, (uint16_t)central.size());
    put32(file, cd_size);
    put32(file, cd_offset);
    put16(file, 0);
    std::ofstream f(out, std::ios::binary);
    f.write((const char*)file.data(), (std::streamsize)file.size());
}
